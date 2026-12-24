//! Open Fix as a normal desktop program.
//!
//! `--gui` opens a native window (egui/eframe). It is not a website
//! and does not start a local web server.
//!
//! Tabs:
//! - Code: project files, findings, and the real source code with
//!   line numbers and the bad line highlighted.
//! - AI Chat: ask in your own words. The assistant always receives
//!   the current scan, selected finding and code around it. If an
//!   OpenAI-compatible API key is set in Settings, or Ollama is
//!   running locally, that real model answers; otherwise a built-in
//!   local assistant answers from the scan context and its security
//!   knowledge.
//! - Works: publish the current project and browse works.
//! - Projects: recent targets.
//! - Settings: theme and AI connection.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc::{channel, Receiver};

use eframe::egui;

use crate::{
    grade, json_escape, sample_works, scan_path, scan_url, works_load, works_save, Finding, Work,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Code,
    Chat,
    Works,
    Projects,
    Settings,
}

struct OpenFixApp {
    tab: Tab,
    target: String,
    status: String,
    findings: Vec<Finding>,
    files: Vec<PathBuf>,
    show_files: bool,
    selected: Option<usize>,
    code_title: String,
    code_lines: Vec<String>,
    error_line: usize,
    scan_rx: Option<Receiver<Result<Vec<Finding>, String>>>,
    chat: Vec<(bool, String)>, // (is_user, text)
    chat_input: String,
    chat_rx: Option<Receiver<String>>,
    works: Vec<Work>,
    publish_title: String,
    recent: Vec<String>,
    dark: bool,
    filter_text: String,
    severity_filter: Option<&'static str>,
    scroll_to_error: bool,
    api_base: String,
    api_model: String,
    api_key: String,
}

impl OpenFixApp {
    fn new(initial_target: &str) -> Self {
        let (api_base, api_model, api_key) = load_ai_settings();
        let mut app = Self {
            tab: Tab::Code,
            target: if initial_target.trim().is_empty() {
                ".".to_string()
            } else {
                initial_target.to_string()
            },
            status: "Ready".to_string(),
            findings: Vec::new(),
            files: Vec::new(),
            show_files: false,
            selected: None,
            code_title: "No file open".to_string(),
            code_lines: Vec::new(),
            error_line: 0,
            scan_rx: None,
            chat: vec![(
                false,
                "Привет! Спроси меня своими словами про код, ошибку, безопасность или программирование. \
                 Я вижу текущий скан, выбранную находку и код вокруг неё. \
                 Для ответов настоящей большой модели подключи API-ключ в Settings или запусти Ollama — тогда я буду отвечать через неё."
                    .to_string(),
            )],
            chat_input: String::new(),
            chat_rx: None,
            works: Vec::new(),
            publish_title: String::new(),
            recent: Vec::new(),
            dark: true,
            filter_text: String::new(),
            severity_filter: None,
            scroll_to_error: false,
            api_base,
            api_model,
            api_key,
        };
        app.reload_works();
        app.start_scan();
        app
    }

    fn start_scan(&mut self) {
        let target = self.target.trim().to_string();
        let target = if target.is_empty() { ".".to_string() } else { target };
        self.target = target.clone();
        if !self.recent.contains(&target) {
            self.recent.insert(0, target.clone());
            self.recent.truncate(12);
        }
        self.files = collect_files(Path::new(&target));
        self.status = format!("Scanning {target} ...");
        let (tx, rx) = channel();
        self.scan_rx = Some(rx);
        std::thread::spawn(move || {
            let result = if target.starts_with("http://") || target.starts_with("https://") {
                scan_url(&target)
            } else {
                let root = PathBuf::from(&target);
                if root.exists() {
                    Ok(scan_path(&root))
                } else {
                    Err(format!("Path not found: {target}"))
                }
            };
            let _ = tx.send(result);
        });
    }

    fn poll_scan(&mut self) {
        let Some(rx) = &self.scan_rx else { return };
        match rx.try_recv() {
            Ok(Ok(findings)) => {
                self.status = format!("Done: {} findings", findings.len());
                self.findings = findings;
                self.scan_rx = None;
                if self.findings.is_empty() {
                    self.selected = None;
                    if let Some(first) = self.files.first().cloned() {
                        self.open_file(&first, 0);
                    }
                } else {
                    self.select_finding(0);
                }
            }
            Ok(Err(message)) => {
                self.status = message;
                self.findings.clear();
                self.scan_rx = None;
            }
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                self.status = "Scan stopped unexpectedly".to_string();
                self.scan_rx = None;
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => {}
        }
    }

    fn resolve_file(&self, file: &Path) -> PathBuf {
        let root = PathBuf::from(&self.target);
        let candidates = [
            file.to_path_buf(),
            root.join(file),
            root.parent().map(|p| p.join(file)).unwrap_or_default(),
            root.clone(),
        ];
        candidates
            .into_iter()
            .find(|candidate| candidate.is_file())
            .unwrap_or_else(|| file.to_path_buf())
    }

    fn open_file(&mut self, file: &Path, error_line: usize) {
        let path = self.resolve_file(file);
        self.code_title = path.display().to_string();
        self.error_line = error_line;
        match std::fs::read_to_string(&path) {
            Ok(content) => {
                self.code_lines = content.lines().take(3000).map(|l| l.to_string()).collect();
                if self.code_lines.is_empty() {
                    self.code_lines.push(String::new());
                }
            }
            Err(_) => {
                self.code_lines = vec![format!("Could not open {}", path.display())];
                self.error_line = 0;
            }
        }
    }

    fn select_finding(&mut self, index: usize) {
        let Some(finding) = self.findings.get(index) else { return };
        let path = finding.path.clone();
        let line = finding.line;
        self.selected = Some(index);
        self.scroll_to_error = true;
        self.open_file(&path, line);
    }

    fn scan_context(&self) -> String {
        let (letter, score) = grade(&self.findings);
        let mut context = format!(
            "Проект/цель: {}. Оценка: {letter} ({score}/100). Находок: {}.",
            self.target,
            self.findings.len()
        );
        if let Some(finding) = self.selected.and_then(|i| self.findings.get(i)) {
            context.push_str(&format!(
                " Выбранная находка: [{}] {} в файле {}:{}. Совет сканера: {} Контекст: {}",
                finding.level,
                finding.description,
                finding.path.display(),
                finding.line,
                finding.advice,
                finding.context
            ));
        } else if !self.findings.is_empty() {
            context.push_str(" Первые находки:");
            for finding in self.findings.iter().take(5) {
                context.push_str(&format!(
                    " [{}] {} ({}:{});",
                    finding.level,
                    finding.description,
                    finding.path.display(),
                    finding.line
                ));
            }
        }
        if self.error_line > 0 && !self.code_lines.is_empty() {
            let start = self.error_line.saturating_sub(4);
            let end = (self.error_line + 3).min(self.code_lines.len());
            context.push_str("\nКод вокруг ошибки:\n");
            for number in start..=end {
                if let Some(line) = self.code_lines.get(number - 1) {
                    let marker = if number == self.error_line { ">" } else { " " };
                    context.push_str(&format!("{marker} {number}: {line}\n"));
                }
            }
        }
        context
    }

    fn send_chat(&mut self) {
        let question = self.chat_input.trim().to_string();
        if question.is_empty() || self.chat_rx.is_some() {
            return;
        }
        self.chat_input.clear();
        self.chat.push((true, question.clone()));
        self.chat.push((false, "Думаю...".to_string()));

        let context = self.scan_context();
        let history: Vec<(bool, String)> = self
            .chat
            .iter()
            .rev()
            .skip(2)
            .take(8)
            .rev()
            .cloned()
            .collect();
        let api_base = self.api_base.clone();
        let api_model = self.api_model.clone();
        let api_key = self.api_key.clone();
        let (tx, rx) = channel();
        self.chat_rx = Some(rx);
        std::thread::spawn(move || {
            let answer = ai_answer(&question, &context, &history, &api_base, &api_model, &api_key);
            let _ = tx.send(answer);
        });
    }

    fn poll_chat(&mut self) {
        let Some(rx) = &self.chat_rx else { return };
        match rx.try_recv() {
            Ok(answer) => {
                if let Some(last) = self.chat.last_mut() {
                    if !last.0 {
                        last.1 = answer;
                    }
                }
                self.chat_rx = None;
            }
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                if let Some(last) = self.chat.last_mut() {
                    last.1 = "Не получилось получить ответ. Попробуй ещё раз.".to_string();
                }
                self.chat_rx = None;
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => {}
        }
    }


    fn export_report(&mut self) {
        let (letter, score) = grade(&self.findings);
        let mut out = format!(
            "{{\n  \"target\": \"{}\",\n  \"grade\": \"{letter}\",\n  \"score\": {score},\n  \"count\": {},\n  \"findings\": [",
            json_escape(&self.target),
            self.findings.len()
        );
        for (index, finding) in self.findings.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                "\n    {{\"level\": \"{}\", \"file\": \"{}\", \"line\": {}, \"description\": \"{}\", \"advice\": \"{}\", \"context\": \"{}\"}}",
                json_escape(finding.level),
                json_escape(&finding.path.to_string_lossy()),
                finding.line,
                json_escape(finding.description),
                json_escape(finding.advice),
                json_escape(&finding.context)
            ));
        }
        out.push_str("\n  ]\n}\n");
        match std::fs::write("open-fix-report.json", out) {
            Ok(()) => self.status = "Report saved: open-fix-report.json".to_string(),
            Err(error) => self.status = format!("Could not save report: {error}"),
        }
    }

    /// The one auto-fix that is always safe: http:// -> https:// in
    /// the selected file (localhost stays http). A .bak copy is kept.
    fn autofix_http(&mut self) {
        let Some(finding) = self.selected.and_then(|i| self.findings.get(i)).cloned() else {
            return;
        };
        let path = self.resolve_file(&finding.path);
        let Ok(content) = std::fs::read_to_string(&path) else {
            self.status = format!("Could not open {}", path.display());
            return;
        };
        let fixed = content
            .replace("http://127.0.0.1", "http://__OPEN_FIX_LOCALHOST__")
            .replace("http://localhost", "http://__OPEN_FIX_LOCALHOST_NAME__")
            .replace("http://", "https://")
            .replace("http://__OPEN_FIX_LOCALHOST__", "http://127.0.0.1")
            .replace("http://__OPEN_FIX_LOCALHOST_NAME__", "http://localhost");
        if fixed == content {
            self.status = "Nothing to auto-fix in this file".to_string();
            return;
        }
        let backup = path.with_extension(format!(
            "{}.bak",
            path.extension().map(|e| e.to_string_lossy()).unwrap_or_default()
        ));
        let _ = std::fs::write(&backup, &content);
        match std::fs::write(&path, fixed) {
            Ok(()) => {
                self.status = format!(
                    "Fixed http:// in {} (backup: {}). Rescanning...",
                    path.display(),
                    backup.display()
                );
                self.start_scan();
            }
            Err(error) => self.status = format!("Could not write {}: {error}", path.display()),
        }
    }

    fn reload_works(&mut self) {
        self.works = works_load();
        self.works.extend(sample_works());
    }

    fn publish_work(&mut self) {
        let title = self.publish_title.trim().to_string();
        if title.is_empty() {
            self.status = "Give your work a title first".to_string();
            return;
        }
        let (letter, score) = grade(&self.findings);
        let mut own = works_load();
        own.retain(|w| w.title != title);
        own.push(Work {
            title,
            author: std::env::var("USER")
                .or_else(|_| std::env::var("USERNAME"))
                .unwrap_or_else(|_| "me".to_string()),
            grade: letter,
            score,
            note: format!("{} — {} problems", self.target, self.findings.len()),
            own: true,
        });
        works_save(&own);
        self.publish_title.clear();
        self.status = "Work published".to_string();
        self.reload_works();
    }
}

impl eframe::App for OpenFixApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_scan();
        self.poll_chat();
        if self.scan_rx.is_some() || self.chat_rx.is_some() {
            ctx.request_repaint();
        }
        ctx.set_visuals(if self.dark {
            egui::Visuals::dark()
        } else {
            egui::Visuals::light()
        });

        egui::SidePanel::left("sidebar")
            .resizable(false)
            .exact_width(190.0)
            .show(ctx, |ui| {
                ui.add_space(10.0);
                ui.heading("Open Fix");
                ui.label("security checker");
                ui.add_space(18.0);
                for (tab, label) in [
                    (Tab::Code, "Code"),
                    (Tab::Chat, "AI Chat"),
                    (Tab::Works, "Works"),
                    (Tab::Projects, "Projects"),
                    (Tab::Settings, "Settings"),
                ] {
                    if ui
                        .add_sized([160.0, 38.0], egui::Button::new(label).selected(self.tab == tab))
                        .clicked()
                    {
                        self.tab = tab;
                        if tab == Tab::Works {
                            self.reload_works();
                        }
                    }
                    ui.add_space(4.0);
                }
                ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                    ui.label(&self.status);
                    let (letter, score) = grade(&self.findings);
                    ui.label(format!("Grade {letter} · {score}/100"));
                });
            });

        egui::CentralPanel::default().show(ctx, |ui| match self.tab {
            Tab::Code => self.code_tab(ui),
            Tab::Chat => self.chat_tab(ui),
            Tab::Works => self.works_tab(ui),
            Tab::Projects => self.projects_tab(ui),
            Tab::Settings => self.settings_tab(ui),
        });
    }
}

impl OpenFixApp {
    fn code_tab(&mut self, ui: &mut egui::Ui) {
        ui.heading("Code");
        ui.label("Project folder, one file, or website URL:");
        ui.horizontal(|ui| {
            let response = ui.add_sized(
                [ui.available_width() - 230.0, 34.0],
                egui::TextEdit::singleline(&mut self.target),
            );
            if response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                self.start_scan();
            }
            if ui
                .add_sized([105.0, 34.0], egui::Button::new("Scan"))
                .clicked()
            {
                self.start_scan();
            }
            if ui
                .add_sized([105.0, 34.0], egui::Button::new("Ask AI"))
                .clicked()
            {
                self.tab = Tab::Chat;
            }
        });
        ui.add_space(8.0);

        let (letter, score) = grade(&self.findings);
        ui.horizontal(|ui| {
            ui.heading(format!("{letter}  {score}/100"));
            ui.add(egui::ProgressBar::new(score as f32 / 100.0).desired_width(260.0));
            let count = |level: &str| self.findings.iter().filter(|f| f.level == level).count();
            ui.label(format!(
                "HIGH {} · MEDIUM {} · LOW {}",
                count("HIGH"),
                count("MEDIUM"),
                count("LOW")
            ));
        });
        ui.horizontal(|ui| {
            ui.label("Filter:");
            ui.add_sized(
                [260.0, 28.0],
                egui::TextEdit::singleline(&mut self.filter_text).hint_text("file, problem, text..."),
            );
            for level in [None, Some("HIGH"), Some("MEDIUM"), Some("LOW")] {
                let label = level.unwrap_or("ALL");
                if ui.selectable_label(self.severity_filter == level, label).clicked() {
                    self.severity_filter = level;
                }
            }
            if ui.button("Export JSON report").clicked() {
                self.export_report();
            }
        });
        ui.separator();

        let available = ui.available_size();
        ui.horizontal_top(|ui| {
            // Left: findings or project files.
            ui.vertical(|ui| {
                ui.set_width(380.0);
                ui.horizontal(|ui| {
                    if ui.selectable_label(!self.show_files, "Findings").clicked() {
                        self.show_files = false;
                    }
                    if ui.selectable_label(self.show_files, "Files").clicked() {
                        self.show_files = true;
                    }
                });
                egui::ScrollArea::vertical()
                    .id_salt("left-list")
                    .max_height(available.y - 30.0)
                    .show(ui, |ui| {
                        if self.show_files {
                            if self.files.is_empty() {
                                ui.label("No files. Scan a project folder first.");
                            }
                            let files = self.files.clone();
                            for file in files {
                                let label = file.display().to_string();
                                if ui.selectable_label(self.code_title.ends_with(&label), label).clicked() {
                                    self.selected = None;
                                    self.open_file(&file, 0);
                                }
                            }
                        } else if self.findings.is_empty() {
                            ui.label("No findings. Either the scan is still running, or the code looks clean.");
                        } else {
                            let filter = self.filter_text.to_lowercase();
                            let severity = self.severity_filter;
                            let findings = self.findings.clone();
                            let mut shown = 0usize;
                            for (index, finding) in findings.iter().enumerate() {
                                if severity.is_some_and(|level| finding.level != level) {
                                    continue;
                                }
                                if !filter.is_empty()
                                    && !format!(
                                        "{} {} {}",
                                        finding.description,
                                        finding.path.display(),
                                        finding.advice
                                    )
                                    .to_lowercase()
                                    .contains(&filter)
                                {
                                    continue;
                                }
                                shown += 1;
                                let color = match finding.level {
                                    "HIGH" => egui::Color32::from_rgb(255, 92, 92),
                                    "MEDIUM" => egui::Color32::from_rgb(255, 184, 77),
                                    _ => egui::Color32::from_rgb(138, 180, 255),
                                };
                                let text = format!(
                                    "[{}] {}\n{}:{}",
                                    finding.level,
                                    finding.description,
                                    finding.path.display(),
                                    finding.line
                                );
                                let button = egui::Button::new(
                                    egui::RichText::new(text).color(color).size(13.0),
                                )
                                .selected(self.selected == Some(index));
                                if ui.add_sized([370.0, 58.0], button).clicked() {
                                    self.select_finding(index);
                                }
                                ui.add_space(4.0);
                            }
                            if shown == 0 {
                                ui.label("Nothing matches the filter.");
                            }
                        }
                    });
            });

            ui.separator();

            // Right: the actual code.
            ui.vertical(|ui| {
                ui.set_width((available.x - 410.0).max(320.0));
                ui.strong(&self.code_title);
                if let Some(finding) = self.selected.and_then(|i| self.findings.get(i)) {
                    ui.colored_label(
                        egui::Color32::from_rgb(255, 120, 120),
                        format!("Line {}: {}", finding.line, finding.description),
                    );
                    ui.label(format!("Fix: {}", finding.advice));
                    ui.horizontal(|ui| {
                    if finding.description.starts_with("Незащищённое соединение")
                        && ui.button("Auto-fix: http:// -> https:// in this file").clicked()
                    {
                        self.autofix_http();
                    }
                    if ui.button("Ask AI how to fix this exact error").clicked() {
                        self.chat_input =
                            "Объясни эту ошибку простыми словами и покажи, как именно исправить код на подсвеченной строке."
                                .to_string();
                        self.tab = Tab::Chat;
                        self.send_chat();
                    }
                    });
                }
                ui.add_space(6.0);
                let mut code_scroll = egui::ScrollArea::both()
                    .id_salt("code-view")
                    .max_height(available.y - 120.0);
                if self.scroll_to_error && self.error_line > 8 {
                    code_scroll = code_scroll
                        .vertical_scroll_offset((self.error_line - 8) as f32 * 19.0);
                    self.scroll_to_error = false;
                }
                code_scroll.show(ui, |ui| {
                        if self.code_lines.is_empty() {
                            ui.label("Open a file from Files, or click a finding.");
                        }
                        for (index, line) in self.code_lines.iter().enumerate() {
                            let number = index + 1;
                            let is_error = number == self.error_line;
                            ui.horizontal(|ui| {
                                ui.add_sized(
                                    [48.0, 18.0],
                                    egui::Label::new(
                                        egui::RichText::new(format!("{number:>4}"))
                                            .monospace()
                                            .color(egui::Color32::GRAY),
                                    ),
                                );
                                let mut text = egui::RichText::new(if line.is_empty() { " " } else { line })
                                    .monospace()
                                    .size(13.5);
                                if is_error {
                                    text = text
                                        .background_color(egui::Color32::from_rgb(90, 25, 25))
                                        .color(egui::Color32::WHITE);
                                } else if line.trim_start().starts_with("//")
                                    || line.trim_start().starts_with('#')
                                {
                                    text = text.color(egui::Color32::from_rgb(120, 170, 120));
                                }
                                ui.label(text);
                            });
                        }
                    });
            });
        });
    }

    fn chat_tab(&mut self, ui: &mut egui::Ui) {
        ui.heading("AI Chat");
        ui.label("Ask in your own words. The AI sees the current scan, selected finding and code around it.");
        ui.add_space(8.0);
        let height = (ui.available_height() - 95.0).max(220.0);
        egui::ScrollArea::vertical()
            .id_salt("chat")
            .max_height(height)
            .stick_to_bottom(true)
            .show(ui, |ui| {
                for (is_user, text) in &self.chat {
                    let (label, color) = if *is_user {
                        ("You", egui::Color32::from_rgb(120, 190, 255))
                    } else {
                        ("AI", egui::Color32::from_rgb(140, 230, 160))
                    };
                    ui.colored_label(color, label);
                    ui.label(text);
                    ui.add_space(10.0);
                }
            });
        ui.separator();
        ui.horizontal(|ui| {
            let response = ui.add_sized(
                [ui.available_width() - 120.0, 42.0],
                egui::TextEdit::multiline(&mut self.chat_input)
                    .hint_text("Например: почему эта строка опасна? Как переписать её безопасно? Что такое SQL-инъекция?"),
            );
            let enter = response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if ui
                .add_sized([105.0, 42.0], egui::Button::new("Send"))
                .clicked()
                || enter
            {
                self.send_chat();
            }
        });
    }

    fn works_tab(&mut self, ui: &mut egui::Ui) {
        ui.heading("Works");
        ui.label("Publish the current scanned project as your work.");
        ui.horizontal(|ui| {
            ui.add_sized(
                [420.0, 34.0],
                egui::TextEdit::singleline(&mut self.publish_title).hint_text("Title of your work"),
            );
            if ui.button("Publish current project").clicked() {
                self.publish_work();
            }
            if ui.button("Refresh").clicked() {
                self.reload_works();
            }
        });
        ui.add_space(12.0);
        egui::ScrollArea::vertical().show(ui, |ui| {
            for work in &self.works {
                egui::Frame::group(ui.style()).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.heading(format!("{}", work.grade));
                        ui.vertical(|ui| {
                            ui.strong(&work.title);
                            ui.label(format!(
                                "{} · {}/100 · {}",
                                work.author,
                                work.score,
                                if work.own { "my work" } else { "community" }
                            ));
                            ui.label(&work.note);
                        });
                    });
                });
                ui.add_space(8.0);
            }
        });
    }

    fn projects_tab(&mut self, ui: &mut egui::Ui) {
        ui.heading("Projects");
        ui.label("Recent scan targets. Click one to open and scan it again.");
        ui.add_space(10.0);
        let recent = self.recent.clone();
        for target in recent {
            if ui
                .add_sized([520.0, 38.0], egui::Button::new(&target))
                .clicked()
            {
                self.target = target;
                self.tab = Tab::Code;
                self.start_scan();
            }
            ui.add_space(6.0);
        }
        ui.separator();
        ui.label("Supported: C++, Rust, Python, Go, HTML/JavaScript/TypeScript/PHP, configs, .env, .exe/.dll/.so string analysis, websites by URL.");
    }

    fn settings_tab(&mut self, ui: &mut egui::Ui) {
        ui.heading("Settings");
        ui.horizontal(|ui| {
            ui.label("Theme:");
            if ui.selectable_label(self.dark, "Black").clicked() {
                self.dark = true;
            }
            if ui.selectable_label(!self.dark, "White").clicked() {
                self.dark = false;
            }
        });
        ui.add_space(16.0);
        ui.heading("AI connection");
        ui.label(
            "Without a key, the built-in local assistant answers from your scan and its security knowledge. \
             With an OpenAI-compatible API key, a real model answers any question. \
             If Ollama is running on this computer, Open Fix uses it automatically when no key is set.",
        );
        ui.add_space(8.0);
        egui::Grid::new("ai-settings").num_columns(2).show(ui, |ui| {
            ui.label("API base URL");
            ui.add_sized([460.0, 30.0], egui::TextEdit::singleline(&mut self.api_base));
            ui.end_row();
            ui.label("Model");
            ui.add_sized([460.0, 30.0], egui::TextEdit::singleline(&mut self.api_model));
            ui.end_row();
            ui.label("API key");
            ui.add_sized(
                [460.0, 30.0],
                egui::TextEdit::singleline(&mut self.api_key).password(true),
            );
            ui.end_row();
        });
        ui.add_space(8.0);
        if ui.button("Save AI settings").clicked() {
            save_ai_settings(&self.api_base, &self.api_model, &self.api_key);
            self.status = "AI settings saved on this computer".to_string();
        }
        ui.label("The key is stored only in ~/.open-fix-settings.txt on your computer. Do not publish that file.");
    }
}

fn collect_files(target: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    if target.is_file() {
        files.push(target.to_path_buf());
        return files;
    }
    fn walk(dir: &Path, root: &Path, files: &mut Vec<PathBuf>, depth: usize) {
        if depth > 6 || files.len() >= 500 {
            return;
        }
        let Ok(entries) = std::fs::read_dir(dir) else { return };
        let mut entries: Vec<_> = entries.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if path.is_dir() {
                if ![".git", "target", "node_modules", "build", ".idea"].contains(&name.as_str()) {
                    walk(&path, root, files, depth + 1);
                }
            } else if files.len() < 500 {
                files.push(path.strip_prefix(root).unwrap_or(&path).to_path_buf());
            }
        }
    }
    if target.is_dir() {
        walk(target, target, &mut files, 0);
    }
    files
}

fn settings_path() -> PathBuf {
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home).join(".open-fix-settings.txt")
}

fn load_ai_settings() -> (String, String, String) {
    let mut base = "https://api.openai.com/v1".to_string();
    let mut model = "gpt-4o-mini".to_string();
    let mut key = std::env::var("OPENAI_API_KEY").unwrap_or_default();
    if let Ok(text) = std::fs::read_to_string(settings_path()) {
        for line in text.lines() {
            if let Some(value) = line.strip_prefix("api_base=") {
                base = value.to_string();
            } else if let Some(value) = line.strip_prefix("api_model=") {
                model = value.to_string();
            } else if let Some(value) = line.strip_prefix("api_key=") {
                key = value.to_string();
            }
        }
    }
    (base, model, key)
}

fn save_ai_settings(base: &str, model: &str, key: &str) {
    let text = format!("api_base={base}\napi_model={model}\napi_key={key}\n");
    let _ = std::fs::write(settings_path(), text);
}

// ---------------------------------------------------------------------------
// AI answering: real model when connected, otherwise a local assistant
// that works from the scan context and security knowledge.
// ---------------------------------------------------------------------------

fn ai_answer(
    question: &str,
    context: &str,
    history: &[(bool, String)],
    api_base: &str,
    api_model: &str,
    api_key: &str,
) -> String {
    if !api_key.trim().is_empty() {
        match ask_openai_compatible(question, context, history, api_base, api_model, api_key) {
            Ok(answer) => return answer,
            Err(error) => {
                return format!(
                    "Не смог получить ответ от подключённой модели: {error}\n\nОтвечаю встроенным помощником:\n\n{}",
                    local_ai_answer(question, context)
                );
            }
        }
    }
    if let Some(answer) = ask_ollama(question, context) {
        return answer;
    }
    local_ai_answer(question, context)
}

fn system_prompt(context: &str) -> String {
    format!(
        "Ты ИИ-помощник внутри программы Open Fix. Отвечай на языке пользователя, понятно и по делу. \
         Помогай с кодом, ошибками, безопасностью и программированием. Если вопрос про выбранную находку, \
         объясни опасность и покажи исправленный код. Не выдумывай содержимое файлов, которого нет в контексте.\n\n\
         Контекст текущего скана:\n{context}"
    )
}

fn ask_openai_compatible(
    question: &str,
    context: &str,
    history: &[(bool, String)],
    api_base: &str,
    api_model: &str,
    api_key: &str,
) -> Result<String, String> {
    let mut messages = format!(
        "{{\"role\":\"system\",\"content\":\"{}\"}}",
        json_escape(&system_prompt(context))
    );
    for (is_user, text) in history {
        messages.push_str(&format!(
            ",{{\"role\":\"{}\",\"content\":\"{}\"}}",
            if *is_user { "user" } else { "assistant" },
            json_escape(text)
        ));
    }
    messages.push_str(&format!(
        ",{{\"role\":\"user\",\"content\":\"{}\"}}",
        json_escape(question)
    ));
    let payload = format!(
        "{{\"model\":\"{}\",\"messages\":[{}],\"temperature\":0.4}}",
        json_escape(api_model),
        messages
    );
    let url = format!("{}/chat/completions", api_base.trim_end_matches('/'));
    let output = run_curl_json(&url, Some(api_key), &payload, 60)?;
    json_field(&output, "content").ok_or_else(|| {
        let message = json_field(&output, "message").unwrap_or_else(|| "empty answer".to_string());
        message
    })
}

fn ask_ollama(question: &str, context: &str) -> Option<String> {
    let tags = Command::new("curl")
        .args(["-s", "-m", "2", "http://127.0.0.1:11434/api/tags"])
        .output()
        .ok()?;
    let tags = String::from_utf8(tags.stdout).ok()?;
    let model = json_field(&tags, "name")?;
    let prompt = format!("{}\n\nВопрос пользователя: {question}", system_prompt(context));
    let payload = format!(
        "{{\"model\":\"{}\",\"prompt\":\"{}\",\"stream\":false}}",
        json_escape(&model),
        json_escape(&prompt)
    );
    let output = run_curl_json("http://127.0.0.1:11434/api/generate", None, &payload, 120).ok()?;
    json_field(&output, "response")
}

fn run_curl_json(url: &str, api_key: Option<&str>, payload: &str, timeout: u32) -> Result<String, String> {
    let mut command = Command::new("curl");
    command.args([
        "-s",
        "-m",
        &timeout.to_string(),
        "-H",
        "Content-Type: application/json",
    ]);
    if let Some(key) = api_key {
        command.args(["-H", &format!("Authorization: Bearer {key}")]);
    }
    command.args(["-d", "@-", url]);
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    if let Some(stdin) = child.stdin.as_mut() {
        let _ = stdin.write_all(payload.as_bytes());
    }
    let output = child.wait_with_output().map_err(|e| e.to_string())?;
    String::from_utf8(output.stdout).map_err(|e| e.to_string())
}

/// Pull one string field out of JSON, decoding the usual escapes.
fn json_field(json: &str, field: &str) -> Option<String> {
    let needle = format!("\"{field}\":\"");
    let start = json.find(&needle)? + needle.len();
    let rest = &json[start..];
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => return Some(out),
            '\\' => match chars.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('r') => {}
                Some('u') => {
                    let hex: String = chars.by_ref().take(4).collect();
                    if let Ok(code) = u32::from_str_radix(&hex, 16) {
                        if let Some(decoded) = char::from_u32(code) {
                            out.push(decoded);
                        }
                    }
                }
                Some(other) => out.push(other),
                None => break,
            },
            _ => out.push(ch),
        }
    }
    None
}

fn local_ai_answer(question: &str, context: &str) -> String {
    let q = question.to_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| q.contains(w));

    // Direct questions about the selected finding / current scan.
    if has(&["исправ", "почин", "fix", "перепис", "безопасно", "как надо", "пример кода"]) {
        return fix_answer(context);
    }
    if has(&["почему", "опасн", "что не так", "что это", "объясни", "расскажи про эту", "эта ошибка", "эту ошибку", "эта строка", "эту строку"]) {
        if let Some(topic) = knowledge_topic(&q) {
            return topic.to_string();
        }
        return format!(
            "Разбираю по твоему скану.\n\n{context}\n\n\
             Смысл такой: сканер нашёл место, где данные или память используются без достаточной проверки. \
             Совет сканера в контексте выше — это направление исправления. \
             Если хочешь, спроси «покажи исправленный код», и я дам конкретную замену. \
             Для совсем свободных вопросов подключи модель в Settings или запусти Ollama."
        );
    }
    if has(&["оценк", "grade", "балл", "score", "почему f", "почему a", "почему b", "почему c", "почему d"]) {
        return format!(
            "Оценка: старт 100, HIGH −25, MEDIUM −10, LOW −3. A=90–100, B=75–89, C=60–74, D=40–59, E=20–39, F ниже 20.\n\n{context}\n\n\
             Быстрее всего оценка растёт, если чинить сначала HIGH, потом MEDIUM. После исправления нажми Scan ещё раз."
        );
    }
    if has(&["привет", "hello", "здравствуй"]) {
        return format!(
            "Привет! Я вижу твой проект и могу разбирать ошибки прямо по коду.\n\n{context}\n\n\
             Спроси, например: «почему эта строка опасна?», «покажи исправленный код», «что такое SQL-инъекция?» или задай свой вопрос про программирование."
        );
    }
    if has(&["опублик", "publish", "works", "работ"]) {
        return "Открой вкладку Works, напиши название и нажми Publish current project. Текущий проект просканируется, и карточка с оценкой появится в списке. Свои работы хранятся на твоём компьютере; чужие пока примеры, общего сервера ещё нет.".to_string();
    }
    if has(&["сканир", "scan", "провер", "как пользоваться", "как работает"]) {
        return "Во вкладке Code введи путь к папке проекта, одному файлу или адрес сайта и нажми Scan. Слева появятся находки и файлы проекта, справа — настоящий код. Клик по находке подсвечивает плохую строку, а я в чате вижу эту находку и могу объяснить исправление.".to_string();
    }
    if let Some(topic) = knowledge_topic(&q) {
        return topic.to_string();
    }

    // A real attempt at a free-form answer from context, plus an
    // honest note about the limit of the built-in assistant.
    format!(
        "Понял вопрос: «{question}».\n\nЧто я вижу по твоему проекту:\n{context}\n\n\
         Встроенный помощник без подключённой модели лучше всего отвечает про этот скан, выбранную ошибку и темы безопасности/программирования: \
         SQL-инъекции, XSS, буферы, токены, пароли, HTTPS, CORS, хеши, указатели, функции, классы, Git и т.д. \
         Уточни вопрос в эту сторону — или подключи API-ключ в Settings / запусти Ollama, и тогда я отвечу на любой вопрос настоящей моделью, с этим же контекстом кода."
    )
}

fn fix_answer(context: &str) -> String {
    let lower = context.to_lowercase();
    let example = if lower.contains("strcpy") || lower.contains("sprintf") || lower.contains("буфера") {
        "\n\nБезопасная замена:\n```cpp\nstd::string name = input;               // вместо char buffer + strcpy\nstd::string text = \"Welcome, \" + name;  // вместо sprintf\n```\nЕсли нужен именно буфер: проверяй длину и используй std::snprintf с размером буфера."
    } else if lower.contains("sql") {
        "\n\nБезопасная замена:\n```cpp\n// SQL и данные отдельно: prepared statement с параметром\nauto stmt = db.prepare(\"SELECT * FROM users WHERE name = ?\");\nstmt.bind(1, user);\n```\nНикогда не склеивай запрос с вводом пользователя через + или format."
    } else if lower.contains("секрет") || lower.contains("парол") || lower.contains("токен") || lower.contains("secret") {
        "\n\nБезопасная замена:\n```cpp\nconst char* token = std::getenv(\"API_TOKEN\");\nif (!token) { /* ошибка: токен не задан */ }\n```\nСам секрет положи в переменную окружения или .env вне репозитория. Если токен уже был в Git — отзови его и выпусти новый, удаление строки из кода его не спасает."
    } else if lower.contains("http://") {
        "\n\nЗамена: http:// → https:// во всех адресах. По http данные, пароли и cookies идут открыто и их можно перехватить или подменить."
    } else if lower.contains("shell") || lower.contains("system") || lower.contains("команд") {
        "\n\nБезопасный подход: не собирай shell-команду из ввода. Вызывай программу напрямую с отдельными аргументами, а ввод проверяй по белому списку разрешённых значений."
    } else if lower.contains("rand") {
        "\n\nБезопасная замена:\n```cpp\nstd::random_device rd;\nstd::mt19937 gen(rd());\n```\nДля токенов и паролей бери криптографический генератор операционной системы, обычный rand предсказуем."
    } else if lower.contains("md5") || lower.contains("sha1") || lower.contains("хеш") {
        "\n\nДля паролей: Argon2id или bcrypt, у каждого пользователя своя соль. MD5/SHA1 быстрые и сломанные — перебор по ним дешёвый."
    } else if lower.contains("scanf") {
        "\n\nБезопасная замена:\n```cpp\nstd::string name;\nstd::getline(std::cin, name);  // вместо scanf(\"%s\", buffer)\n```"
    } else if lower.contains("xss") || lower.contains("innerhtml") {
        "\n\nБезопасная замена:\n```js\nelement.textContent = userText;  // вместо innerHTML с чужим текстом\n```\nЕсли нужен именно HTML — пропускай его через проверенный sanitizer, например DOMPurify."
    } else if lower.contains("unwrap") || lower.contains("expect") {
        "\n\nБезопасная замена в Rust: обработай ошибку через match или оператор ?, а не unwrap. unwrap в боевом коде = падение программы на неожиданных данных."
    } else if lower.contains("unsafe") {
        "\n\nВ Rust unsafe не запрещён, но каждый такой блок надо обосновать: какие инварианты ты гарантируешь вручную. Сначала попробуй безопасную альтернативу из стандартной библиотеки."
    } else {
        "\n\nТочный пример кода зависит от строки. Кликни находку во вкладке Code, чтобы я видел код вокруг ошибки, и спроси ещё раз."
    };
    format!(
        "Исправляем по шагам:\n\n{context}\n\n\
         1. Открой подсвеченную строку во вкладке Code.\n\
         2. Примени замену ниже вместо опасного места, не трогая остальную логику.\n\
         3. Собери проект и проверь, что программа работает как раньше.\n\
         4. Нажми Scan ещё раз: находка должна исчезнуть, оценка вырасти.{example}"
    )
}

/// Built-in knowledge: security and programming topics a user is
/// likely to ask about in free form.
fn knowledge_topic(q: &str) -> Option<&'static str> {
    let topics: &[(&[&str], &str)] = &[
        (&["sql"], "SQL-инъекция: ввод пользователя попадает прямо в текст SQL-запроса, и атакующий может дописать свою команду, например ' OR '1'='1. Лечение одно: prepared statements с параметрами (?), где данные никогда не становятся частью запроса. Склейка строк и format! для SQL — всегда ошибка."),
        (&["xss", "innerhtml"], "XSS: чужой текст вставляется в страницу как HTML/скрипт и выполняется в браузере жертвы. Лечение: выводи текст через textContent, а если нужен HTML — чисти его sanitizer-ом типа DOMPurify. Никогда не вставляй ввод пользователя в innerHTML как есть."),
        (&["csrf"], "CSRF: вредный сайт заставляет твой браузер отправить запрос на сайт, где ты залогинен, вместе с твоими cookies. Защита: SameSite cookies, CSRF-токены в формах и проверка Origin на сервере."),
        (&["cors"], "CORS: правила, каким сайтам браузер разрешает читать ответы твоего API. Access-Control-Allow-Origin: * на API с авторизацией — дыра: любой сайт сможет читать данные от имени пользователя. Указывай конкретные доверенные домены."),
        (&["токен", "token", "api key", "api-ключ", "секрет"], "Токен — это пароль программы. Правила: не писать в код и не коммитить в Git; хранить в переменных окружения или секрет-хранилище; давать минимальные права; если утёк — сразу отзывать и выпускать новый. Токен в localStorage сайта уязвим к XSS, безопаснее HttpOnly cookie."),
        (&["парол", "password"], "Пароли нельзя хранить открыто или в MD5/SHA1. Правильно: Argon2id или bcrypt + уникальная соль на пользователя. Проверка пароля — сравнением хешей, а не расшифровкой: восстановить исходный пароль из базы должно быть невозможно."),
        (&["хеш", "hash", "md5", "sha"], "Хеш — односторонний отпечаток данных. Для целостности файлов подходят SHA-256 и выше. Для паролей нужны медленные Argon2/bcrypt с солью. MD5 и SHA1 сломаны: коллизии и быстрый перебор делают их непригодными для безопасности."),
        (&["https", "tls", "ssl", "сертификат"], "HTTPS = HTTP внутри зашифрованного TLS. Без него пароли, cookies и данные видны всем по пути и их можно подменить. Отключать проверку сертификата (InsecureSkipVerify, verify=False) нельзя: это убирает защиту от подмены сервера."),
        (&["буфер", "buffer", "переполнен", "strcpy"], "Переполнение буфера: запись длиннее выделенной памяти затирает соседние данные, вплоть до захвата управления программой. В C++ лечится std::string и std::vector вместо char-массивов, а где буфер нужен — проверкой длины и snprintf с размером."),
        (&["указател", "pointer"], "Указатель хранит адрес памяти. Опасности: висячий указатель на освобождённую память, выход за границы, утечки. В современном C++ вместо сырых указателей-владельцев используют std::unique_ptr и std::shared_ptr, а в Rust за этим следит borrow checker."),
        (&["памят", "memory", "утечк", "leak"], "Утечка памяти: выделил и забыл освободить, программа со временем съедает всё. В C++ лечение — RAII: std::unique_ptr, std::vector, std::string сами освобождают память. В Rust память освобождается автоматически по владению."),
        (&["функци", "function"], "Функция — именованный кусок кода: принимает вход (параметры), делает работу, возвращает результат. Хорошая функция делает одну вещь, имеет понятное имя и не зависит от скрытого глобального состояния. Длинную функцию на 200 строк лучше разрезать на несколько маленьких."),
        (&["класс", "class", "структур", "struct", "объект", "oop", "ооп"], "Класс/структура объединяет данные и функции, которые с ними работают. Поля лучше прятать (private) и давать доступ через методы, чтобы объект нельзя было привести в сломанное состояние снаружи. В Rust то же самое делают struct + impl, без наследования."),
        (&["переменн", "variable"], "Переменная — именованное место для значения с типом: int, std::string, bool. Тип говорит компилятору, что внутри и что с этим можно делать. Хорошее имя переменной объясняет смысл: user_count лучше, чем x."),
        (&["цикл", "loop", "for ", "while"], "Цикл повторяет код: for — когда известно количество повторений, while — пока условие истинно. Главные ошибки: бесконечный цикл (условие никогда не становится ложным) и выход за границу массива на последней итерации."),
        (&["массив", "array", "vector", "вектор", "список", "list"], "Массив/вектор — ряд элементов одного типа с доступом по индексу от 0. В C++ бери std::vector вместо сырого массива: он сам следит за размером. Доступ за границу — классический источник падений и дыр; проверяй индекс или используй .at()."),
        (&["git", "гит", "коммит", "commit", "репозитор"], "Git хранит историю проекта коммитами. Базовый цикл: изменил код → git add → git commit -m \"что сделал\" → git push. Секреты в коммиты попадать не должны: даже удалённый потом токен остаётся в истории, его надо отзывать."),
        (&["rust", "раст"], "Rust: язык с безопасностью памяти без сборщика мусора. Владение (ownership) и borrow checker на этапе компиляции ловят висячие указатели и гонки данных. Цена — строгий компилятор, который поначалу ругается много, но по делу."),
        (&["c++", "cpp", "си++"], "C++: быстрый и мощный, но память и границы массивов — на тебе. Современный стиль: std::string, std::vector, умные указатели, RAII, никаких strcpy/sprintf/сырых new. Тогда большинство классических дыр просто не появляется."),
        (&["python", "питон"], "Python: простой синтаксис, огромная библиотека. Опасные места: eval/exec на чужих данных, pickle.loads из сети, shell=True с вводом пользователя, debug=True в проде. Всё это Open Fix ищет в скане."),
        (&["javascript", "js ", "джаваскрипт"], "JavaScript в браузере: главные дыры — XSS через innerHTML, токены в localStorage, eval на чужих данных, http вместо https. На сервере (Node) добавляются инъекции в shell и SQL, как везде."),
        (&["api", "апи"], "API — договор, как программы общаются: какие запросы можно слать и что придёт в ответ. У веб-API это обычно HTTP + JSON. Ключи API — секреты: не в код, не в Git, только в окружение или секрет-хранилище."),
        (&["json"], "JSON — текстовый формат данных: объекты {\"ключ\": значение}, массивы, строки, числа, true/false/null. Им обмениваются программы и API. Парсить JSON надо библиотекой, а не склейкой строк, иначе легко получить битый или опасный результат."),
        (&["компилятор", "compiler", "сборк", "build", "link.exe", "линкер"], "Сборка: компилятор переводит каждый файл в объектный код, линкер склеивает их и библиотеки в программу. Ошибка link.exe not found на Windows значит, что не установлен MSVC-линкер: ставится через Build Tools for Visual Studio с workload Desktop development with C++."),
        (&["ошибка компиляции", "не компилируется", "compile error"], "Читай первую ошибку компилятора, а не последнюю: остальные часто её последствия. В ней есть файл, строка и что ожидали увидеть. Исправь одну, пересобери, повтори. Если непонятно — скинь мне текст ошибки и строку кода."),
        (&["тест", "test", "юнит"], "Тесты проверяют, что код делает то, что задумано, и не ломается при изменениях. Начни с главного сценария и граничных случаев: пустой ввод, максимум, ошибка. В Rust тесты запускаются cargo test, в C++ часто берут GoogleTest или Catch2."),
        (&["отлад", "debug", "дебаг", "падает", "краш", "crash"], "Отладка по шагам: 1) воспроизведи падение надёжно; 2) найди точную строку — отладчик или печать значений; 3) проверь входные данные на этой строке: пусто, ноль, выход за границу; 4) исправь причину, а не симптом; 5) добавь тест на этот случай."),
        (&["шифр", "encrypt", "криптограф"], "Шифрование прячет данные ключом; хеширование — односторонний отпечаток, это разные вещи. Своё шифрование изобретать нельзя: бери проверенные алгоритмы и библиотеки (AES-GCM, ChaCha20-Poly1305), ключи храни отдельно от данных."),
        (&["аутентификац", "авторизац", "auth", "логин", "login"], "Аутентификация — кто ты (логин/пароль, 2FA). Авторизация — что тебе разрешено. Частая дыра: проверили логин, но не проверили права на конкретный объект, и пользователь меняет id в запросе и видит чужие данные."),
        (&["cookie", "куки"], "Cookie — маленькие данные, которые сайт хранит в браузере. Для сессий нужны флаги: HttpOnly (недоступна скриптам), Secure (только https), SameSite (защита от CSRF). Без них cookie легко украсть через XSS или по открытому http."),
        (&["csp", "content-security"], "Content-Security-Policy — заголовок, который говорит браузеру, откуда можно грузить скрипты и стили. Строгий CSP сильно режет ущерб от XSS: даже вставленный чужой скрипт не выполнится, если его источника нет в списке."),
    ];
    for (keywords, answer) in topics {
        if keywords.iter().any(|k| q.contains(k)) {
            return Some(answer);
        }
    }
    None
}

/// Open the native Open Fix window.
pub fn run_gui_app(initial_target: &str) {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Open Fix")
            .with_inner_size([1280.0, 820.0])
            .with_min_inner_size([900.0, 600.0]),
        ..Default::default()
    };
    let initial_target = initial_target.to_string();
    let result = eframe::run_native(
        "Open Fix",
        options,
        Box::new(move |_cc| Ok(Box::new(OpenFixApp::new(&initial_target)))),
    );
    if let Err(error) = result {
        println!("Could not open the Open Fix window: {error}");
        println!("Try the terminal shell instead: cargo run -- --term .");
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_ai_answers_free_form_topics() {
        let answer = local_ai_answer("Что такое SQL-инъекция и как от неё защититься?", "Оценка F");
        assert!(answer.contains("prepared statements"), "{answer}");
        let answer = local_ai_answer("расскажи про указатели", "");
        assert!(answer.contains("unique_ptr"), "{answer}");
    }

    #[test]
    fn local_ai_fix_uses_scan_context() {
        let context = "Выбранная находка: [HIGH] Опасная C-функция strcpy, буфера в файле main.cpp:10. Совет сканера: std::string";
        let answer = local_ai_answer("как исправить эту ошибку?", context);
        assert!(answer.contains("std::string name"), "{answer}");
        assert!(answer.contains("main.cpp:10"), "{answer}");
    }

    #[test]
    fn json_field_decodes_escapes() {
        let json = r#"{"choices":[{"message":{"content":"line1\nline2 \"quoted\""}}]}"#;
        assert_eq!(json_field(json, "content").unwrap(), "line1\nline2 \"quoted\"");
        assert!(json_field(json, "missing").is_none());
    }

    #[test]
    fn collect_files_skips_build_dirs() {
        let dir = std::env::temp_dir().join("open-fix-collect-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::create_dir_all(dir.join("target")).unwrap();
        std::fs::write(dir.join("src/main.rs"), "fn main() {}").unwrap();
        std::fs::write(dir.join("target/junk.rs"), "junk").unwrap();
        let files = collect_files(&dir);
        assert_eq!(files, vec![PathBuf::from("src/main.rs")]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
