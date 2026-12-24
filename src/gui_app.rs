//! The normal graphical interface.
//!
//! `--gui` starts a tiny local server on 127.0.0.1 and opens the
//! dashboard in the browser: real buttons, inputs and cards, the
//! same on Windows, Linux and macOS, without a heavy GUI crate.
//! The terminal shell is still there as `--term`.
//!
//! Tabs, all of them working functions, not decoration:
//! - Code: scan a project/file/site, click a finding, see the real
//!   code around the error with the bad line highlighted.
//! - AI Chat: a full chat with the built-in assistant. It knows the
//!   last scan and the selected finding, explains errors, writes fix
//!   steps, and reacts to YouTube links (title/author via oEmbed).
//!   It is a local rule-based assistant, not a cloud model: no API
//!   key, nothing leaves the computer except the YouTube lookup.
//! - Works: publish the current scan and browse works.
//! - Banks: check a bank site URL and get the safety checklist.
//! - Projects: presets and recent scans.
//! - Settings: themes.
//!
//! The server only listens on localhost, so nobody from the network
//! can ask it to scan your files.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;

use crate::{
    grade, json_escape, sample_works, scan_path, scan_url, works_load, works_save, Finding, Work,
};

/// Start the GUI and open it in the default browser.
pub fn run_gui_app(initial_target: &str) {
    let listener = match bind_first_free_port() {
        Some(listener) => listener,
        None => {
            println!("Could not start the GUI: ports 7878-7888 are busy.");
            return;
        }
    };
    let port = listener.local_addr().map(|a| a.port()).unwrap_or(7878);
    let url = format!("http://127.0.0.1:{port}/?target={}", url_encode(initial_target));
    println!("Open Fix GUI: {url}");
    println!("Keep this window open. Press Ctrl+C to stop the GUI.");
    open_browser(&url);

    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        handle_request(&mut stream);
    }
}

fn bind_first_free_port() -> Option<TcpListener> {
    (7878..=7888).find_map(|port| TcpListener::bind(("127.0.0.1", port)).ok())
}

fn open_browser(url: &str) {
    let result = if cfg!(target_os = "windows") {
        Command::new("cmd").args(["/C", "start", "", url]).spawn()
    } else if cfg!(target_os = "macos") {
        Command::new("open").arg(url).spawn()
    } else {
        Command::new("xdg-open").arg(url).spawn()
    };
    if result.is_err() {
        println!("Open this link in your browser: {url}");
    }
}

fn handle_request(stream: &mut std::net::TcpStream) {
    let mut buffer = [0u8; 16384];
    let Ok(read) = stream.read(&mut buffer) else { return };
    let request = String::from_utf8_lossy(&buffer[..read]);
    let path = request
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("/")
        .to_string();

    let (content_type, body) = route(&path);
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(response.as_bytes());
}

fn route(path: &str) -> (&'static str, String) {
    let json = "application/json; charset=utf-8";
    if let Some(query) = path.strip_prefix("/api/scan?") {
        (json, scan_to_json(&param(query, "target")))
    } else if let Some(query) = path.strip_prefix("/api/file?") {
        (json, file_to_json(query))
    } else if path.starts_with("/api/works") {
        (json, works_json())
    } else if let Some(query) = path.strip_prefix("/api/publish?") {
        (json, publish_json(query))
    } else if let Some(query) = path.strip_prefix("/api/chat?") {
        (json, chat_json(query))
    } else {
        ("text/html; charset=utf-8", GUI_HTML.to_string())
    }
}

fn param(query: &str, name: &str) -> String {
    let prefix = format!("{name}=");
    query
        .split('&')
        .find_map(|pair| pair.strip_prefix(&prefix))
        .map(url_decode)
        .unwrap_or_default()
}

fn scan_target(target: &str) -> Result<Vec<Finding>, String> {
    let target = target.trim();
    let target = if target.is_empty() { "." } else { target };
    if target.starts_with("http://") || target.starts_with("https://") {
        scan_url(target)
    } else {
        let root = PathBuf::from(target);
        if root.exists() {
            Ok(scan_path(&root))
        } else {
            Err(format!("Path not found: {target}"))
        }
    }
}

fn scan_to_json(target: &str) -> String {
    let target = if target.trim().is_empty() { "." } else { target.trim() };
    match scan_target(target) {
        Ok(findings) => findings_json(target, &findings),
        Err(message) => format!(
            "{{\"error\":\"{}\",\"target\":\"{}\"}}",
            json_escape(&message),
            json_escape(target)
        ),
    }
}

fn findings_json(target: &str, findings: &[Finding]) -> String {
    let (letter, score) = grade(findings);
    let count = |level: &str| findings.iter().filter(|f| f.level == level).count();
    let mut out = format!(
        "{{\"target\":\"{}\",\"grade\":\"{letter}\",\"score\":{score},\"high\":{},\"medium\":{},\"low\":{},\"findings\":[",
        json_escape(target),
        count("HIGH"),
        count("MEDIUM"),
        count("LOW")
    );
    for (index, finding) in findings.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"level\":\"{}\",\"file\":\"{}\",\"line\":{},\"description\":\"{}\",\"advice\":\"{}\",\"context\":\"{}\"}}",
            json_escape(finding.level),
            json_escape(&finding.path.to_string_lossy()),
            finding.line,
            json_escape(finding.description),
            json_escape(finding.advice),
            json_escape(&finding.context)
        ));
    }
    out.push_str("]}");
    out
}

/// The Code tab: real file content around the error line.
fn file_to_json(query: &str) -> String {
    let root = param(query, "root");
    let file = param(query, "file");
    let line: usize = param(query, "line").parse().unwrap_or(1);
    // The scan target can be a folder or one file, and finding paths
    // are relative to it, so try the sensible combinations.
    let root_path = PathBuf::from(&root);
    let candidates = [
        PathBuf::from(&file),
        root_path.join(&file),
        root_path.parent().map(|p| p.join(&file)).unwrap_or_default(),
        root_path.clone(),
    ];
    let path = candidates
        .into_iter()
        .find(|candidate| candidate.is_file())
        .unwrap_or_else(|| PathBuf::from(&file));
    let content = match std::fs::read_to_string(&path) {
        Ok(content) => content,
        Err(_) => {
            return format!(
                "{{\"error\":\"Could not open {}\"}}",
                json_escape(&path.to_string_lossy())
            )
        }
    };
    let lines: Vec<&str> = content.lines().collect();
    let start = line.saturating_sub(12).max(1);
    let end = (line + 12).min(lines.len().max(1));
    let mut out = format!(
        "{{\"file\":\"{}\",\"errorLine\":{line},\"total\":{},\"lines\":[",
        json_escape(&path.to_string_lossy()),
        lines.len()
    );
    for number in start..=end {
        if number > start {
            out.push(',');
        }
        let text = lines.get(number - 1).copied().unwrap_or("");
        out.push_str(&format!(
            "{{\"n\":{number},\"text\":\"{}\"}}",
            json_escape(text)
        ));
    }
    out.push_str("]}");
    out
}

fn works_json() -> String {
    let mut works = works_load();
    works.extend(sample_works());
    works_list_json(&works)
}

fn works_list_json(works: &[Work]) -> String {
    let mut out = String::from("{\"works\":[");
    for (index, work) in works.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"title\":\"{}\",\"author\":\"{}\",\"grade\":\"{}\",\"score\":{},\"note\":\"{}\",\"own\":{}}}",
            json_escape(&work.title),
            json_escape(&work.author),
            work.grade,
            work.score,
            json_escape(&work.note),
            work.own
        ));
    }
    out.push_str("]}");
    out
}

fn publish_json(query: &str) -> String {
    let title = param(query, "title");
    let target = param(query, "target");
    if title.trim().is_empty() {
        return "{\"error\":\"Give your work a title first\"}".to_string();
    }
    let findings = match scan_target(&target) {
        Ok(findings) => findings,
        Err(message) => return format!("{{\"error\":\"{}\"}}", json_escape(&message)),
    };
    let (letter, score) = grade(&findings);
    let mut works = works_load();
    works.retain(|w| w.title != title);
    works.push(Work {
        title: title.clone(),
        author: std::env::var("USER")
            .or_else(|_| std::env::var("USERNAME"))
            .unwrap_or_else(|_| "me".to_string()),
        grade: letter,
        score,
        note: format!("Checked by Open Fix, {} problems", findings.len()),
        own: true,
    });
    works_save(&works);
    let mut all = works;
    all.extend(sample_works());
    works_list_json(&all)
}

// ---------------------------------------------------------------------------
// AI Chat: a built-in local assistant. It knows the last scan and the
// selected finding (the page sends them as context), explains errors,
// gives concrete fix steps with code, and reacts to YouTube links by
// looking up the video title and author.
// ---------------------------------------------------------------------------

fn chat_json(query: &str) -> String {
    let message = param(query, "message");
    let context = param(query, "context");
    let answer = ai_answer(&message, &context);
    format!("{{\"answer\":\"{}\"}}", json_escape(&answer))
}

fn ai_answer(message: &str, context: &str) -> String {
    let text = message.trim();
    let lower = text.to_lowercase();

    if let Some(url) = find_youtube_url(text) {
        return youtube_reaction(&url, context);
    }
    if lower.contains("исправ") || lower.contains("fix") || lower.contains("ошиб") || lower.contains("error") {
        return fix_answer(context);
    }
    if lower.contains("оценк") || lower.contains("grade") || lower.contains("score") || lower.contains("балл") {
        return format!(
            "Оценка считается так: старт 100 баллов, HIGH минус 25, MEDIUM минус 10, LOW минус 3. \
             A = 90–100, B = 75–89, C = 60–74, D = 40–59, E = 20–39, F = ниже 20.\n\n{}",
            context_summary(context)
        );
    }
    if lower.contains("привет") || lower.contains("hello") || lower.contains("hi") {
        return "Привет! Я встроенный ИИ Open Fix. Я вижу твой последний скан и выбранную находку. \
                Спроси меня «как исправить эту ошибку», «что значит эта оценка» — или скинь ссылку на YouTube, я посмотрю, что за видео, и скажу, что из него можно проверить в твоём проекте."
            .to_string();
    }
    if lower.contains("банк") || lower.contains("bank") {
        return "Про банки: открой вкладку Banks, вставь адрес сайта банка и нажми Check. Я проверю HTTPS, защитные заголовки и cookies. \
                И главное правило: настоящий банк никогда не просит пароль, код из SMS или CVV в чате, письме или по телефону."
            .to_string();
    }
    if lower.contains("work") || lower.contains("работ") || lower.contains("опублик") || lower.contains("publish") {
        return "Опубликовать работу можно во вкладке Works: напиши название, я просканирую текущий проект и добавлю карточку с оценкой в список. \
                Чужие работы пока примеры — общего сервера ещё нет, твои работы хранятся у тебя на компьютере."
            .to_string();
    }
    if lower.contains("сканир") || lower.contains("scan") || lower.contains("провер") {
        return format!(
            "Чтобы просканировать: вкладка Code, введи путь к проекту, файлу .exe или адрес сайта и нажми Scan. \
             Потом кликни по любой находке — покажу код вокруг ошибки и подсвечу плохую строку.\n\n{}",
            context_summary(context)
        );
    }
    format!(
        "Понял тебя. Я локальный ИИ внутри Open Fix, поэтому лучше всего я отвечаю про твой проект и его ошибки.\n\n{}\n\n\
         Попробуй спросить:\n• «Как исправить эту ошибку?»\n• «Что значит эта оценка?»\n• Скинь ссылку на YouTube — отреагирую на видео и скажу, что проверить в коде.",
        context_summary(context)
    )
}

fn context_summary(context: &str) -> String {
    if context.trim().is_empty() {
        "Сейчас у меня нет данных скана. Запусти Scan во вкладке Code, и я буду отвечать по твоим находкам.".to_string()
    } else {
        format!("По твоему скану: {context}")
    }
}

/// Concrete fix steps for the selected finding, with a code example
/// picked by the kind of problem.
fn fix_answer(context: &str) -> String {
    if context.trim().is_empty() {
        return "Сначала запусти Scan во вкладке Code и кликни по находке — тогда я покажу код вокруг ошибки и дам точные шаги исправления именно для неё.".to_string();
    }
    let lower = context.to_lowercase();
    let example = if lower.contains("strcpy") || lower.contains("sprintf") || lower.contains("буфера") {
        "\n\nПример безопасной замены:\n```cpp\nstd::string name = input;              // вместо char buffer + strcpy\nstd::string text = \"Welcome, \" + name; // вместо sprintf\n```"
    } else if lower.contains("sql") {
        "\n\nПример безопасной замены:\n```cpp\n// Не склеивай SQL со вводом. Используй prepared statement:\nauto stmt = db.prepare(\"SELECT * FROM users WHERE name = ?\");\nstmt.bind(1, user);\n```"
    } else if lower.contains("секрет") || lower.contains("парол") || lower.contains("токен") || lower.contains("secret") {
        "\n\nПример безопасной замены:\n```cpp\nconst char* token = std::getenv(\"API_TOKEN\"); // секрет в переменной окружения, не в коде\n```\nИ отзови старый токен, если он уже попал в репозиторий."
    } else if lower.contains("http://") || lower.contains("https") {
        "\n\nЗамена простая: http:// → https:// во всех адресах, чтобы данные не шли открыто."
    } else if lower.contains("shell") || lower.contains("команд") || lower.contains("system") {
        "\n\nПример безопасной замены:\n```cpp\n// Не собирай команду из ввода пользователя.\n// Вызывай программу напрямую с отдельными аргументами,\n// а ввод проверяй по белому списку.\n```"
    } else if lower.contains("rand") {
        "\n\nПример безопасной замены:\n```cpp\nstd::random_device rd;\nstd::mt19937 gen(rd()); // для токенов лучше криптографический генератор ОС\n```"
    } else if lower.contains("md5") || lower.contains("sha1") || lower.contains("хеш") {
        "\n\nДля паролей используй Argon2 или bcrypt с солью. MD5 и SHA1 для паролей сломаны."
    } else if lower.contains("scanf") {
        "\n\nПример безопасной замены:\n```cpp\nstd::string name;\nstd::getline(std::cin, name); // вместо scanf(\"%s\", buffer)\n```"
    } else if lower.contains("xss") || lower.contains("innerhtml") {
        "\n\nПример безопасной замены:\n```js\nelement.textContent = userText; // вместо innerHTML с чужим текстом\n```"
    } else {
        ""
    };
    format!(
        "Разбираем твою находку.\n\n{context}\n\nКак исправить по шагам:\n\
         1. Открой файл на указанной строке, во вкладке Code плохая строка уже подсвечена.\n\
         2. Примени совет из находки — он написан именно под эту проблему.\n\
         3. Запусти Scan ещё раз и проверь, что находка исчезла, а оценка выросла.{example}"
    )
}

fn find_youtube_url(text: &str) -> Option<String> {
    for word in text.split_whitespace() {
        let clean = word.trim_matches(|c| c == '<' || c == '>' || c == '"' || c == '\'');
        if clean.contains("youtube.com/watch")
            || clean.contains("youtu.be/")
            || clean.contains("youtube.com/shorts/")
            || clean.contains("youtube.com/live/")
        {
            return Some(clean.to_string());
        }
    }
    None
}

/// React to a YouTube link: look up title/author through the public
/// oEmbed endpoint, then tie it back to the user's project.
fn youtube_reaction(url: &str, context: &str) -> String {
    let oembed = format!(
        "https://www.youtube.com/oembed?url={}&format=json",
        url_encode(url)
    );
    let fetched = Command::new("curl")
        .args(["-s", "-m", "8", &oembed])
        .output()
        .ok()
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .unwrap_or_default();
    let title = json_field(&fetched, "title");
    let author = json_field(&fetched, "author_name");

    let mut answer = String::from("О, YouTube! 👀\n\n");
    match (title, author) {
        (Some(title), Some(author)) => {
            answer.push_str(&format!("Видео: «{title}»\nАвтор: {author}\nСсылка: {url}\n\n"));
        }
        (Some(title), None) => {
            answer.push_str(&format!("Видео: «{title}»\nСсылка: {url}\n\n"));
        }
        _ => {
            answer.push_str(&format!(
                "Ссылку вижу: {url}\nНазвание достать не смог — проверь интернет или что видео не приватное.\n\n"
            ));
        }
    }
    answer.push_str(
        "Честно: само видео я не смотрю, я достаю только название и автора. \
         Но могу помочь по нему: напиши, что там показывают или какой код из видео хочешь повторить, \
         и я скажу, какие ошибки из этого кода Open Fix найдёт и как их не допустить.",
    );
    if !context.trim().is_empty() {
        answer.push_str(&format!("\n\nКстати, по твоему текущему скану: {context}"));
    }
    answer
}

/// Pull one string field out of a small JSON document. Good enough
/// for the oEmbed answer, no JSON crate needed.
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
                Some(other) => out.push(other),
                None => break,
            },
            _ => out.push(ch),
        }
    }
    None
}

fn url_encode(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn url_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(byte) => {
                        out.push(byte);
                        i += 3;
                    }
                    Err(_) => {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
            }
            byte => {
                out.push(byte);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

const GUI_HTML: &str = include_str!("gui.html");
