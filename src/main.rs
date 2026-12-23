//! Open Fix scanner: базовая проверка C++ и Rust проектов
//! на типовые проблемы безопасности.
//!
//! Использование:
//!     cargo run -- /путь/к/проекту
//!
//! Сканер только читает файлы и печатает отчёт. Ничего не меняет.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

struct Rule {
    level: &'static str,
    /// Расширения файлов, к которым применяется правило. Пустой список — ко всем.
    extensions: &'static [&'static str],
    /// Подстроки-маркеры: правило срабатывает, если найдена любая из них.
    markers: &'static [&'static str],
    description: &'static str,
    advice: &'static str,
}

const CPP: &[&str] = &["cpp", "cc", "cxx", "hpp", "hh", "h"];
const RUST: &[&str] = &["rs"];
const ALL: &[&str] = &[];

const RULES: &[Rule] = &[
    // --- Общие правила ---
    Rule {
        level: "HIGH",
        extensions: ALL,
        markers: &["password =", "password=", "api_key", "apikey", "secret =", "token ="],
        description: "Похоже на секрет, записанный прямо в коде",
        advice: "Вынеси секрет в переменную окружения и не коммить его в репозиторий.",
    },
    Rule {
        level: "LOW",
        extensions: ALL,
        markers: &["http://"],
        description: "Незащищённое соединение http://",
        advice: "Используй https://, чтобы данные не передавались открыто.",
    },
    // --- C++ ---
    Rule {
        level: "HIGH",
        extensions: CPP,
        markers: &["strcpy(", "strcat(", "sprintf(", "gets("],
        description: "Опасная C-функция без проверки длины буфера",
        advice: "Используй std::string и безопасные альтернативы (snprintf, std::format).",
    },
    Rule {
        level: "HIGH",
        extensions: CPP,
        markers: &["system(", "popen("],
        description: "Запуск команд оболочки — риск внедрения команд",
        advice: "Не собирай команду из пользовательских данных; используй прямой вызов программы с аргументами.",
    },
    Rule {
        level: "MEDIUM",
        extensions: CPP,
        markers: &["malloc(", "calloc(", "realloc("],
        description: "Ручное управление памятью через malloc",
        advice: "Предпочитай std::vector, std::unique_ptr и другие RAII-обёртки.",
    },
    Rule {
        level: "MEDIUM",
        extensions: CPP,
        markers: &["rand()", "srand("],
        description: "rand() не подходит для безопасности: значения предсказуемы",
        advice: "Для токенов и ключей используй std::random_device или криптографический генератор.",
    },
    Rule {
        level: "MEDIUM",
        extensions: CPP,
        markers: &["MD5", "SHA1("],
        description: "Слабый хеш MD5/SHA1",
        advice: "Для паролей используй Argon2/bcrypt, для целостности — SHA-256 и выше.",
    },
    // --- Rust ---
    Rule {
        level: "MEDIUM",
        extensions: RUST,
        markers: &["unsafe {", "unsafe fn", "unsafe impl"],
        description: "Блок unsafe: компилятор здесь не проверяет безопасность",
        advice: "Держи unsafe минимальным и комментируй, почему код внутри безопасен.",
    },
    Rule {
        level: "HIGH",
        extensions: RUST,
        markers: &["transmute", "from_raw_parts", "from_raw("],
        description: "Опасная работа с сырой памятью",
        advice: "Проверь выравнивание, время жизни и границы; по возможности используй безопасные абстракции.",
    },
    Rule {
        level: "LOW",
        extensions: RUST,
        markers: &[".unwrap()", ".expect("],
        description: "unwrap()/expect() уронит программу при ошибке",
        advice: "Обрабатывай ошибку через ? и Result, особенно на данных извне.",
    },
    Rule {
        level: "MEDIUM",
        extensions: RUST,
        markers: &["Command::new(\"sh\")", "Command::new(\"cmd\")"],
        description: "Запуск оболочки — риск внедрения команд",
        advice: "Запускай программу напрямую и передавай аргументы через .arg().",
    },
    // --- Новые правила ---
    Rule {
        level: "HIGH",
        extensions: ALL,
        markers: &["-----BEGIN", "PRIVATE KEY-----", "AKIA"],
        description: "Похоже на приватный ключ или ключ доступа в репозитории",
        advice: "Срочно убери ключ из кода, отзови его и выпусти новый: попавший в git секрет считается скомпрометированным.",
    },
    Rule {
        level: "HIGH",
        extensions: CPP,
        markers: &["scanf(", "sscanf(", "fscanf("],
        description: "scanf без ограничения длины может переполнить буфер",
        advice: "Указывай максимальную ширину поля, например %63s, или читай через std::string и std::getline.",
    },
    Rule {
        level: "MEDIUM",
        extensions: CPP,
        markers: &["memcpy(", "memmove(", "alloca("],
        description: "Ручная работа с памятью: легко ошибиться с размером буфера",
        advice: "Проверяй размер источника и приёмника; где можно, используй std::copy и контейнеры.",
    },
    Rule {
        level: "MEDIUM",
        extensions: CPP,
        markers: &["reinterpret_cast<", "const_cast<"],
        description: "Опасное приведение типов в обход проверок компилятора",
        advice: "Убедись, что приведение действительно нужно, и оставь комментарий, почему оно безопасно.",
    },
    Rule {
        level: "HIGH",
        extensions: CPP,
        markers: &["\"SELECT ", "\"INSERT INTO", "\"DELETE FROM", "\"UPDATE "],
        description: "Похоже на SQL-запрос в коде: проверь, нет ли склейки с данными пользователя",
        advice: "Используй параметризованные запросы (prepared statements), а не склейку строк.",
    },
    Rule {
        level: "LOW",
        extensions: RUST,
        markers: &["panic!(", "todo!(", "unimplemented!("],
        description: "panic!/todo! уронит программу, если дойдёт до этого места",
        advice: "Для ошибок, которые могут случиться на живых данных, возвращай Result вместо паники.",
    },
    Rule {
        level: "MEDIUM",
        extensions: RUST,
        markers: &["static mut", "Box::leak", "mem::forget"],
        description: "Глобальное изменяемое состояние или утечка памяти",
        advice: "Предпочитай OnceLock/Mutex для глобального состояния и обычное владение вместо leak/forget.",
    },
    Rule {
        level: "MEDIUM",
        extensions: RUST,
        markers: &["remove_dir_all", "remove_file"],
        description: "Удаление файлов: проверь, что путь не приходит от пользователя",
        advice: "Проверяй путь перед удалением и не давай выйти за пределы рабочей папки (../).",
    },
    Rule {
        level: "LOW",
        extensions: RUST,
        markers: &["dbg!(", "println!(\"password", "println!(\"token"],
        description: "Отладочный вывод может утечь в логи вместе с секретами",
        advice: "Убирай dbg! перед релизом и никогда не печатай пароли и токены.",
    },
    Rule {
        level: "MEDIUM",
        extensions: &["toml"],
        markers: &["version = \"*\"", "= \"*\""],
        description: "Зависимость с любой версией (*): завтра может приехать что угодно",
        advice: "Укажи конкретную версию зависимости и обновляй её осознанно.",
    },
];

const SKIP_DIRS: &[&str] = &[".git", "target", "node_modules", "build", ".idea"];
const TEXT_EXTENSIONS: &[&str] = &[
    "cpp", "cc", "cxx", "hpp", "hh", "h", "rs", "toml", "md", "txt", "cfg", "ini",
];

struct Finding {
    level: &'static str,
    path: PathBuf,
    line: usize,
    description: &'static str,
    advice: &'static str,
}

fn extension_of(path: &Path) -> String {
    path.extension()
        .map(|ext| ext.to_string_lossy().to_lowercase())
        .unwrap_or_default()
}

fn scan_file(path: &Path, root: &Path, findings: &mut Vec<Finding>) {
    let Ok(content) = fs::read_to_string(path) else {
        return;
    };
    let ext = extension_of(path);
    for (index, line) in content.lines().enumerate() {
        let lowered = line.to_lowercase();
        for rule in RULES {
            if !rule.extensions.is_empty() && !rule.extensions.contains(&ext.as_str()) {
                continue;
            }
            let hit = rule
                .markers
                .iter()
                .any(|marker| lowered.contains(&marker.to_lowercase()));
            if hit {
                findings.push(Finding {
                    level: rule.level,
                    path: path.strip_prefix(root).unwrap_or(path).to_path_buf(),
                    line: index + 1,
                    description: rule.description,
                    advice: rule.advice,
                });
            }
        }
    }
}

fn scan_dir(dir: &Path, root: &Path, findings: &mut Vec<Finding>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|entry| entry.path()).collect();
    paths.sort();
    for path in paths {
        if path.is_dir() {
            let name = path.file_name().map(|n| n.to_string_lossy().to_string());
            if let Some(name) = name {
                if SKIP_DIRS.contains(&name.as_str()) {
                    continue;
                }
            }
            scan_dir(&path, root, findings);
        } else if TEXT_EXTENSIONS.contains(&extension_of(&path).as_str()) {
            scan_file(&path, root, findings);
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() != 2 {
        println!("Open Fix: проверка C++ и Rust проектов на проблемы безопасности");
        println!("Использование: open-fix /путь/к/проекту");
        return ExitCode::from(2);
    }
    let root = PathBuf::from(&args[1]);
    if !root.is_dir() {
        println!("Папка не найдена: {}", root.display());
        return ExitCode::from(2);
    }
    let mut findings = Vec::new();
    scan_dir(&root, &root, &mut findings);
    if findings.is_empty() {
        println!("Open Fix: явных проблем не нашёл. Хорошая работа!");
        return ExitCode::SUCCESS;
    }
    println!("Open Fix: найдено проблем — {}\n", findings.len());
    for finding in &findings {
        println!(
            "[{}] {}:{} — {}",
            finding.level,
            finding.path.display(),
            finding.line,
            finding.description
        );
        println!("       Совет: {}", finding.advice);
    }
    ExitCode::from(1)
}
