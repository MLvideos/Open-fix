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

/// Язык интерфейса: русский по умолчанию, английский через --lang en.
fn lang_en() -> bool {
    env::var("OPEN_FIX_LANG").map(|v| v == "en").unwrap_or(false)
}

fn tr<'a>(ru: &'a str, en: &'a str) -> &'a str {
    if lang_en() { en } else { ru }
}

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
const WEB: &[&str] = &["html", "htm", "js", "ts", "jsx", "tsx", "php"];
const PYTHON: &[&str] = &["py"];
const GO: &[&str] = &["go"];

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
    // --- Секреты, админки и ключи ---
    Rule {
        level: "HIGH",
        extensions: ALL,
        markers: &["ghp_", "github_pat_", "xoxb-", "sk-proj-", "bearer "],
        description: "Похоже на настоящий токен доступа в коде",
        advice: "Отзови токен, выпусти новый и храни его в переменной окружения, а не в репозитории.",
    },
    Rule {
        level: "HIGH",
        extensions: ALL,
        markers: &[
            "admin123",
            "changeme",
            "letmein",
            "default_password",
            "admin_password",
            "root_password",
        ],
        description: "Похоже на пароль администратора по умолчанию или сохранённый админ-пароль",
        advice: "Смени пароль по умолчанию и не храни админ-пароли в коде и конфигах в репозитории.",
    },
    Rule {
        level: "MEDIUM",
        extensions: ALL,
        markers: &["jwt_secret", "session_secret", "encryption_key", "private_key ="],
        description: "Секретный ключ записан прямо в коде или конфиге",
        advice: "Перенеси ключ в переменную окружения или секретное хранилище.",
    },
    // --- SQL-инъекции ---
    Rule {
        level: "HIGH",
        extensions: RUST,
        markers: &[
            "format!(\"select",
            "format!(\"insert",
            "format!(\"update",
            "format!(\"delete",
            "query(&format!",
            "execute(&format!",
        ],
        description: "SQL-запрос собран через format! — классическая SQL-инъекция",
        advice: "Используй параметры запроса (? или $1) вместо подстановки значений в строку.",
    },
    Rule {
        level: "HIGH",
        extensions: CPP,
        markers: &["sprintf(query", "sprintf(sql", "strcat(query", "strcat(sql"],
        description: "SQL-запрос собирается склейкой строк — риск SQL-инъекции",
        advice: "Используй prepared statements с параметрами вместо сборки запроса вручную.",
    },
    // --- Сеть и шифрование ---
    Rule {
        level: "HIGH",
        extensions: ALL,
        markers: &[
            "danger_accept_invalid_certs",
            "ssl_verifypeer, false",
            "ssl_verifypeer,false",
            "insecureskipverify",
            "verify=false",
            "verify = false",
        ],
        description: "Отключена проверка TLS-сертификата: соединение можно подменить",
        advice: "Включи проверку сертификата; для тестов используй свой тестовый сертификат.",
    },
    Rule {
        level: "MEDIUM",
        extensions: ALL,
        markers: &["md5::", "sha1::", "des_", "rc4", "ecb"],
        description: "Слабое или устаревшее шифрование/хеширование",
        advice: "Для паролей — Argon2/bcrypt, для шифрования — AES-GCM или ChaCha20-Poly1305.",
    },
    Rule {
        level: "MEDIUM",
        extensions: ALL,
        markers: &["../", "..\\"],
        description: "Путь с ../ в коде: проверь, нельзя ли выйти за пределы папки",
        advice: "Если путь зависит от пользователя, нормализуй его и проверяй, что он внутри разрешённой папки.",
    },
    // --- Опасные места по языкам ---
    Rule {
        level: "MEDIUM",
        extensions: CPP,
        markers: &["printf(user", "printf(input", "fprintf(stdout, user"],
        description: "Пользовательская строка как формат printf — уязвимость форматной строки",
        advice: "Печатай так: printf(\"%s\", user_input), а не printf(user_input).",
    },
    Rule {
        level: "MEDIUM",
        extensions: RUST,
        markers: &["env::var(\"password", "env::args().nth(1).unwrap"],
        description: "Пароль или аргумент берётся без проверки",
        advice: "Проверяй входные данные и не передавай пароли аргументами командной строки: их видно в списке процессов.",
    },
    Rule {
        level: "LOW",
        extensions: ALL,
        markers: &["todo: security", "fixme: security", "xxx: security", "hack:"],
        description: "Пометка о незакрытой проблеме безопасности",
        advice: "Заведи задачу и закрой её до релиза, такие пометки любят забывать.",
    },
    // --- Сайты: HTML и JavaScript ---
    Rule {
        level: "HIGH",
        extensions: WEB,
        markers: &["innerhtml =", "innerhtml=", "document.write", "dangerouslysetinnerhtml"],
        description: "HTML вставляется без очистки — риск XSS (чужой скрипт на странице)",
        advice: "Вставляй текст через textContent, а HTML очищай библиотекой вроде DOMPurify.",
    },
    Rule {
        level: "HIGH",
        extensions: WEB,
        markers: &["eval(", "new function("],
        description: "eval выполняет строку как код: если строка от пользователя — это взлом",
        advice: "Не используй eval; разбирай данные через JSON.parse и обычные функции.",
    },
    Rule {
        level: "MEDIUM",
        extensions: WEB,
        markers: &["onclick=", "onerror=", "onload="],
        description: "Скрипт прямо в HTML-атрибуте: мешает защите CSP и легко подменить",
        advice: "Вешай обработчики из отдельного JS-файла через addEventListener.",
    },
    Rule {
        level: "MEDIUM",
        extensions: WEB,
        markers: &["target=\"_blank\"", "target='_blank'"],
        description: "Ссылка в новой вкладке без rel: чужая страница может подменить твою",
        advice: "Добавь rel=\"noopener noreferrer\" к таким ссылкам.",
    },
    Rule {
        level: "MEDIUM",
        extensions: WEB,
        markers: &["<iframe"],
        description: "iframe без sandbox: встроенная страница получает много прав",
        advice: "Добавь sandbox и allow только с нужными разрешениями.",
    },
    Rule {
        level: "HIGH",
        extensions: WEB,
        markers: &["localstorage.setitem(\"token", "localstorage.setitem('token", "localstorage.setitem(\"password"],
        description: "Токен или пароль в localStorage: любой XSS его украдёт",
        advice: "Храни сессию в httpOnly cookie, недоступной из JavaScript.",
    },
    Rule {
        level: "MEDIUM",
        extensions: WEB,
        markers: &["access-control-allow-origin: *", "access-control-allow-origin:*"],
        description: "CORS открыт для всех сайтов (*)",
        advice: "Разрешай только свои домены, особенно если есть cookies и авторизация.",
    },
    Rule {
        level: "MEDIUM",
        extensions: WEB,
        markers: &["math.random"],
        description: "Math.random нельзя для токенов и паролей: он предсказуем",
        advice: "Для секретов используй crypto.getRandomValues().",
    },
    Rule {
        level: "HIGH",
        extensions: WEB,
        markers: &["action=\"http://", "src=\"http://", "href=\"http://"],
        description: "Форма или скрипт грузятся по http: данные можно перехватить и подменить",
        advice: "Используй только https:// для форм, скриптов и ссылок на своём сайте.",
    },
    Rule {
        level: "MEDIUM",
        extensions: WEB,
        markers: &["method=\"get\"", "method='get'"],
        description: "Форма методом GET: данные попадут в адрес и историю браузера",
        advice: "Для паролей и личных данных используй method=\"post\" и https.",
    },
    Rule {
        level: "MEDIUM",
        extensions: WEB,
        markers: &["postmessage(", "__proto__"],
        description: "postMessage или __proto__: проверь отправителя и загрязнение прототипа",
        advice: "Проверяй event.origin и не сливай чужие объекты без очистки ключей.",
    },
    // --- Python ---
    Rule {
        level: "HIGH",
        extensions: PYTHON,
        markers: &["eval(", "exec(", "pickle.loads", "marshal.loads"],
        description: "eval/exec/pickle выполняют чужой код или данные как код",
        advice: "Не выполняй чужие данные. Для данных бери json, для выражений — ast.literal_eval.",
    },
    Rule {
        level: "HIGH",
        extensions: PYTHON,
        markers: &["shell=true", "os.system(", "os.popen("],
        description: "Команда shell из строки: чужие данные станут командами",
        advice: "Запускай subprocess списком аргументов без shell=True.",
    },
    Rule {
        level: "HIGH",
        extensions: PYTHON,
        markers: &["yaml.load(", "debug=true"],
        description: "yaml.load без SafeLoader или Flask debug=True в проде",
        advice: "Бери yaml.safe_load, а debug выключай вне разработки.",
    },
    Rule {
        level: "MEDIUM",
        extensions: PYTHON,
        markers: &["hashlib.md5", "hashlib.sha1", "random.random", "input("],
        description: "Слабый хеш, предсказуемый random или ввод без проверки",
        advice: "Для паролей — hashlib.pbkdf2_hmac/argon2, для секретов — модуль secrets.",
    },
    // --- Go ---
    Rule {
        level: "HIGH",
        extensions: GO,
        markers: &["exec.command(\"sh\"", "exec.command(\"bash\"", "insecureskipverify: true"],
        description: "Shell-команда или отключённая проверка TLS в Go",
        advice: "Запускай программу напрямую с аргументами и не отключай проверку сертификата.",
    },
    Rule {
        level: "MEDIUM",
        extensions: GO,
        markers: &["math/rand", "md5.new", "sha1.new", "fmt.sprintf(\"select"],
        description: "Предсказуемый rand, слабый хеш или SQL через Sprintf",
        advice: "Для секретов — crypto/rand, для SQL — параметры запроса (?).",
    },
    // --- Ещё секреты ---
    Rule {
        level: "HIGH",
        extensions: ALL,
        markers: &["akia", "mongodb://", "postgres://", "mysql://", "redis://:"],
        description: "Похоже на ключ AWS или строку подключения к базе с паролем",
        advice: "Убери из кода в переменные окружения и смени пароль/ключ, если он уже в Git.",
    },
];

const SKIP_DIRS: &[&str] = &[".git", "target", "node_modules", "build", ".idea"];
const TEXT_EXTENSIONS: &[&str] = &[
    "cpp", "cc", "cxx", "hpp", "hh", "h", "rs", "toml", "md", "txt", "cfg", "ini", "env",
    "html", "htm", "js", "ts", "jsx", "tsx", "php", "css", "py", "go",
];

struct Finding {
    level: &'static str,
    path: PathBuf,
    line: usize,
    description: &'static str,
    advice: &'static str,
    /// Контекст, который понял маленький ИИ: тесты, комментарий, функция и т.п.
    context: String,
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
    let rel_path = path.strip_prefix(root).unwrap_or(path).to_path_buf();
    findings.extend(scan_content(&content, &ext, &rel_path));
}


/// Контекст кода: маленький ИИ смотрит не только на строку, но и вокруг неё.
fn is_comment_line(trimmed: &str) -> bool {
    trimmed.starts_with("//")
        || trimmed.starts_with('#')
        || trimmed.starts_with("/*")
        || trimmed.starts_with('*')
        || trimmed.starts_with("<!--")
}

fn is_placeholder(lowered: &str) -> bool {
    [
        "example", "your_", "your-", "placeholder", "xxxx", "change_me",
        "insert_", "<token>", "<password>", "dummy", "sample",
    ]
    .iter()
    .any(|marker| lowered.contains(marker))
}

fn is_secret_rule(description: &str) -> bool {
    ["секрет", "парол", "токен", "ключ", "secret"]
        .iter()
        .any(|word| description.to_lowercase().contains(word))
}

fn downgrade(level: &'static str) -> &'static str {
    match level {
        "HIGH" => "MEDIUM",
        "MEDIUM" => "LOW",
        _ => "LOW",
    }
}

/// Имя функции, внутри которой мы сейчас находимся (приблизительно).
fn function_name(line: &str) -> Option<String> {
    let trimmed = line.trim();
    for keyword in ["fn ", "function ", "def "] {
        if let Some(rest) = trimmed.strip_prefix(keyword) {
            let name: String = rest
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            if !name.is_empty() {
                return Some(name);
            }
        }
    }
    None
}

/// Проверка текста одного файла. Отдельная функция, чтобы её можно было тестировать.
fn scan_content(content: &str, ext: &str, rel_path: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    let path_text = rel_path.to_string_lossy().to_lowercase();
    let in_test_file = path_text.contains("test") || path_text.contains("spec");
    let mut in_test_module = false;
    let mut current_function: Option<String> = None;
    for (index, line) in content.lines().enumerate() {
        let lowered = line.to_lowercase();
        let trimmed = line.trim();
        if lowered.contains("#[cfg(test)]") || lowered.contains("mod tests") {
            in_test_module = true;
        }
        if let Some(name) = function_name(line) {
            current_function = Some(name);
        }
        let comment = is_comment_line(trimmed);
        let placeholder = is_placeholder(&lowered);
        let in_tests = in_test_file || in_test_module;
        for rule in RULES {
            if !rule.extensions.is_empty() && !rule.extensions.contains(&ext) {
                continue;
            }
            let hit = rule
                .markers
                .iter()
                .any(|marker| lowered.contains(&marker.to_lowercase()));
            if !hit {
                continue;
            }
            // Контекст решает: заглушка — не секрет, а опасная функция
            // в комментарии никому не вредит. Настоящий секрет в
            // комментарии всё равно секрет, его оставляем.
            if placeholder && is_secret_rule(rule.description) {
                continue;
            }
            if comment && !is_secret_rule(rule.description) {
                continue;
            }
            let mut context_parts: Vec<String> = Vec::new();
            if comment {
                context_parts.push(tr("в комментарии, но секрет настоящий", "in a comment, but the secret is real").to_string());
            }
            if in_tests {
                context_parts.push(tr("в тестах, поэтому уровень ниже", "in tests, so severity is lower").to_string());
            }
            if let Some(name) = &current_function {
                context_parts.push(format!("{} {name}()", tr("в функции", "in function")));
            }
            findings.push(Finding {
                level: if in_tests { downgrade(rule.level) } else { rule.level },
                path: rel_path.to_path_buf(),
                line: index + 1,
                description: rule.description,
                advice: rule.advice,
                context: context_parts.join(", "),
            });
        }
    }
    // Для HTML-страниц проверяем отсутствие CSP: это не маркер, а наоборот.
    if (ext == "html" || ext == "htm")
        && !content.to_lowercase().contains("content-security-policy")
    {
        findings.push(Finding {
            level: "LOW",
            path: rel_path.to_path_buf(),
            line: 1,
            description: "На странице нет Content-Security-Policy (CSP)",
            advice: "Добавь заголовок или meta CSP: он запрещает чужие скрипты и сильно мешает XSS.",
            context: String::new(),
        });
    }
    findings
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
        } else if TEXT_EXTENSIONS.contains(&extension_of(&path).as_str())
            || path.file_name().map(|n| n == ".env").unwrap_or(false)
        {
            scan_file(&path, root, findings);
        }
    }
}

/// Экранирование строки для JSON без внешних библиотек.
fn json_escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '"' => escaped.push_str("\\\""),
            '\\' => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            ch if (ch as u32) < 0x20 => {
                escaped.push_str(&format!("\\u{:04x}", ch as u32));
            }
            ch => escaped.push(ch),
        }
    }
    escaped
}


/// Оценка безопасности буквой A–F и баллами 0–100.
/// HIGH отнимает 25, MEDIUM — 10, LOW — 3.
fn grade(findings: &[Finding]) -> (char, u32) {
    let mut score: i32 = 100;
    for finding in findings {
        score -= match finding.level {
            "HIGH" => 25,
            "MEDIUM" => 10,
            _ => 3,
        };
    }
    let score = score.clamp(0, 100) as u32;
    let letter = match score {
        90..=100 => 'A',
        75..=89 => 'B',
        60..=74 => 'C',
        40..=59 => 'D',
        20..=39 => 'E',
        _ => 'F',
    };
    (letter, score)
}

fn counts_line(findings: &[Finding]) -> String {
    let count = |level: &str| findings.iter().filter(|f| f.level == level).count();
    format!(
        "HIGH: {}   MEDIUM: {}   LOW: {}",
        count("HIGH"),
        count("MEDIUM"),
        count("LOW")
    )
}

fn grade_line(findings: &[Finding]) -> String {
    let (letter, score) = grade(findings);
    let verdict = match letter {
        'A' => tr("отлично, так держать", "excellent, keep it up"),
        'B' => tr("хорошо, есть мелочи", "good, minor issues"),
        'C' => tr("средне, стоит починить", "average, worth fixing"),
        'D' => tr("слабо, чинить срочно", "weak, fix urgently"),
        'E' => tr("плохо, много дыр", "bad, many holes"),
        _ => tr("катастрофа, всё чинить", "disaster, fix everything"),
    };
    let filled = (score / 5) as usize;
    let bar = format!("{}{}", "█".repeat(filled), "░".repeat(20 - filled));
    format!("{}: {letter} ({score}/100) [{bar}] — {verdict}", tr("Оценка", "Grade"))
}

fn print_json(findings: &[Finding]) {
    let (letter, score) = grade(findings);
    println!("{{");
    println!("  \"grade\": \"{letter}\",");
    println!("  \"score\": {score},");
    println!("  \"count\": {},", findings.len());
    println!("  \"findings\": [");
    for (index, finding) in findings.iter().enumerate() {
        let comma = if index + 1 < findings.len() { "," } else { "" };
        println!("    {{");
        println!("      \"level\": \"{}\",", json_escape(finding.level));
        println!(
            "      \"file\": \"{}\",",
            json_escape(&finding.path.to_string_lossy())
        );
        println!("      \"line\": {},", finding.line);
        println!(
            "      \"description\": \"{}\",",
            json_escape(finding.description)
        );
        println!("      \"advice\": \"{}\",", json_escape(finding.advice));
        println!("      \"context\": \"{}\"", json_escape(&finding.context));
        println!("    }}{comma}");
    }
    println!("  ]");
    println!("}}");
}

/// Обрезать или дополнить строку до заданной ширины (в символах).
fn fit(text: &str, width: usize) -> String {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() > width {
        let mut cut: String = chars[..width.saturating_sub(1)].iter().collect();
        cut.push('…');
        cut
    } else {
        let mut padded = text.to_string();
        padded.push_str(&" ".repeat(width - chars.len()));
        padded
    }
}


/// Короткая анимация шума при запуске (только в настоящем терминале).
fn animate_intro() {
    use std::io::{IsTerminal, Write};
    if !std::io::stdout().is_terminal() {
        return;
    }
    let frames = ["░▒▓█▓▒░", "▒▓█▓▒░▒", "▓█▓▒░▒▓", "█▓▒░▒▓█", "▓▒░▒▓█▓", "▒░▒▓█▓▒"];
    for frame in frames {
        print!("\x1b[2J\x1b[H\x1b[40;37m\n  {} OPEN FIX {}\x1b[0m", frame.repeat(3), frame.repeat(3));
        let _ = std::io::stdout().flush();
        std::thread::sleep(std::time::Duration::from_millis(90));
    }
}

fn page_count(total: usize, per_page: usize) -> usize {
    if total == 0 { 1 } else { total.div_ceil(per_page) }
}

/// Терминальная версия: чёрно-белая тема, скруглённые рамки, немного «шума».
fn print_tui(findings: &[Finding], root: &Path) {
    const WIDTH: usize = 70;
    const PER_PAGE: usize = 4;
    animate_intro();
    let pages = page_count(findings.len(), PER_PAGE);
    let mut page = 0usize;
    loop {
        print!("\x1b[2J\x1b[H\x1b[40;37m");
        let noise: String = "░▒▓▒░ ".repeat(12);
        println!("╭{}╮", "─".repeat(WIDTH));
        println!("│{}│", fit(&noise, WIDTH));
        println!("│{}│", fit("  OPEN FIX — проверка безопасности", WIDTH));
        println!("│{}│", fit(&format!("  Проект: {}", root.display()), WIDTH));
        println!("│{}│", fit(&format!("  {}", grade_line(findings)), WIDTH));
        println!("│{}│", fit(&format!("  {}", counts_line(findings)), WIDTH));
        println!("│{}│", fit(&noise, WIDTH));
        println!("├{}┤", "─".repeat(WIDTH));
        if findings.is_empty() {
            println!("│{}│", fit("  ✓ Явных проблем не найдено. Хорошая работа!", WIDTH));
        } else {
            println!(
                "│{}│",
                fit(
                    &format!(
                        "  Найдено проблем: {}   Страница {}/{}",
                        findings.len(),
                        page + 1,
                        pages
                    ),
                    WIDTH
                )
            );
            println!("│{}│", fit("", WIDTH));
            for finding in findings.iter().skip(page * PER_PAGE).take(PER_PAGE) {
                let head = format!(
                    "  [{}] {}:{}",
                    finding.level,
                    finding.path.display(),
                    finding.line
                );
                println!("│{}│", fit(&head, WIDTH));
                println!("│{}│", fit(&format!("  {}", finding.description), WIDTH));
                println!("│{}│", fit(&format!("  Совет: {}", finding.advice), WIDTH));
                println!("│{}│", fit("", WIDTH));
            }
        }
        println!("├{}┤", "─".repeat(WIDTH));
        println!(
            "│{}│",
            fit("  n — дальше (скролл)   p — назад   q — выйти", WIDTH)
        );
        println!("╰{}╯", "─".repeat(WIDTH));
        print!("\x1b[0m> ");
        use std::io::Write;
        let _ = std::io::stdout().flush();
        let mut input = String::new();
        if std::io::stdin().read_line(&mut input).unwrap_or(0) == 0 {
            break;
        }
        match input.trim() {
            "n" | "т" | "" if page + 1 < pages => page += 1,
            "p" | "з" if page > 0 => page -= 1,
            "q" | "й" => break,
            "" => break,
            _ => {}
        }
    }
}

/// Достать читаемые строки из бинарного файла (.exe, .dll, .so).
/// Это не настоящий декомпилятор, а анализ строк, как команда `strings`.
fn extract_strings(bytes: &[u8]) -> Vec<String> {
    let mut strings = Vec::new();
    let mut current = String::new();
    for &byte in bytes {
        if (0x20..0x7f).contains(&byte) {
            current.push(byte as char);
        } else {
            if current.chars().count() >= 4 {
                strings.push(std::mem::take(&mut current));
            } else {
                current.clear();
            }
        }
    }
    if current.chars().count() >= 4 {
        strings.push(current);
    }
    strings
}

fn is_binary_file(path: &Path) -> bool {
    matches!(
        extension_of(path).as_str(),
        "exe" | "dll" | "so" | "dylib" | "bin" | "elf" | "o" | "a"
    )
}

/// Просканировать папку проекта или один файл (включая .exe).
fn sort_findings(findings: &mut Vec<Finding>) {
    fn rank(level: &str) -> u8 {
        match level {
            "HIGH" => 0,
            "MEDIUM" => 1,
            _ => 2,
        }
    }
    findings.sort_by(|a, b| {
        rank(a.level)
            .cmp(&rank(b.level))
            .then(a.path.cmp(&b.path))
            .then(a.line.cmp(&b.line))
    });
}

fn scan_path(root: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    if root.is_dir() {
        scan_dir(root, root, &mut findings);
    } else if is_binary_file(root) {
        if let Ok(bytes) = fs::read(root) {
            let strings = extract_strings(&bytes);
            let joined = strings.join("\n");
            let name = root
                .file_name()
                .map(PathBuf::from)
                .unwrap_or_else(|| root.to_path_buf());
            // Строки из бинарника проверяем правилами C++ и общими:
            // там видны имена опасных функций, адреса, ключи и команды.
            findings.extend(scan_content(&joined, "cpp", &name));
        }
    } else {
        let parent = root.parent().unwrap_or(Path::new("."));
        scan_file(root, parent, &mut findings);
    }
    sort_findings(&mut findings);
    findings
}


/// Перенос длинного текста по словам, чтобы советы не обрезались.
fn wrap_text(text: &str, width: usize) -> Vec<String> {
    if text.chars().count() <= width {
        return vec![text.to_string()];
    }
    let mut lines = Vec::new();
    let mut current = String::new();
    for word in text.split_whitespace() {
        if current.chars().count() + word.chars().count() + 1 > width && !current.is_empty() {
            lines.push(std::mem::take(&mut current));
        }
        if !current.is_empty() {
            current.push(' ');
        }
        current.push_str(word);
    }
    if !current.is_empty() {
        lines.push(current);
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

fn print_panel(title: &str, lines: &[String]) {
    const WIDTH: usize = 70;
    print!("\x1b[2J\x1b[H\x1b[40;37m");
    let noise: String = "░▒▓▒░ ".repeat(12);
    println!("╭{}╮", "─".repeat(WIDTH));
    println!("│{}│", fit(&noise, WIDTH));
    println!("│{}│", fit(&format!("  {title}"), WIDTH));
    println!("│{}│", fit(&noise, WIDTH));
    println!("├{}┤", "─".repeat(WIDTH));
    for line in lines {
        for wrapped in wrap_text(line, WIDTH - 2) {
            println!("│{}│", fit(&format!("  {wrapped}"), WIDTH));
        }
    }
    println!("╰{}╯", "─".repeat(WIDTH));
    print!("\x1b[0m");
}

/// Интерактивная терминальная оболочка: список находок, детали и советы.
fn run_gui(findings: &[Finding], root: &Path) {
    const PER_PAGE: usize = 8;
    animate_intro();
    let pages = page_count(findings.len(), PER_PAGE);
    let mut page = 0usize;
    loop {
        let mut lines = vec![
            format!("{}: {}", tr("Файл/проект", "File/project"), root.display()),
            format!("{}: {}", tr("Найдено проблем", "Problems found"), findings.len()),
            grade_line(findings),
            counts_line(findings),
            String::new(),
        ];
        if findings.is_empty() {
            lines.push(tr("✓ Явных проблем не найдено. Хорошая работа!", "✓ No obvious problems found. Good job!").to_string());
        }
        for (index, finding) in findings
            .iter()
            .enumerate()
            .skip(page * PER_PAGE)
            .take(PER_PAGE)
        {
            lines.push(format!(
                "{}. [{}] {}:{} — {}",
                index + 1,
                finding.level,
                finding.path.display(),
                finding.line,
                finding.description
            ));
        }
        lines.push(String::new());
        lines.push(format!("{} {}/{}", tr("Страница", "Page"), page + 1, pages));
        lines.push(tr("Номер — детали и как исправить. n — скролл вниз, p — вверх.", "Number = details and fix. n = scroll down, p = up.").to_string());
        lines.push(tr("q — выйти", "q — quit").to_string());
        print_panel("OPEN FIX — GUI", &lines);
        print!("> ");
        use std::io::Write;
        let _ = std::io::stdout().flush();
        let mut input = String::new();
        if std::io::stdin().read_line(&mut input).unwrap_or(0) == 0 {
            break;
        }
        let input = input.trim();
        if input == "q" || input == "й" {
            break;
        }
        if (input == "n" || input == "т") && page + 1 < pages {
            page += 1;
            continue;
        }
        if (input == "p" || input == "з") && page > 0 {
            page -= 1;
            continue;
        }
        if let Ok(number) = input.parse::<usize>() {
            if number >= 1 && number <= findings.len() {
                let finding = &findings[number - 1];
                let detail = vec![
                    format!("[{}] {}", finding.level, finding.description),
                    format!("{}: {}:{}", tr("Где", "Where"), finding.path.display(), finding.line),
                    if finding.context.is_empty() {
                        String::new()
                    } else {
                        format!("{}: {}", tr("Контекст", "Context"), finding.context)
                    },
                    String::new(),
                    "Что не так:".to_string(),
                    finding.description.to_string(),
                    String::new(),
                    "Как исправить:".to_string(),
                    finding.advice.to_string(),
                    String::new(),
                    "Enter — назад к списку".to_string(),
                ];
                print_panel(&format!("Находка {number}"), &detail);
                let mut back = String::new();
                if std::io::stdin().read_line(&mut back).unwrap_or(0) == 0 {
                    break;
                }
            }
        }
    }
    println!("{}", tr("Пока! 🦀", "Bye! 🦀"));
}


// ---------------------------------------------------------------------------
// Маленький локальный «ИИ»: не нейросеть, а ученик с тетрадкой.
// В голове у него уроки C++ и английские слова, а после каждого скана он
// запоминает, какие проблемы встречаются чаще, и учится на твоём коде.
// Тетрадка лежит дома: ~/.open-fix-brain.txt
// ---------------------------------------------------------------------------

const CPP_LESSONS: &[&str] = &[
    "strcpy не проверяет длину — переполнение буфера. Бери std::string.",
    "system() с чужими данными = выполнение чужих команд.",
    "Указатель после delete висит в воздухе — ставь nullptr.",
    "rand() предсказуем, для секретов он не годится.",
    "SQL склейкой строк = SQL-инъекция. Нужны параметры запроса.",
];

const RUST_LESSONS: &[&str] = &[
    "unsafe — ты берёшь ответственность на себя: компилятор больше не проверяет память.",
    "unwrap() на чужих данных = падение программы. Используй match или ?.",
    "transmute меняет тип в обход правил: почти всегда есть безопасный способ.",
    "static mut — гонки данных. Бери Mutex или AtomicUsize.",
    "Команду shell не собирай из чужих строк: аргументы передавай отдельно.",
    "Секреты не в код, а в переменные окружения. И никогда в Git.",
];

const WEB_LESSONS: &[&str] = &[
    "XSS: чужие данные в innerHTML = чужой скрипт на твоей странице. Бери textContent.",
    "eval() выполняет строку как код. Чужая строка там — это взлом.",
    "Токен в localStorage украдёт любой XSS. Сессии — в httpOnly cookie.",
    "Форма по http:// отправляет пароль открыто. Только https://.",
    "CSP-заголовок запрещает чужие скрипты и сильно мешает XSS.",
    "target=_blank без rel=noopener: чужая вкладка может подменить твою.",
    "Math.random предсказуем: для токенов только crypto.getRandomValues().",
];

const SECURITY_LESSONS: &[&str] = &[
    "Никогда не доверяй данным от пользователя: проверяй всё, что пришло снаружи.",
    "Пароли хранят не как есть, а хешем Argon2/bcrypt с солью.",
    "Секрет попал в Git — считай его украденным: отзови и выпусти новый.",
    "Меньше прав — меньше вреда: программа и пользователь должны иметь минимум доступа.",
    "Обновляй зависимости: старые библиотеки — известные дыры с готовыми эксплойтами.",
    "Ошибка в сообщении пользователю не должна рассказывать внутренности системы.",
];

const ENGLISH_WORDS: &[(&str, &str)] = &[
    ("vulnerability", "уязвимость"),
    ("password", "пароль"),
    ("buffer overflow", "переполнение буфера"),
    ("injection", "инъекция (подстановка чужого кода/запроса)"),
    ("encryption", "шифрование"),
    ("permission", "разрешение / доступ"),
    ("warning", "предупреждение"),
    ("fix", "исправление / исправить"),
    ("unsafe", "небезопасный"),
    ("borrow", "заимствование (в Rust — ссылка без владения)"),
    ("ownership", "владение (главная идея Rust)"),
    ("script", "скрипт"),
    ("cookie", "куки (данные сайта в браузере)"),
    ("session", "сессия (вход пользователя)"),
    ("header", "заголовок"),
    ("request", "запрос"),
    ("attack", "атака"),
    ("defense", "защита"),
    ("leak", "утечка"),
    ("update", "обновление"),
    ("access", "доступ"),
    ("trust", "доверие"),
];

/// Базовый английский уровня A1–A2: самые частые слова.
const ENGLISH_A1_A2: &[(&str, &str)] = &[
    ("i", "я"),
    ("you", "ты / вы"),
    ("he", "он"),
    ("she", "она"),
    ("it", "оно / это"),
    ("we", "мы"),
    ("they", "они"),
    ("my", "мой"),
    ("your", "твой"),
    ("this", "этот"),
    ("that", "тот"),
    ("here", "здесь"),
    ("there", "там"),
    ("what", "что"),
    ("where", "где"),
    ("when", "когда"),
    ("who", "кто"),
    ("why", "почему"),
    ("how", "как"),
    ("and", "и"),
    ("but", "но"),
    ("or", "или"),
    ("because", "потому что"),
    ("if", "если"),
    ("with", "с"),
    ("without", "без"),
    ("in", "в"),
    ("on", "на"),
    ("at", "у / в"),
    ("to", "к / в"),
    ("from", "из / от"),
    ("for", "для"),
    ("about", "о / про"),
    ("very", "очень"),
    ("also", "также"),
    ("only", "только"),
    ("now", "сейчас"),
    ("then", "потом"),
    ("today", "сегодня"),
    ("tomorrow", "завтра"),
    ("yesterday", "вчера"),
    ("always", "всегда"),
    ("never", "никогда"),
    ("often", "часто"),
    ("sometimes", "иногда"),
    ("already", "уже"),
    ("again", "снова"),
    ("yes", "да"),
    ("no", "нет"),
    ("not", "не"),
    ("all", "все / всё"),
    ("some", "некоторые / немного"),
    ("many", "много"),
    ("much", "много"),
    ("more", "больше"),
    ("good", "хороший"),
    ("bad", "плохой"),
    ("big", "большой"),
    ("small", "маленький"),
    ("new", "новый"),
    ("old", "старый"),
    ("fast", "быстрый"),
    ("slow", "медленный"),
    ("easy", "лёгкий"),
    ("hard", "трудный / твёрдый"),
    ("happy", "счастливый"),
    ("sad", "грустный"),
    ("hot", "горячий"),
    ("cold", "холодный"),
    ("first", "первый"),
    ("last", "последний"),
    ("be", "быть"),
    ("have", "иметь"),
    ("do", "делать"),
    ("go", "идти / ехать"),
    ("come", "приходить"),
    ("see", "видеть"),
    ("know", "знать"),
    ("think", "думать"),
    ("want", "хотеть"),
    ("need", "нуждаться"),
    ("like", "нравиться"),
    ("love", "любить"),
    ("make", "делать / создавать"),
    ("take", "брать"),
    ("give", "давать"),
    ("get", "получать"),
    ("put", "класть"),
    ("say", "говорить"),
    ("tell", "рассказывать"),
    ("ask", "спрашивать / просить"),
    ("answer", "отвечать"),
    ("work", "работать"),
    ("play", "играть"),
    ("learn", "учиться"),
    ("teach", "учить"),
    ("read", "читать"),
    ("write", "писать"),
    ("speak", "говорить"),
    ("listen", "слушать"),
    ("watch", "смотреть"),
    ("eat", "есть"),
    ("drink", "пить"),
    ("sleep", "спать"),
    ("live", "жить"),
    ("help", "помогать"),
    ("start", "начинать"),
    ("stop", "останавливать"),
    ("open", "открывать"),
    ("close", "закрывать"),
    ("buy", "покупать"),
    ("sell", "продавать"),
    ("find", "находить"),
    ("lose", "терять"),
    ("win", "побеждать"),
    ("run", "бежать"),
    ("walk", "ходить"),
    ("sit", "сидеть"),
    ("stand", "стоять"),
    ("wait", "ждать"),
    ("try", "пытаться"),
    ("use", "использовать"),
    ("show", "показывать"),
    ("send", "отправлять"),
    ("build", "строить"),
    ("fix", "исправлять"),
    ("check", "проверять"),
    ("change", "менять"),
    ("move", "двигаться / переезжать"),
    ("time", "время"),
    ("day", "день"),
    ("night", "ночь"),
    ("morning", "утро"),
    ("evening", "вечер"),
    ("week", "неделя"),
    ("year", "год"),
    ("people", "люди"),
    ("man", "мужчина"),
    ("woman", "женщина"),
    ("child", "ребёнок"),
    ("friend", "друг"),
    ("family", "семья"),
    ("home", "дом"),
    ("house", "дом (здание)"),
    ("room", "комната"),
    ("door", "дверь"),
    ("window", "окно"),
    ("school", "школа"),
    ("city", "город"),
    ("country", "страна"),
    ("world", "мир"),
    ("water", "вода"),
    ("food", "еда"),
    ("money", "деньги"),
    ("book", "книга"),
    ("word", "слово"),
    ("name", "имя"),
    ("thing", "вещь"),
    ("way", "путь / способ"),
    ("game", "игра"),
    ("computer", "компьютер"),
    ("phone", "телефон"),
    ("car", "машина"),
    ("dog", "собака"),
    ("cat", "кошка"),
    ("sun", "солнце"),
    ("tree", "дерево"),
    ("hand", "рука"),
    ("head", "голова"),
    ("eye", "глаз"),
    ("question", "вопрос"),
    ("problem", "проблема"),
    ("idea", "идея"),
    ("story", "история"),
    ("music", "музыка"),
    ("language", "язык"),
    ("english", "английский"),
    ("code", "код"),
    ("file", "файл"),
    ("user", "пользователь"),
    ("error", "ошибка"),
    ("test", "тест"),
    ("project", "проект"),
    ("page", "страница"),
    ("site", "сайт"),
    ("server", "сервер"),
    ("program", "программа"),
    ("button", "кнопка"),
    ("screen", "экран"),
    ("one", "один"),
    ("two", "два"),
    ("three", "три"),
    ("four", "четыре"),
    ("five", "пять"),
    ("ten", "десять"),
    ("black", "чёрный"),
    ("white", "белый"),
    ("red", "красный"),
    ("blue", "синий"),
    ("green", "зелёный"),
];

/// Мини-уроки грамматики A1–A2.
const ENGLISH_LESSONS: &[&str] = &[
    "I am / you are / he is — глагол be меняется по лицам.",
    "Present Simple: I play, but he plays (у he/she/it добавляется -s).",
    "Past Simple: play -> played, но go -> went, see -> saw.",
    "a / an — один любой предмет, the — конкретный, уже известный.",
    "Множественное число: cat -> cats, box -> boxes, city -> cities.",
    "Вопрос: Do you like it? / Where do you live?",
    "can — могу, must — должен, should — стоит / надо бы.",
    "Порядок слов: кто + что делает + что. I read a book.",
];

/// Английский уровня B1: слова посложнее.
const ENGLISH_B1: &[(&str, &str)] = &[
    ("actually", "на самом деле"),
    ("probably", "вероятно"),
    ("especially", "особенно"),
    ("instead", "вместо этого"),
    ("although", "хотя"),
    ("however", "однако"),
    ("therefore", "поэтому"),
    ("available", "доступный"),
    ("important", "важный"),
    ("different", "другой / разный"),
    ("possible", "возможный"),
    ("necessary", "необходимый"),
    ("recent", "недавний"),
    ("certain", "определённый / уверенный"),
    ("common", "обычный / распространённый"),
    ("develop", "разрабатывать"),
    ("improve", "улучшать"),
    ("increase", "увеличивать"),
    ("reduce", "уменьшать"),
    ("allow", "разрешать"),
    ("prevent", "предотвращать"),
    ("avoid", "избегать"),
    ("consider", "рассматривать / считать"),
    ("describe", "описывать"),
    ("explain", "объяснять"),
    ("suggest", "предлагать"),
    ("require", "требовать"),
    ("include", "включать"),
    ("provide", "предоставлять"),
    ("support", "поддерживать"),
    ("manage", "управлять / справляться"),
    ("environment", "окружение / среда"),
    ("experience", "опыт"),
    ("knowledge", "знания"),
    ("decision", "решение"),
    ("result", "результат"),
    ("reason", "причина"),
    ("purpose", "цель"),
    ("advantage", "преимущество"),
    ("disadvantage", "недостаток"),
    ("behavior", "поведение"),
    ("feature", "функция / особенность"),
    ("issue", "проблема / вопрос"),
    ("solution", "решение (проблемы)"),
    ("attempt", "попытка"),
    ("safety", "безопасность"),
    ("danger", "опасность"),
    ("risk", "риск"),
    ("threat", "угроза"),
    ("secure", "безопасный / защищать"),
    ("protect", "защищать"),
    ("private", "частный / личный"),
    ("public", "публичный"),
    ("secret", "секрет"),
    ("hidden", "скрытый"),
    ("unknown", "неизвестный"),
    ("careful", "осторожный"),
    ("serious", "серьёзный"),
    ("simple", "простой"),
    ("complex", "сложный"),
    ("correct", "правильный"),
    ("wrong", "неправильный"),
    ("true", "верный"),
    ("false", "ложный"),
    ("level", "уровень"),
    ("grade", "оценка"),
    ("score", "счёт / баллы"),
    ("lesson", "урок"),
    ("skill", "навык"),
    ("future", "будущее"),
    ("past", "прошлое"),
    ("present", "настоящее / подарок"),
    ("quickly", "быстро"),
    ("slowly", "медленно"),
    ("carefully", "осторожно"),
    ("easily", "легко"),
    ("almost", "почти"),
    ("already", "уже"),
    ("still", "всё ещё"),
    ("yet", "ещё (в вопросах/отрицаниях)"),
    ("during", "во время"),
    ("before", "перед / до"),
    ("after", "после"),
    ("between", "между"),
    ("through", "через"),
    ("against", "против"),
    ("towards", "по направлению к"),
];

const ENGLISH_B1_LESSONS: &[&str] = &[
    "Present Perfect: I have finished — сделал и результат важен сейчас.",
    "will / going to: I will help (решил сейчас), I am going to study (план).",
    "If + present, will: If it rains, we will stay home.",
    "Passive: The file was deleted — файл был удалён (кто — неважно).",
    "Comparatives: bigger, more careful, the best.",
    "used to: I used to play — раньше играл, а теперь нет.",
];

const PYTHON_GO_LESSONS: &[&str] = &[
    "Python: pickle и eval на чужих данных = чужой код у тебя дома.",
    "Python: subprocess списком аргументов, без shell=True.",
    "Python: секреты — модуль secrets, а не random.",
    "Go: crypto/rand для секретов, math/rand предсказуем.",
    "Go: SQL только с параметрами (?), не через fmt.Sprintf.",
    "Везде: чужие данные проверяй, свои секреты прячь в окружение.",
];

#[derive(Default)]
struct Brain {
    /// Сколько раз встречалась каждая проблема.
    seen: Vec<(String, u32)>,
    /// Английские слова, которым его научил пользователь.
    words: Vec<(String, String)>,
    /// Лучший результат квиза по английскому.
    quiz_best: u32,
}

fn brain_path() -> PathBuf {
    let home = env::var("HOME").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home).join(".open-fix-brain.txt")
}

fn brain_parse(text: &str) -> Brain {
    let mut brain = Brain::default();
    for line in text.lines() {
        let parts: Vec<&str> = line.split('\t').collect();
        match parts.as_slice() {
            ["seen", count, description] => {
                if let Ok(count) = count.parse() {
                    brain.seen.push((description.to_string(), count));
                }
            }
            ["word", english, translation] => {
                brain.words.push((english.to_string(), translation.to_string()));
            }
            ["quiz", best] => {
                brain.quiz_best = best.parse().unwrap_or(0);
            }
            _ => {}
        }
    }
    brain
}

fn brain_serialize(brain: &Brain) -> String {
    let mut out = String::new();
    for (description, count) in &brain.seen {
        out.push_str(&format!("seen\t{count}\t{description}\n"));
    }
    for (english, translation) in &brain.words {
        out.push_str(&format!("word\t{english}\t{translation}\n"));
    }
    if brain.quiz_best > 0 {
        out.push_str(&format!("quiz\t{}\n", brain.quiz_best));
    }
    out
}

fn brain_load() -> Brain {
    fs::read_to_string(brain_path())
        .map(|text| brain_parse(&text))
        .unwrap_or_default()
}

fn brain_save(brain: &Brain) {
    let _ = fs::write(brain_path(), brain_serialize(brain));
}

/// Учится на результатах скана: считает, что встречается чаще всего.
fn brain_learn(findings: &[Finding]) -> Brain {
    let mut brain = brain_load();
    for finding in findings {
        if let Some(entry) = brain
            .seen
            .iter_mut()
            .find(|(description, _)| description == finding.description)
        {
            entry.1 += 1;
        } else {
            brain.seen.push((finding.description.to_string(), 1));
        }
    }
    brain.seen.sort_by(|a, b| b.1.cmp(&a.1));
    brain_save(&brain);
    brain
}

fn brain_tip(brain: &Brain) -> Option<String> {
    brain.seen.first().map(|(description, count)| {
        if lang_en() {
            format!("🧠 The little AI remembers: most common is \"{description}\" ({count} times).")
        } else {
            format!("🧠 Маленький ИИ запомнил: чаще всего встречается «{description}» ({count} раз).")
        }
    })
}


/// Понимание английского: узнаёт знакомые слова в коде и комментариях,
/// даже во множественном числе (passwords, vulnerabilities).
fn stem(word: &str) -> String {
    let word = word.to_lowercase();
    if let Some(base) = word.strip_suffix("ies") {
        format!("{base}y")
    } else if let Some(base) = word.strip_suffix("es") {
        base.to_string()
    } else if let Some(base) = word.strip_suffix('s') {
        base.to_string()
    } else {
        word
    }
}

fn find_english_terms(content: &str, learned: &[(String, String)]) -> Vec<(String, String)> {
    let lowered = content.to_lowercase();
    let words: Vec<String> = lowered
        .split(|c: char| !c.is_alphabetic())
        .filter(|w| !w.is_empty())
        .map(stem)
        .collect();
    let mut found: Vec<(String, String)> = Vec::new();
    let glossary: Vec<(String, String)> = ENGLISH_WORDS
        .iter()
        .chain(ENGLISH_A1_A2.iter())
        .chain(ENGLISH_B1.iter())
        .map(|(en, ru)| (en.to_string(), ru.to_string()))
        .chain(learned.iter().cloned())
        .collect();
    for (english, translation) in glossary {
        let known = if english.contains(' ') {
            lowered.contains(&english)
        } else {
            words.iter().any(|w| w == &stem(&english))
        };
        if known && !found.iter().any(|(en, _)| en == &english) {
            found.push((english, translation));
        }
    }
    found
}

fn translate_word(word: &str) -> Option<String> {
    let brain = brain_load();
    find_english_terms(word, &brain.words)
        .into_iter()
        .next()
        .map(|(english, translation)| format!("{english} — {translation}"))
}

/// Собрать немного текста проекта, чтобы ИИ понял английский в коде.
fn collect_text(root: &Path, budget: &mut usize) -> String {
    let mut out = String::new();
    if *budget == 0 {
        return out;
    }
    if root.is_file() {
        if let Ok(text) = fs::read_to_string(root) {
            let take = text.len().min(*budget);
            out.push_str(&text[..text.floor_char_boundary(take)]);
            *budget -= take;
        }
        return out;
    }
    if let Ok(entries) = fs::read_dir(root) {
        let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        paths.sort();
        for path in paths {
            let name = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
            if path.is_dir() && SKIP_DIRS.contains(&name.as_str()) {
                continue;
            }
            if path.is_dir() || TEXT_EXTENSIONS.contains(&extension_of(&path).as_str()) {
                out.push_str(&collect_text(&path, budget));
                out.push('\n');
            }
            if *budget == 0 {
                break;
            }
        }
    }
    out
}


/// Мини-квиз по английскому: 5 слов, 3 варианта ответа.
/// Учится и человек, и маленький ИИ: лучший счёт он запоминает.
fn quiz_pick(seed: u64, count: usize) -> Vec<usize> {
    let total = ENGLISH_A1_A2.len() + ENGLISH_B1.len() + ENGLISH_WORDS.len();
    let mut picked = Vec::new();
    let mut state = seed.wrapping_add(0x9e3779b97f4a7c15);
    while picked.len() < count.min(total) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let index = (state % total as u64) as usize;
        if !picked.contains(&index) {
            picked.push(index);
        }
    }
    picked
}

fn quiz_word(index: usize) -> (&'static str, &'static str) {
    if index < ENGLISH_WORDS.len() {
        ENGLISH_WORDS[index]
    } else if index < ENGLISH_WORDS.len() + ENGLISH_A1_A2.len() {
        ENGLISH_A1_A2[index - ENGLISH_WORDS.len()]
    } else {
        ENGLISH_B1[index - ENGLISH_WORDS.len() - ENGLISH_A1_A2.len()]
    }
}

fn run_quiz() {
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(42);
    let questions = quiz_pick(seed, 5);
    let total_words = ENGLISH_A1_A2.len() + ENGLISH_B1.len() + ENGLISH_WORDS.len();
    let mut score = 0u32;
    println!("{}", tr("🧠 Квиз по английскому! 5 слов, выбирай номер перевода.", "🧠 English quiz! 5 words, pick the translation number."));
    for (number, &index) in questions.iter().enumerate() {
        let (english, correct) = quiz_word(index);
        let wrong1 = quiz_word((index + 37) % total_words).1;
        let wrong2 = quiz_word((index + 91) % total_words).1;
        let mut options = vec![correct, wrong1, wrong2];
        options.rotate_left((seed as usize + number) % 3);
        println!("\n{}. {} — ?", number + 1, english);
        for (i, option) in options.iter().enumerate() {
            println!("   {}) {}", i + 1, option);
        }
        print!("> ");
        use std::io::Write;
        let _ = std::io::stdout().flush();
        let mut input = String::new();
        if std::io::stdin().read_line(&mut input).unwrap_or(0) == 0 {
            break;
        }
        let chosen = input.trim().parse::<usize>().unwrap_or(0);
        if chosen >= 1 && options.get(chosen - 1) == Some(&correct) {
            score += 1;
            println!("✓ {}", tr("Верно!", "Correct!"));
        } else {
            println!("✗ {}: {english} — {correct}", tr("Не совсем. Правильно", "Not quite. Correct"));
        }
    }
    let mut brain = brain_load();
    let record = score > brain.quiz_best;
    if record {
        brain.quiz_best = score;
        brain_save(&brain);
    }
    println!(
        "\n{}: {score}/5{}",
        tr("Счёт", "Score"),
        if record { tr(" — новый рекорд! 🏆", " — new record! 🏆") } else { "" }
    );
}

fn print_brain() {
    let brain = brain_load();
    println!("{}", tr("🧠 Маленький локальный ИИ Open Fix", "🧠 The little local AI of Open Fix"));
    println!("Тетрадка: {}", brain_path().display());
    println!("\n{}", tr("Уроки C++ в его голове:", "C++ lessons in its head:"));
    for lesson in CPP_LESSONS {
        println!("  • {lesson}");
    }
    println!("\n{}", tr("Уроки Rust:", "Rust lessons:"));
    for lesson in RUST_LESSONS {
        println!("  • {lesson}");
    }
    println!("\n{}", tr("Уроки сайтов:", "Website lessons:"));
    for lesson in WEB_LESSONS {
        println!("  • {lesson}");
    }
    println!("\n{}", tr("Уроки безопасности:", "Security lessons:"));
    for lesson in SECURITY_LESSONS {
        println!("  • {lesson}");
    }
    println!("\n{}", tr("Английский, который он уже знает:", "English words it already knows:"));
    for (english, translation) in ENGLISH_WORDS {
        println!("  • {english} — {translation}");
    }
    for (english, translation) in &brain.words {
        println!("  • {english} — {translation} (научил ты)");
    }
    println!(
        "  {}: {} {} (house, because, yesterday, friend, ...)",
        tr("Плюс базовый английский A1–A2", "Plus basic A1-A2 English"),
        ENGLISH_A1_A2.len(),
        tr("слов", "words")
    );
    if brain.quiz_best > 0 {
        println!("  {}: {}/5", tr("Рекорд квиза по английскому", "English quiz record"), brain.quiz_best);
    }
    println!(
        "  {}: {} {} (actually, however, secure, ...)",
        tr("Плюс английский B1", "Plus B1 English"),
        ENGLISH_B1.len(),
        tr("слов", "words")
    );
    println!("\n{}", tr("Уроки Python и Go:", "Python and Go lessons:"));
    for lesson in PYTHON_GO_LESSONS {
        println!("  • {lesson}");
    }
    println!("\n{}", tr("Уроки английского A1–A2 и B1:", "English A1-A2 and B1 lessons:"));
    for lesson in ENGLISH_LESSONS.iter().chain(ENGLISH_B1_LESSONS.iter()) {
        println!("  • {lesson}");
    }
    println!("\nНаучить новому слову: open-fix --teach \"exploit=эксплойт\"");
    let conclusions: Vec<_> = brain.seen.iter().filter(|(_, count)| *count >= 2).collect();
    if !conclusions.is_empty() {
        println!("\nСвои выводы (сделал сам из сканов):");
        for (description, count) in conclusions.iter().take(5) {
            println!("  • «{description}» повторяется ({count} раз) — это привычка, её надо ломать первой.");
        }
    }
    if brain.seen.is_empty() {
        println!("\nПока он ничему не научился на коде: запусти скан проекта.");
    } else {
        println!("\nЧему научился на твоём коде (что встречается чаще):");
        for (description, count) in brain.seen.iter().take(5) {
            println!("  • {count} раз: {description}");
        }
    }
}

fn brain_teach(pair: &str) -> bool {
    let Some((english, translation)) = pair.split_once('=') else {
        return false;
    };
    let english = english.trim().replace('\t', " ");
    let translation = translation.trim().replace('\t', " ");
    if english.is_empty() || translation.is_empty() {
        return false;
    }
    let mut brain = brain_load();
    brain.words.retain(|(word, _)| word != &english);
    brain.words.push((english.clone(), translation.clone()));
    brain_save(&brain);
    println!("🧠 Запомнил: {english} — {translation}. Thank you!");
    true
}


// ---------------------------------------------------------------------------
// Проверка сайта по ссылке: один обычный GET-запрос, как браузер.
// Смотрим защитные заголовки и сканируем HTML теми же правилами.
// Проверяй свои сайты или те, где у тебя есть разрешение.
// ---------------------------------------------------------------------------

fn header_finding(level: &'static str, path: &Path, description: &'static str, advice: &'static str) -> Finding {
    Finding { level, path: path.to_path_buf(), line: 1, description, advice, context: String::new() }
}

fn check_headers(headers: &str, is_https: bool, path: &Path) -> Vec<Finding> {
    let lower = headers.to_lowercase();
    let mut findings = Vec::new();
    if !lower.contains("content-security-policy") {
        findings.push(header_finding("MEDIUM", path,
            "Нет заголовка Content-Security-Policy (CSP)",
            "Добавь CSP: он запрещает чужие скрипты и сильно мешает XSS."));
    }
    if !lower.contains("x-content-type-options") {
        findings.push(header_finding("LOW", path,
            "Нет заголовка X-Content-Type-Options: nosniff",
            "Добавь его, чтобы браузер не угадывал тип файлов сам."));
    }
    if !lower.contains("x-frame-options") && !lower.contains("frame-ancestors") {
        findings.push(header_finding("MEDIUM", path,
            "Сайт можно встроить в чужой iframe (clickjacking)",
            "Добавь X-Frame-Options: DENY или CSP frame-ancestors 'self'."));
    }
    if is_https && !lower.contains("strict-transport-security") {
        findings.push(header_finding("LOW", path,
            "Нет HSTS: браузер может один раз зайти по http",
            "Добавь Strict-Transport-Security, чтобы всегда был только https."));
    }
    for line in lower.lines() {
        if line.starts_with("set-cookie:") {
            if !line.contains("httponly") {
                findings.push(header_finding("MEDIUM", path,
                    "Cookie без HttpOnly: её может украсть XSS-скрипт",
                    "Ставь HttpOnly на сессионные cookie."));
            }
            if is_https && !line.contains("secure") {
                findings.push(header_finding("MEDIUM", path,
                    "Cookie без Secure: может улететь по http",
                    "Ставь Secure, чтобы cookie ходила только по https."));
            }
            if !line.contains("samesite") {
                findings.push(header_finding("LOW", path,
                    "Cookie без SameSite: риск CSRF",
                    "Ставь SameSite=Lax или Strict."));
            }
        }
        if line.starts_with("server:") || line.starts_with("x-powered-by:") {
            findings.push(header_finding("LOW", path,
                "Сервер рассказывает о себе в заголовках (версия/технология)",
                "Убери Server и X-Powered-By: атакующему меньше подсказок."));
        }
    }
    findings
}

fn scan_url(url: &str) -> Result<Vec<Finding>, String> {
    let is_https = url.starts_with("https://");
    if !is_https && !url.starts_with("http://") {
        return Err("Ссылка должна начинаться с http:// или https://".to_string());
    }
    let header_file = env::temp_dir().join(format!("open-fix-headers-{}.txt", std::process::id()));
    let output = std::process::Command::new("curl")
        .args([
            "-sL",
            "--max-time", "15",
            "-A", "OpenFix-Scanner/0.1 (security check)",
            "-D", header_file.to_str().unwrap_or("open-fix-headers.txt"),
            url,
        ])
        .output()
        .map_err(|_| "Не нашёл curl: он нужен для проверки по ссылке.".to_string())?;
    let headers = fs::read_to_string(&header_file).unwrap_or_default();
    let _ = fs::remove_file(&header_file);
    if output.stdout.is_empty() {
        return Err(format!("Сайт не ответил или пустой: {url}"));
    }
    let body = String::from_utf8_lossy(&output.stdout);
    let path = PathBuf::from(url);
    let mut findings = check_headers(&headers, is_https, &path);
    if !is_https {
        findings.push(header_finding("HIGH", &path,
            "Сайт работает по http без шифрования",
            "Включи https: иначе пароли и данные видны по пути."));
    }
    // CSP уже проверили по заголовкам, не дублируем находку из HTML.
    findings.extend(
        scan_content(&body, "html", &path)
            .into_iter()
            .filter(|f| !f.description.contains("Content-Security-Policy (CSP)")),
    );
    sort_findings(&mut findings);
    Ok(findings)
}


// ---------------------------------------------------------------------------
// Настоящий UI, а не только терминал: чёрно-белая страница со скруглёнными
// панелями, как на рисунке Ивана. Свои работы можно выставлять, чужие —
// смотреть в галерее. Пока всё локально: работы лежат в ~/.open-fix-works.txt,
// а чужие работы в галерее — примеры, пока нет общего сервера.
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct Work {
    title: String,
    author: String,
    grade: char,
    score: u32,
    note: String,
    own: bool,
}

fn works_path() -> PathBuf {
    let home = env::var("HOME").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home).join(".open-fix-works.txt")
}

fn works_parse(text: &str) -> Vec<Work> {
    text.lines()
        .filter_map(|line| {
            let parts: Vec<&str> = line.split('\t').collect();
            match parts.as_slice() {
                [title, author, grade, score, note] => Some(Work {
                    title: title.to_string(),
                    author: author.to_string(),
                    grade: grade.chars().next().unwrap_or('?'),
                    score: score.parse().unwrap_or(0),
                    note: note.to_string(),
                    own: true,
                }),
                _ => None,
            }
        })
        .collect()
}

fn works_load() -> Vec<Work> {
    fs::read_to_string(works_path())
        .map(|text| works_parse(&text))
        .unwrap_or_default()
}

fn works_save(works: &[Work]) {
    let mut out = String::new();
    for work in works.iter().filter(|w| w.own) {
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\n",
            work.title.replace('\t', " "),
            work.author.replace('\t', " "),
            work.grade,
            work.score,
            work.note.replace('\t', " ")
        ));
    }
    let _ = fs::write(works_path(), out);
}

/// Примеры чужих работ, пока нет общего сервера сообщества.
fn sample_works() -> Vec<Work> {
    vec![
        Work { title: "SafeChat".into(), author: "mira_dev".into(), grade: 'A', score: 94, note: "Чат на Rust, секреты в окружении, CSP на месте.".into(), own: false },
        Work { title: "OldShop".into(), author: "boris".into(), grade: 'D', score: 45, note: "Магазин на PHP, ищет помощь с SQL-инъекциями.".into(), own: false },
        Work { title: "PixelGame".into(), author: "anna.codes".into(), grade: 'B', score: 82, note: "Игра на JS, починила XSS после проверки Open Fix.".into(), own: false },
    ]
}

fn html_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn work_card(work: &Work) -> String {
    format!(
        "<article class=\"card work\"><div class=\"grade\">{}</div><h3>{}</h3><p class=\"author\">{} · {}/100</p><p>{}</p>{}</article>",
        work.grade,
        html_escape(&work.title),
        html_escape(&work.author),
        work.score,
        html_escape(&work.note),
        if work.own { "<span class=\"tag\">моя работа</span>" } else { "<span class=\"tag\">сообщество</span>" }
    )
}

/// Страница-отчёт в стиле рисунка: чёрный фон, белые скруглённые панели,
/// шапка с логотипом, карточки справа.
fn render_html(findings: &[Finding], root: &Path, works: &[Work]) -> String {
    let (letter, score) = grade(findings);
    let filled = (score / 5) as usize;
    let bar = format!("{}{}", "█".repeat(filled), "░".repeat(20 - filled));
    let mut cards = String::new();
    if findings.is_empty() {
        cards.push_str("<article class=\"card\"><h3>✓ Явных проблем не найдено</h3><p>Хорошая работа!</p></article>");
    }
    for finding in findings {
        cards.push_str(&format!(
            "<article class=\"card\"><p class=\"level\">[{}] {}:{}</p><h3>{}</h3>{}<p class=\"advice\">Совет: {}</p></article>",
            finding.level,
            html_escape(&finding.path.to_string_lossy()),
            finding.line,
            html_escape(finding.description),
            if finding.context.is_empty() {
                String::new()
            } else {
                format!("<p class=\"context\">Контекст: {}</p>", html_escape(&finding.context))
            },
            html_escape(finding.advice)
        ));
    }
    let mut gallery = String::new();
    for work in works {
        gallery.push_str(&work_card(work));
    }
    format!(
        r#"<!DOCTYPE html>
<html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Open Fix — отчёт</title>
<style>
*{{box-sizing:border-box}} body{{margin:0;background:#000;color:#fff;font-family:system-ui,sans-serif;padding:22px}}
.shell{{border:5px solid #fff;border-radius:42px;overflow:hidden;max-width:1240px;margin:0 auto;min-height:calc(100vh - 44px)}}
header{{display:flex;align-items:center;gap:16px;border-bottom:5px solid #fff;padding:18px 28px}}
.logo{{font-size:38px}} header h1{{margin:0;letter-spacing:4px;font-size:30px}} .noise{{margin-left:auto;opacity:.85;font-size:20px}}
main{{display:grid;grid-template-columns:1fr 1fr;gap:26px;padding:28px;align-items:start}}
@media(max-width:820px){{main{{grid-template-columns:1fr}}}}
.panel{{border:4px solid #fff;border-radius:34px;padding:24px;min-height:520px}}
.panel h2{{margin:0 0 18px;letter-spacing:2px}}
.card{{border:3px solid #fff;border-radius:26px;padding:16px 18px;margin-bottom:14px}}
.grade{{font-size:84px;font-weight:800;line-height:1}} .bar{{font-family:monospace;letter-spacing:2px}}
.level{{opacity:.75;font-family:monospace}} .advice{{opacity:.9}} .context{{opacity:.7}}
.tag{{border:2px solid #fff;border-radius:999px;padding:2px 10px;font-size:13px}}
.author{{opacity:.7}} h3{{margin:6px 0}}
</style></head><body>
<div class="shell">
<header><div class="logo">✿</div><h1>OPEN FIX</h1><div class="noise">░▒▓▒░</div></header>
<main>
<section class="panel">
<h2>Проверка</h2>
<div class="grade">{letter}</div>
<p class="bar">[{bar}] {score}/100</p>
<p>{}</p>
<p>HIGH: {} · MEDIUM: {} · LOW: {} · всего проблем: {}</p>
{cards}
</section>
<section class="panel">
<h2>Работы</h2>
<p>Свои и чужие работы сообщества.</p>
{gallery}
<article class="card"><h3>🧠 Маленький ИИ</h3>
<p>Знает уроки C++, Rust, сайтов и английский A1–B1. Учится на каждом скане.</p></article>
</section>
</main>
</div></body></html>"#,
        html_escape(&root.to_string_lossy()),
        findings.iter().filter(|f| f.level == "HIGH").count(),
        findings.iter().filter(|f| f.level == "MEDIUM").count(),
        findings.iter().filter(|f| f.level == "LOW").count(),
        findings.len()
    )
}

fn print_works() {
    let mut works = works_load();
    works.extend(sample_works());
    println!("{}", tr("Работы: свои и сообщества (примеры)", "Works: yours and community (samples)"));
    for work in &works {
        println!(
            "  [{} {}/100] {} — {} ({}){}",
            work.grade,
            work.score,
            work.title,
            work.note,
            work.author,
            if work.own { " · моя" } else { "" }
        );
    }
    println!(
        "{}",
        tr(
            "Выставить свою: open-fix --publish \"Название\" путь/к/проекту",
            "Publish yours: open-fix --publish \"Title\" path/to/project"
        )
    );
}

fn main() -> ExitCode {
    let raw_args: Vec<String> = env::args().skip(1).collect();
    // --lang en / --lang ru / --en : язык интерфейса
    let mut args: Vec<String> = Vec::new();
    let mut iter = raw_args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--lang" => {
                if let Some(value) = iter.next() {
                    env::set_var("OPEN_FIX_LANG", value);
                }
            }
            "--en" => env::set_var("OPEN_FIX_LANG", "en"),
            "--ru" => env::set_var("OPEN_FIX_LANG", "ru"),
            _ => args.push(arg.clone()),
        }
    }
    let mut args = args;
    let mut publish_title: Option<String> = None;
    if let Some(pos) = args.iter().position(|arg| arg == "--publish") {
        if pos + 1 < args.len() {
            publish_title = Some(args[pos + 1].clone());
            args.drain(pos..=pos + 1);
        } else {
            args.remove(pos);
        }
    }
    let web = args.iter().any(|arg| arg == "--web" || arg == "--html");
    let json = args.iter().any(|arg| arg == "--json");
    let tui = args.iter().any(|arg| arg == "--tui");
    let gui = args.iter().any(|arg| arg == "--gui");
    if args.iter().any(|arg| arg == "--works") {
        print_works();
        return ExitCode::SUCCESS;
    }
    if args.iter().any(|arg| arg == "--quiz") {
        run_quiz();
        return ExitCode::SUCCESS;
    }
    if args.iter().any(|arg| arg == "--brain") {
        print_brain();
        return ExitCode::SUCCESS;
    }
    if args.iter().any(|arg| arg == "--teach") {
        let pair: Vec<&String> = args.iter().filter(|arg| *arg != "--teach").collect();
        if pair.len() == 1 && brain_teach(pair[0]) {
            return ExitCode::SUCCESS;
        }
        println!("Использование: open-fix --teach \"exploit=эксплойт\"");
        return ExitCode::from(2);
    }
    if args.iter().any(|arg| arg == "--word") {
        let words: Vec<&String> = args.iter().filter(|arg| *arg != "--word").collect();
        if words.len() == 1 {
            match translate_word(words[0]) {
                Some(answer) => println!("🧠 {answer}"),
                None => println!(
                    "{}",
                    tr(
                        "🧠 Этого слова я ещё не знаю. Научи меня: open-fix --teach \"word=перевод\"",
                        "🧠 I don't know this word yet. Teach me: open-fix --teach \"word=translation\""
                    )
                ),
            }
            return ExitCode::SUCCESS;
        }
        println!("Использование: open-fix --word vulnerability");
        return ExitCode::from(2);
    }
    let paths: Vec<&String> = args
        .iter()
        .filter(|arg| *arg != "--json" && *arg != "--tui" && *arg != "--gui" && *arg != "--web" && *arg != "--html")
        .collect();
    if paths.len() != 1 {
        println!("{}", tr("Open Fix: проверка C++, Rust и сайтов на проблемы безопасности", "Open Fix: security checks for C++, Rust and websites"));
        println!("{}", tr("Использование: open-fix [--lang en] [--json | --tui | --gui] /путь | файл.exe | https://сайт", "Usage: open-fix [--lang ru] [--json | --tui | --gui] /path | file.exe | https://site"));
        println!("             open-fix --brain | --quiz | --works | --word vulnerability");
        println!("             open-fix --web путь | --publish \"Название\" путь");
        return ExitCode::from(2);
    }
    let root = PathBuf::from(paths[0]);
    let findings = if paths[0].starts_with("http://") || paths[0].starts_with("https://") {
        match scan_url(paths[0]) {
            Ok(findings) => findings,
            Err(message) => {
                println!("{message}");
                return ExitCode::from(2);
            }
        }
    } else {
        if !root.exists() {
            println!("{}: {}", tr("Путь не найден", "Path not found"), root.display());
            return ExitCode::from(2);
        }
        scan_path(&root)
    };
    let brain = brain_learn(&findings);
    if let Some(title) = &publish_title {
        let (letter, score) = grade(&findings);
        let mut works = works_load();
        works.retain(|w| w.title != *title);
        works.push(Work {
            title: title.clone(),
            author: env::var("USER").unwrap_or_else(|_| "me".to_string()),
            grade: letter,
            score,
            note: format!("{}: {}", tr("Проверено Open Fix, проблем", "Checked by Open Fix, problems"), findings.len()),
            own: true,
        });
        works_save(&works);
        println!("{} «{title}» [{letter} {score}/100]. {}", tr("Выставил работу", "Published"), tr("Смотреть: open-fix --works", "See: open-fix --works"));
    }
    if web {
        let mut works = works_load();
        works.extend(sample_works());
        let html = render_html(&findings, &root, &works);
        let out = PathBuf::from("open-fix-report.html");
        match fs::write(&out, html) {
            Ok(()) => println!("{}: {}", tr("UI готов, открой в браузере", "UI ready, open in browser"), out.display()),
            Err(error) => println!("{}: {error}", tr("Не смог записать страницу", "Could not write page")),
        }
        return if findings.is_empty() { ExitCode::SUCCESS } else { ExitCode::from(1) };
    }
    if gui {
        run_gui(&findings, &root);
        return if findings.is_empty() {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(1)
        };
    }
    if json {
        print_json(&findings);
        return if findings.is_empty() {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(1)
        };
    }
    if tui {
        print_tui(&findings, &root);
        return if findings.is_empty() {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(1)
        };
    }
    if findings.is_empty() {
        println!("{}", tr("Open Fix: явных проблем не нашёл. Хорошая работа!", "Open Fix: no obvious problems found. Good job!"));
        println!("{}", grade_line(&findings));
        return ExitCode::SUCCESS;
    }
    println!("Open Fix: {} — {}", tr("найдено проблем", "problems found"), findings.len());
    println!("{}\n", grade_line(&findings));
    for finding in &findings {
        println!(
            "[{}] {}:{} — {}",
            finding.level,
            finding.path.display(),
            finding.line,
            finding.description
        );
        if !finding.context.is_empty() {
            println!("       {}: {}", tr("Контекст", "Context"), finding.context);
        }
        println!("       {}: {}", tr("Совет", "Advice"), finding.advice);
    }
    if let Some(tip) = brain_tip(&brain) {
        println!("\n{tip}");
    }
    let mut budget = 200_000usize;
    let terms = find_english_terms(&collect_text(&root, &mut budget), &brain.words);
    if !terms.is_empty() {
        let list: Vec<String> = terms
            .iter()
            .filter(|(en, _)| en.len() > 2)
            .take(8)
            .map(|(en, ru)| format!("{en} ({ru})"))
            .collect();
        println!(
            "🧠 {}: {}",
            tr("Понял английский в коде", "Understood English in the code"),
            list.join(", ")
        );
    }
    ExitCode::from(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(code: &str, ext: &str) -> Vec<Finding> {
        scan_content(code, ext, Path::new("sample"))
    }

    #[test]
    fn finds_dangerous_cpp_functions() {
        let findings = scan("strcpy(buf, input);\nsystem(cmd);", "cpp");
        assert_eq!(findings.len(), 2);
        assert!(findings.iter().all(|f| f.level == "HIGH"));
    }

    #[test]
    fn finds_rust_unsafe_and_unwrap() {
        let code = "unsafe { ptr.read() }\nlet value = result.unwrap();";
        let findings = scan(code, "rs");
        assert_eq!(findings.len(), 2);
    }

    #[test]
    fn finds_hardcoded_secret_in_any_file() {
        let findings = scan("password = \"hunter2\"", "cpp");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line, 1);
    }

    #[test]
    fn finds_private_key() {
        let findings = scan("-----BEGIN PRIVATE KEY-----", "txt");
        assert!(!findings.is_empty());
    }

    #[test]
    fn finds_wildcard_dependency() {
        let findings = scan("[dependencies]\nserde = \"*\"", "toml");
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn clean_code_has_no_findings() {
        let cpp = "std::string name = read_name();\nstd::cout << name;";
        assert!(scan(cpp, "cpp").is_empty());
        let rust = "fn main() {\n    let name = read_name();\n    println!(\"{name}\");\n}";
        assert!(scan(rust, "rs").is_empty());
    }

    #[test]
    fn cpp_rules_do_not_fire_on_rust_files() {
        // strcpy в .rs — не C++ правило, срабатывать не должно.
        assert!(scan("let s = \"strcpy(\";", "rs").is_empty());
    }

    #[test]
    fn json_escape_handles_quotes_and_newlines() {
        assert_eq!(json_escape("a\"b\nc\\d"), "a\\\"b\\nc\\\\d");
    }

    #[test]
    fn finds_sql_injection_via_format() {
        let code = "let q = format!(\"SELECT * FROM users WHERE id={}\", id);";
        let findings = scan(code, "rs");
        assert!(findings.iter().any(|f| f.description.contains("SQL")));
    }

    #[test]
    fn finds_default_admin_password_and_tokens() {
        assert!(!scan("let p = \"admin123\";", "rs").is_empty());
        assert!(!scan("token = \"ghp_1234567890abcdef\";", "cpp").is_empty());
    }

    #[test]
    fn finds_disabled_tls_verification() {
        let code = "let client = builder.danger_accept_invalid_certs(true);";
        assert!(!scan(code, "rs").is_empty());
    }

    #[test]
    fn extract_strings_finds_readable_text_in_binary() {
        let bytes = b"\x00\x01hello world\x00\xffpassword = secret\x00ab\x00";
        let strings = extract_strings(bytes);
        assert!(strings.iter().any(|s| s == "hello world"));
        assert!(strings.iter().any(|s| s.contains("password")));
        assert!(!strings.iter().any(|s| s == "ab"));
    }

    #[test]
    fn finds_xss_and_missing_csp_in_html() {
        let html = "<html><body><div id=x></div><script>el.innerHTML = name;</script></body></html>";
        let findings = scan(html, "html");
        assert!(findings.iter().any(|f| f.description.contains("XSS")));
        assert!(findings.iter().any(|f| f.description.contains("CSP")));
    }

    #[test]
    fn brain_remembers_words_and_counts() {
        let mut brain = Brain::default();
        brain.seen.push(("SQL-инъекция".to_string(), 3));
        brain.words.push(("exploit".to_string(), "эксплойт".to_string()));
        let restored = brain_parse(&brain_serialize(&brain));
        assert_eq!(restored.seen[0].1, 3);
        assert_eq!(restored.words[0].0, "exploit");
    }

    #[test]
    fn brain_has_lessons_for_cpp_rust_and_web() {
        assert!(CPP_LESSONS.len() >= 5);
        assert!(RUST_LESSONS.len() >= 5);
        assert!(WEB_LESSONS.len() >= 5);
        assert!(ENGLISH_WORDS.len() >= 10);
    }

    #[test]
    fn check_headers_flags_missing_protection_and_bad_cookies() {
        let headers = "HTTP/2 200\r\nserver: Apache/2.4\r\nset-cookie: session=abc\r\n";
        let findings = check_headers(headers, true, Path::new("https://example.com"));
        assert!(findings.iter().any(|f| f.description.contains("CSP")));
        assert!(findings.iter().any(|f| f.description.contains("HttpOnly")));
        assert!(findings.iter().any(|f| f.description.contains("clickjacking")));
    }

    #[test]
    fn grade_goes_from_a_to_f() {
        assert_eq!(grade(&[]), ('A', 100));
        let finding = |level| Finding {
            level,
            path: PathBuf::from("x"),
            line: 1,
            description: "d",
            advice: "a",
            context: String::new(),
        };
        assert_eq!(grade(&[finding("MEDIUM")]).0, 'A'); // 90
        assert_eq!(grade(&[finding("HIGH"), finding("HIGH")]).0, 'D'); // 50
        assert_eq!(grade(&[finding("HIGH"), finding("HIGH"), finding("HIGH"), finding("HIGH")]), ('F', 0));
    }

    #[test]
    fn page_count_for_scrolling() {
        assert_eq!(page_count(0, 8), 1);
        assert_eq!(page_count(8, 8), 1);
        assert_eq!(page_count(9, 8), 2);
        assert_eq!(page_count(25, 4), 7);
    }

    #[test]
    fn language_switch_works() {
        env::set_var("OPEN_FIX_LANG", "en");
        assert_eq!(tr("Оценка", "Grade"), "Grade");
        env::set_var("OPEN_FIX_LANG", "ru");
        assert_eq!(tr("Оценка", "Grade"), "Оценка");
    }

    #[test]
    fn context_skips_comments_and_placeholders_but_keeps_real_secrets() {
        // Опасная функция в комментарии не вредит.
        assert!(scan("// strcpy(buf, input);", "cpp").is_empty());
        // Заглушка — не настоящий секрет.
        assert!(scan("let token = \"your_token_here\";", "rs").is_empty());
        // А настоящий секрет даже в комментарии остаётся находкой.
        let findings = scan("// password = hunter2real", "rs");
        assert!(!findings.is_empty());
        assert!(findings[0].context.contains("комментарии"));
    }

    #[test]
    fn context_downgrades_findings_in_tests_and_names_function() {
        let code = "#[cfg(test)]\nmod tests {\nfn check() {\nlet password = \"realpass123\";\n}\n}";
        let findings = scan(code, "rs");
        assert!(!findings.is_empty());
        assert_eq!(findings[0].level, "MEDIUM"); // было HIGH, в тестах ниже
        assert!(findings[0].context.contains("check()"));
    }

    #[test]
    fn understands_english_terms_with_plural_forms() {
        let terms = find_english_terms(
            "// check passwords and vulnerabilities before the attack",
            &[],
        );
        let names: Vec<&str> = terms.iter().map(|(en, _)| en.as_str()).collect();
        assert!(names.contains(&"password"));
        assert!(names.contains(&"vulnerability"));
        assert!(names.contains(&"attack"));
    }

    #[test]
    fn knows_basic_a1_a2_english() {
        assert!(ENGLISH_A1_A2.len() >= 150);
        for word in ["house", "because", "yesterday", "friend", "learn", "computer"] {
            assert!(
                ENGLISH_A1_A2.iter().any(|(en, _)| en == &word),
                "нет слова {word}"
            );
        }
        let terms = find_english_terms("my friend lives in a big house", &[]);
        assert!(terms.iter().any(|(en, _)| en == "friend"));
        assert!(terms.iter().any(|(en, _)| en == "house"));
    }

    #[test]
    fn quiz_picks_distinct_words() {
        let picked = quiz_pick(12345, 5);
        assert_eq!(picked.len(), 5);
        let mut sorted = picked.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), 5);
    }

    #[test]
    fn finds_python_and_go_problems() {
        assert!(!scan("data = pickle.loads(raw)", "py").is_empty());
        assert!(!scan("subprocess.run(cmd, shell=True)", "py").is_empty());
        assert!(!scan("exec.Command(\"sh\", \"-c\", cmd)", "go").is_empty());
        // Python-правила не срабатывают на Rust
        assert!(scan("let x = pickle.loads;", "rs").is_empty());
    }

    #[test]
    fn knows_b1_english_and_wraps_text() {
        assert!(ENGLISH_B1.len() >= 70);
        assert!(ENGLISH_B1.iter().any(|(en, _)| en == &"actually"));
        let wrapped = wrap_text("one two three four five six seven", 10);
        assert!(wrapped.len() > 1);
        assert!(wrapped.iter().all(|line| line.chars().count() <= 10));
    }

    #[test]
    fn findings_sort_high_first() {
        let make = |level| Finding {
            level,
            path: PathBuf::from("x"),
            line: 1,
            description: "d",
            advice: "a",
            context: String::new(),
        };
        let mut findings = vec![make("LOW"), make("HIGH"), make("MEDIUM")];
        sort_findings(&mut findings);
        assert_eq!(findings[0].level, "HIGH");
        assert_eq!(findings[2].level, "LOW");
    }

    #[test]
    fn html_report_and_works_gallery_render() {
        let works = works_parse("MyGame\tivan\tB\t82\tМоя игра\n");
        assert_eq!(works.len(), 1);
        assert!(works[0].own);
        let html = render_html(&[], Path::new("project"), &works);
        assert!(html.contains("OPEN FIX"));
        assert!(html.contains("MyGame"));
        assert!(html.contains("border-radius:42px"));
        assert_eq!(html_escape("<b>&"), "&lt;b&gt;&amp;");
    }

    #[test]
    fn fit_pads_and_truncates() {
        assert_eq!(fit("abc", 5), "abc  ");
        assert_eq!(fit("abcdef", 4), "abc…");
    }

    #[test]
    fn reports_correct_line_numbers() {
        let code = "int ok = 1;\nint also_ok = 2;\ngets(buf);";
        let findings = scan(code, "cpp");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line, 3);
    }
}
