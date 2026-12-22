#!/usr/bin/env python3
"""Open Fix scanner: базовая проверка проекта на типовые проблемы безопасности.

Использование:
    python3 scanner.py /путь/к/проекту

Сканер только читает файлы и печатает отчёт. Ничего не меняет.
"""

import re
import sys
from pathlib import Path

# (уровень, регулярка, описание, совет)
RULES = [
    (
        "HIGH",
        re.compile(r"""(?i)(password|passwd|api[_-]?key|secret|token)\s*=\s*['"][^'"]{4,}['"]"""),
        "Похоже на секрет, записанный прямо в коде",
        "Вынеси секрет в переменную окружения и не коммить его в репозиторий.",
    ),
    (
        "HIGH",
        re.compile(r"\beval\s*\("),
        "Использование eval() — выполнение произвольного кода",
        "Замени eval() на безопасный разбор данных, например ast.literal_eval().",
    ),
    (
        "HIGH",
        re.compile(r"\bexec\s*\("),
        "Использование exec() — выполнение произвольного кода",
        "Избегай exec() с данными, которые могут прийти от пользователя.",
    ),
    (
        "MEDIUM",
        re.compile(r"shell\s*=\s*True"),
        "subprocess с shell=True — риск внедрения команд",
        "Передавай команду списком аргументов и убери shell=True.",
    ),
    (
        "MEDIUM",
        re.compile(r"\bpickle\.loads?\s*\("),
        "pickle может выполнить код при загрузке чужих данных",
        "Используй JSON вместо pickle для данных извне.",
    ),
    (
        "MEDIUM",
        re.compile(r"""(?i)(SELECT|INSERT|UPDATE|DELETE)\b[^'"]*['"]\s*\+"""),
        "Похоже на SQL-запрос, собранный склейкой строк",
        "Используй параметризованные запросы вместо склейки строк.",
    ),
    (
        "LOW",
        re.compile(r"http://(?!localhost|127\.0\.0\.1)"),
        "Незащищённое соединение http://",
        "Используй https://, чтобы данные не передавались открыто.",
    ),
]

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "build", "dist"}
TEXT_SUFFIXES = {
    ".py", ".js", ".ts", ".java", ".kt", ".php", ".rb", ".go", ".c", ".cpp",
    ".cs", ".html", ".xml", ".json", ".yml", ".yaml", ".toml", ".env", ".md",
    ".txt", ".sh", ".sql",
}


def scan_file(path: Path, root: Path):
    findings = []
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return findings
    for number, line in enumerate(lines, start=1):
        for level, pattern, description, advice in RULES:
            if pattern.search(line):
                findings.append(
                    (level, path.relative_to(root), number, description, advice)
                )
    return findings


def scan(root: Path):
    findings = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.suffix.lower() not in TEXT_SUFFIXES and path.name != ".env":
            continue
        findings.extend(scan_file(path, root))
    return findings


def main(argv):
    if len(argv) != 2:
        print(__doc__)
        return 2
    root = Path(argv[1]).expanduser().resolve()
    if not root.is_dir():
        print(f"Папка не найдена: {root}")
        return 2
    findings = scan(root)
    if not findings:
        print("Open Fix: явных проблем не нашёл. Хорошая работа!")
        return 0
    print(f"Open Fix: найдено проблем — {len(findings)}\n")
    for level, rel_path, number, description, advice in findings:
        print(f"[{level}] {rel_path}:{number} — {description}")
        print(f"       Совет: {advice}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
