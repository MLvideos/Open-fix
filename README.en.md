# Open Fix

[Русская версия](README.md) · English

A platform where you add your project and Open Fix helps make it safer:
automatic security checks, fix advice, and help from other people.

Open Fix is written in **Rust** (the program window is egui/eframe). It checks
**C++ and Rust** projects and **websites (HTML / JavaScript)**.

## What the scanner does

- Secrets, passwords, tokens and keys in code, configs and `.env` files
- SQL injection, dangerous C functions (`strcpy`, `system`, …), Rust `unsafe`
- Websites: XSS via `innerHTML`, `eval`, tokens in `localStorage`, forms over
  `http://`, iframes without `sandbox`, missing CSP
- Website check by URL: security headers, cookies, clickjacking
- String analysis inside `.exe` / `.dll` / `.so` files (like `strings`,
  not a decompiler)
- A security **grade A–F** with a 0–100 score
- Reports: plain text, JSON, terminal `--tui`, a native desktop program `--gui`, and terminal `--term`
- Program (`--gui`): a real window, not a website. Code tab (project files, real source, bad line highlighted), AI Chat (ask in your own words; the AI sees the scan and code; with an API key or Ollama a real model answers), Works, Projects and Settings
  (black-and-white theme, rounded frames, noise animation, `n`/`p` scrolling)

## Run it

You need [Rust](https://rustup.rs). Then:

```bash
cargo run -- /path/to/project          # plain report
cargo run -- --gui /path/to/project    # program window: code, findings, AI Chat
cargo run -- --gui examples/vulnerable-test.cpp  # vulnerable C++ test
cargo run -- --tui /path/to/project    # terminal panel
cargo run -- --json /path/to/project   # JSON for other tools
cargo run -- --term program.exe        # terminal shell, strings analysis of an exe
cargo run -- https://your-site.example # website check by URL
cargo test                             # tests
```

Only scan your own sites and projects, or ones you have permission to test.
That is the white-hat rule.

## Language / Язык

The interface speaks Russian and English:

```bash
cargo run -- --lang en --gui /path/to/project
cargo run -- --ru /путь/к/проекту
```

Finding descriptions are still in Russian for now; translating them is on
the roadmap.

## The little local AI

Not a neural network, but a student with a notebook
(`~/.open-fix-brain.txt`). Its head holds C++, Rust, website and security
lessons plus English words, built into the program — so **everyone who
downloads Open Fix gets the same smart student**. When we teach it something
new and push the update to GitHub, it gets smarter for everyone at once.
Each copy then keeps learning from its owner's code: it remembers frequent
problems and draws its own conclusions.

It understands code context: a dangerous function in a comment and a
`your_token_here` placeholder are not findings, a real secret in a comment
is, and severity is lower inside tests. It also understands English in
code, recognising known words even in plural forms (passwords,
vulnerabilities).

```bash
cargo run -- --brain                    # what it knows and has learned
cargo run -- --teach "exploit=эксплойт"  # teach it an English word
cargo run -- --word vulnerability     # ask for a translation
```

## Documentation

- [README.md](README.md) — документация на русском
- [docs/ROADMAP.md](docs/ROADMAP.md) — development roadmap
- [CONTRIBUTING.md](CONTRIBUTING.md) — how to help projects

## Next

- [ ] Add a project by GitHub link inside the program
- [x] Rules for keys, SQL injection, XSS, CSP and `*` dependencies
- [x] A–F grade, website check by URL, the little local AI
- [ ] Translate finding texts into English
- [x] Auto-fix `http://` -> `https://`; more simple findings next
- [ ] Member profiles and helper ratings

## UI and community works

Open Fix is a desktop program with a real window, not a website:

```bash
cargo run -- --gui path/to/project       # window: Code, AI Chat, Works, Projects, Settings
cargo run -- --publish "My game" path    # publish your work
cargo run -- --works                     # your and others' works
```

The Code tab shows project files and the real source with the bad line
highlighted. In AI Chat you ask in your own words; the AI sees the scan,
the selected finding and the code around it. With an API key in Settings
or a running Ollama a real model answers, otherwise the built-in local
assistant does. Findings can be filtered by text and severity, exported as a JSON
report, and `http://` links can be auto-fixed to `https://` with a
backup copy. A `.open-fix-ignore` file in the project root lists path
fragments the scanner skips (scanning a file directly still checks it).
Other people's works are samples
for now: there is no shared server yet, and your works are stored locally in
`~/.open-fix-works.txt`.
