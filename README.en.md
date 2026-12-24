# Open Fix

[Русская версия](README.md) · English

A platform where you add your project and Open Fix helps make it safer:
automatic security checks, fix advice, and help from other people.

Open Fix is written in **Rust** with no external dependencies. It checks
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
- Reports: plain text, JSON, terminal `--tui`, and real GUI `--gui` (browser window) and terminal `--term`
- GUI (`--gui`): Code tab (real code, bad line highlighted), AI Chat (full chat, reacts to YouTube links), Works (publish your scan), Banks (bank site check), Projects and Settings
  (black-and-white theme, rounded frames, noise animation, `n`/`p` scrolling)

## Run it

You need [Rust](https://rustup.rs). Then:

```bash
cargo run -- /path/to/project          # plain report
cargo run -- --gui /path/to/project    # real GUI: buttons, path input, cards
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

- [ ] Web interface: add a project by GitHub link
- [x] Rules for keys, SQL injection, XSS, CSP and `*` dependencies
- [x] A–F grade, website check by URL, the little local AI
- [ ] Translate finding texts into English
- [ ] Auto-fixes for simple findings
- [ ] Member profiles and helper ratings

## UI and community works

Not just a terminal: there is a black-and-white page with rounded panels
(like the author's sketch), with the grade, finding cards and a works gallery.

```bash
cargo run -- --web path/to/project       # build open-fix-report.html
cargo run -- --publish "My game" path    # publish your work
cargo run -- --works                     # your and others' works
```

A ready example page is in `web/index.html`. Other people's works are samples
for now: there is no shared server yet, and your works are stored locally in
`~/.open-fix-works.txt`.
