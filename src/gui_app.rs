//! The normal graphical interface.
//!
//! `--gui` starts a tiny local server on 127.0.0.1 and opens the
//! dashboard in the browser. That gives us real buttons, inputs and
//! cards without pulling in a heavy GUI crate, and it looks the same
//! on Windows, Linux and macOS. The old terminal shell is still
//! available as `--term` for people who like it.
//!
//! The server only listens on localhost, so nobody from the network
//! can ask it to scan your files.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;

use crate::{grade, json_escape, scan_path, scan_url, Finding};

/// Start the GUI and open it in the default browser.
/// `initial_target` is the path or URL typed after `--gui`, if any.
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
    // Each OS has its own "open this link" command. If it fails, the
    // user can still copy the URL from the terminal.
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
    let mut buffer = [0u8; 8192];
    let Ok(read) = stream.read(&mut buffer) else { return };
    let request = String::from_utf8_lossy(&buffer[..read]);
    let path = request
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("/")
        .to_string();

    let (content_type, body) = if let Some(query) = path.strip_prefix("/api/scan?") {
        ("application/json; charset=utf-8", scan_to_json(query))
    } else {
        ("text/html; charset=utf-8", GUI_HTML.to_string())
    };

    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(response.as_bytes());
}

/// Run one scan for the GUI and return JSON the page can render.
fn scan_to_json(query: &str) -> String {
    let target = query
        .split('&')
        .find_map(|pair| pair.strip_prefix("target="))
        .map(url_decode)
        .unwrap_or_else(|| ".".to_string());
    let target = target.trim().to_string();
    let target = if target.is_empty() { ".".to_string() } else { target };

    let findings: Result<Vec<Finding>, String> =
        if target.starts_with("http://") || target.starts_with("https://") {
            scan_url(&target)
        } else {
            let root = PathBuf::from(&target);
            if root.exists() {
                Ok(scan_path(&root))
            } else {
                Err(format!("Path not found: {target}"))
            }
        };

    match findings {
        Ok(findings) => findings_json(&target, &findings),
        Err(message) => format!(
            "{{\"error\":\"{}\",\"target\":\"{}\"}}",
            json_escape(&message),
            json_escape(&target)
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

fn url_encode(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' | b':' => {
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

const GUI_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Open Fix</title>
<style>
  :root{--bg:#0a0a0a;--panel:#141414;--panel2:#1c1c1c;--text:#f5f5f5;--muted:#9a9a9a;--line:#2c2c2c;--accent:#fff;--on-accent:#000}
  body.light{--bg:#f4f4f4;--panel:#fff;--panel2:#ececec;--text:#111;--muted:#666;--line:#ddd;--accent:#111;--on-accent:#fff}
  body.color{--bg:#0d1020;--panel:#171b31;--panel2:#20264a;--text:#f2f4ff;--muted:#a7add6;--line:#303863;--accent:#7c5cff;--on-accent:#fff}
  *{box-sizing:border-box}
  body{margin:0;font-family:system-ui,Segoe UI,Arial,sans-serif;background:var(--bg);color:var(--text);display:flex;min-height:100vh}
  aside{width:210px;padding:22px 16px;border-right:1px solid var(--line);display:flex;flex-direction:column;gap:8px}
  .logo{font-size:26px;font-weight:800;margin:4px 8px 20px}
  .logo span{opacity:.45}
  nav button{width:100%;text-align:left;background:none;border:0;color:var(--muted);padding:11px 12px;border-radius:12px;font-size:15px;cursor:pointer}
  nav button.active{background:var(--panel2);color:var(--text)}
  main{flex:1;padding:28px;max-width:1180px;margin:0 auto;width:100%}
  h1{margin:0 0 6px;font-size:30px}
  .sub{color:var(--muted);margin-bottom:22px}
  .scanbar{display:flex;gap:10px;flex-wrap:wrap;margin-bottom:18px}
  input{flex:1;min-width:260px;background:var(--panel);border:1px solid var(--line);color:var(--text);border-radius:14px;padding:14px 16px;font-size:15px}
  button.action{background:var(--accent);color:var(--on-accent);border:0;border-radius:14px;padding:14px 22px;font-weight:700;cursor:pointer;font-size:15px}
  button.ghost{background:var(--panel);color:var(--text);border:1px solid var(--line);border-radius:14px;padding:14px 18px;cursor:pointer;font-size:15px}
  .grid{display:grid;grid-template-columns:320px 1fr;gap:18px}
  @media(max-width:820px){aside{display:none}.grid{grid-template-columns:1fr}}
  .card{background:var(--panel);border:1px solid var(--line);border-radius:22px;padding:22px}
  .grade{font-size:92px;font-weight:900;line-height:1}
  .score{color:var(--muted);font-size:18px;margin:6px 0 16px}
  .bar{height:12px;background:var(--panel2);border-radius:99px;overflow:hidden}
  .bar div{height:100%;background:var(--accent);width:0;transition:width .5s}
  .counts{display:flex;gap:8px;margin-top:16px;flex-wrap:wrap}
  .pill{border:1px solid var(--line);border-radius:99px;padding:6px 12px;font-size:13px;color:var(--muted)}
  .finding{border:1px solid var(--line);border-radius:16px;padding:16px;margin-bottom:12px;background:var(--panel2)}
  .finding b{font-size:15px}
  .meta{color:var(--muted);font-size:13px;margin:5px 0}
  .advice{margin-top:8px;line-height:1.45}
  .level{font-weight:800;font-size:12px;letter-spacing:.06em}
  .HIGH{color:#ff5c5c}.MEDIUM{color:#ffb84d}.LOW{color:#8ab4ff}
  .empty{color:var(--muted);line-height:1.6}
  .themes{margin-top:auto;display:flex;gap:6px}
  .themes button{flex:1;background:var(--panel2);color:var(--text);border:1px solid var(--line);border-radius:10px;padding:8px;cursor:pointer}
</style>
</head>
<body>
<aside>
  <div class="logo">Open<span>Fix</span></div>
  <nav>
    <button class="active">Code</button>
    <button onclick="setTarget('examples/vulnerable-test.cpp')">C++ test</button>
    <button onclick="setTarget('https://example.com')">Website</button>
    <button onclick="alert('Works gallery is in the --web report for now')">Works</button>
    <button onclick="alert('Run: cargo run -- --brain')">AI Brain</button>
  </nav>
  <div class="themes">
    <button onclick="theme('')">Black</button>
    <button onclick="theme('light')">White</button>
    <button onclick="theme('color')">Color</button>
  </div>
</aside>
<main>
  <h1>Security check</h1>
  <div class="sub">Type a project path, a file, or a website URL. Then press Scan.</div>
  <div class="scanbar">
    <input id="target" placeholder="Path to project, file.exe, or https://site.example">
    <button class="action" id="scanBtn" onclick="scan()">Scan</button>
    <button class="ghost" onclick="setTarget('examples/vulnerable-test.cpp')">Try C++ test</button>
  </div>
  <div class="grid">
    <section class="card">
      <div class="empty">Security grade</div>
      <div class="grade" id="grade">–</div>
      <div class="score" id="score">Not scanned yet</div>
      <div class="bar"><div id="barFill"></div></div>
      <div class="counts">
        <span class="pill" id="cHigh">HIGH 0</span>
        <span class="pill" id="cMed">MEDIUM 0</span>
        <span class="pill" id="cLow">LOW 0</span>
      </div>
    </section>
    <section class="card">
      <h2 style="margin-top:0">Findings</h2>
      <div id="results" class="empty">Press Scan and the problems will appear here, with advice how to fix each one.</div>
    </section>
  </div>
</main>
<script>
const input=document.getElementById('target');
const params=new URLSearchParams(location.search);
input.value=params.get('target')||'.';
function theme(name){document.body.className=name}
function setTarget(value){input.value=value;scan()}
function esc(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
async function scan(){
  const btn=document.getElementById('scanBtn');
  btn.disabled=true;btn.textContent='Scanning...';
  document.getElementById('results').innerHTML='<div class="empty">Scanning, one moment...</div>';
  try{
    const res=await fetch('/api/scan?target='+encodeURIComponent(input.value));
    const data=await res.json();
    if(data.error){
      document.getElementById('grade').textContent='!';
      document.getElementById('score').textContent=data.error;
      document.getElementById('results').innerHTML='<div class="empty">'+esc(data.error)+'</div>';
      return;
    }
    document.getElementById('grade').textContent=data.grade;
    document.getElementById('score').textContent=data.score+' / 100 · '+data.target;
    document.getElementById('barFill').style.width=data.score+'%';
    document.getElementById('cHigh').textContent='HIGH '+data.high;
    document.getElementById('cMed').textContent='MEDIUM '+data.medium;
    document.getElementById('cLow').textContent='LOW '+data.low;
    if(!data.findings.length){
      document.getElementById('results').innerHTML='<div class="empty">No obvious problems found. Good job!</div>';
      return;
    }
    document.getElementById('results').innerHTML=data.findings.map(f=>
      '<article class="finding"><span class="level '+esc(f.level)+'">'+esc(f.level)+'</span> <b>'+esc(f.description)+'</b>'+
      '<div class="meta">'+esc(f.file)+':'+f.line+(f.context?' · '+esc(f.context):'')+'</div>'+
      '<div class="advice">'+esc(f.advice)+'</div></article>'
    ).join('');
  }catch(e){
    document.getElementById('results').innerHTML='<div class="empty">Could not reach the local Open Fix server. Is the terminal window still open?</div>';
  }finally{
    btn.disabled=false;btn.textContent='Scan';
  }
}
input.addEventListener('keydown',e=>{if(e.key==='Enter')scan()});
scan();
</script>
</body>
</html>
"#;
