#!/usr/bin/env python3
"""Auto-Telegram: local news digest from public Telegram channels.

Reads public channel web previews (https://t.me/s/<channel>), removes
duplicates, rewrites posts into a short digest with source links and
publishes it to your own Telegram channel through your own bot.

Only the Python standard library is used: no pip installs, no build
tools. Run a preview first:

    python auto_telegram.py --dry-run

Then put TELEGRAM_BOT_TOKEN and TELEGRAM_CHANNEL into .env and run:

    python auto_telegram.py

Your bot token is a secret. It lives only in your local .env file,
which is listed in .gitignore and must never be committed.
"""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import os
import re
import sys
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent
STATE_FILE = ROOT / "seen.json"
SOURCES_FILE = ROOT / "sources.txt"
ENV_FILE = ROOT / ".env"

# Words that make a post more likely to be important. The score only
# decides ordering inside the digest, nothing is hidden by it.
IMPORTANT_WORDS = [
    "терміново", "увага", "ракет", "шахед", "баліст", "вибух", "атак",
    "обстріл", "тривог", "зсу", "фронт", "наступ", "звільн", "удар",
    "срочно", "внимание", "ракет", "взрыв", "атак", "обстрел", "тревог",
    "breaking", "urgent", "missile", "attack", "explosion",
]


@dataclass
class Post:
    channel: str
    post_id: str
    text: str
    published: str = ""

    @property
    def url(self) -> str:
        return f"https://t.me/{self.channel}/{self.post_id}"

    @property
    def key(self) -> str:
        return f"{self.channel}/{self.post_id}"

    @property
    def fingerprint(self) -> str:
        normalized = re.sub(r"\W+", " ", self.text.lower()).strip()
        return hashlib.sha1(normalized[:300].encode("utf-8")).hexdigest()


def load_env(path: Path = ENV_FILE) -> dict[str, str]:
    """Read KEY=value pairs from .env; real environment wins."""
    values: dict[str, str] = {}
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip().strip('"').strip("'")
    for key in list(values):
        if key in os.environ:
            values[key] = os.environ[key]
    return values


def load_sources(path: Path = SOURCES_FILE) -> list[str]:
    """One public channel username per line, @ is optional."""
    if not path.exists():
        return []
    sources = []
    for line in path.read_text(encoding="utf-8").splitlines():
        name = line.strip().lstrip("@")
        # Accept full links like https://t.me/Sternenko too.
        name = re.sub(r"^https?://t\.me/(s/)?", "", name).strip("/")
        if name and not name.startswith("#"):
            sources.append(name)
    return sources


def strip_tags(fragment: str) -> str:
    fragment = re.sub(r"<br\s*/?>", "\n", fragment, flags=re.I)
    fragment = re.sub(r"<[^>]+>", " ", fragment)
    text = html.unescape(fragment)
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\n\s*\n+", "\n", text)
    return text.strip()


def parse_channel_page(page_html: str, channel: str) -> list[Post]:
    """Extract posts from a public t.me/s/<channel> preview page."""
    posts: list[Post] = []
    # Each message block carries data-post="channel/123".
    blocks = re.split(r'data-post="', page_html)[1:]
    for block in blocks:
        match = re.match(r"([^\"/]+)/(\d+)\"", block)
        if not match:
            continue
        post_id = match.group(2)
        text_match = re.search(
            r'class="tgme_widget_message_text[^"]*"[^>]*>(.*?)</div>',
            block,
            flags=re.S,
        )
        if not text_match:
            continue
        text = strip_tags(text_match.group(1))
        if len(text) < 20:  # stickers, service messages, empty media
            continue
        time_match = re.search(r'<time[^>]+datetime="([^"]+)"', block)
        posts.append(
            Post(
                channel=channel,
                post_id=post_id,
                text=text,
                published=time_match.group(1) if time_match else "",
            )
        )
    # The preview is oldest-first; a digest wants newest first, and
    # duplicate ids (pinned message) should appear once.
    seen: set[str] = set()
    unique: list[Post] = []
    for post in reversed(posts):
        if post.key not in seen:
            seen.add(post.key)
            unique.append(post)
    return unique


def fetch_channel(channel: str, timeout: int = 20) -> list[Post]:
    url = f"https://t.me/s/{urllib.parse.quote(channel)}"
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "Auto-Telegram/0.1 (local news digest)"},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        page = response.read().decode("utf-8", errors="ignore")
    return parse_channel_page(page, channel)


def split_sentences(text: str) -> list[str]:
    flat = re.sub(r"\s+", " ", text).strip()
    parts = re.split(r"(?<=[.!?…])\s+", flat)
    return [part.strip() for part in parts if len(part.strip()) > 2]


def summarize(text: str, max_chars: int = 320) -> tuple[str, str]:
    """Short title + 1-2 sentence summary, in our own layout.

    This is extractive: it keeps the author's key sentences instead of
    copying the whole post, and the digest always links the source.
    """
    sentences = split_sentences(text)
    if not sentences:
        return text[:90], text[:max_chars]
    title = sentences[0]
    if len(title) > 110:
        title = title[:107].rsplit(" ", 1)[0] + "…"
    body_parts: list[str] = []
    total = 0
    for sentence in sentences[1:]:
        if total + len(sentence) > max_chars:
            break
        body_parts.append(sentence)
        total += len(sentence) + 1
        if len(body_parts) >= 2:
            break
    return title, " ".join(body_parts)


def importance(post: Post) -> int:
    lowered = post.text.lower()
    return sum(1 for word in IMPORTANT_WORDS if word in lowered)


def format_digest(posts: list[Post], style: str = "short") -> str:
    now = datetime.now().strftime("%H:%M")
    if style == "fun":
        header = f"🗞 Новости без воды · {now}"
    else:
        header = f"🗞 Главное · {now}"
    lines = [header, ""]
    for post in sorted(posts, key=importance, reverse=True):
        title, body = summarize(post.text)
        lines.append(f"• {title}")
        if body and style != "short":
            lines.append(body)
        elif body:
            lines.append(body)
        lines.append(f"Источник: @{post.channel} {post.url}")
        lines.append("")
    return "\n".join(lines).strip()


def load_state() -> dict:
    if STATE_FILE.exists():
        try:
            return json.loads(STATE_FILE.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return {}
    return {}


def save_state(state: dict) -> None:
    STATE_FILE.write_text(
        json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8"
    )


def fresh_posts(posts: list[Post], state: dict) -> list[Post]:
    seen_ids = set(state.get("ids", []))
    seen_fingerprints = set(state.get("fingerprints", []))
    fresh = []
    for post in posts:
        if post.key in seen_ids or post.fingerprint in seen_fingerprints:
            continue
        seen_ids.add(post.key)
        seen_fingerprints.add(post.fingerprint)
        fresh.append(post)
    return fresh


def remember(posts: list[Post], state: dict) -> None:
    ids = list(dict.fromkeys(state.get("ids", []) + [p.key for p in posts]))
    fingerprints = list(
        dict.fromkeys(state.get("fingerprints", []) + [p.fingerprint for p in posts])
    )
    # Keep the state file small: the last 2000 posts are plenty.
    state["ids"] = ids[-2000:]
    state["fingerprints"] = fingerprints[-2000:]
    save_state(state)


def publish(token: str, channel: str, text: str) -> None:
    """Send the digest to your channel through your own bot.

    Telegram messages are limited to 4096 characters, so a long
    digest is split on paragraph boundaries.
    """
    chunks: list[str] = []
    current = ""
    for paragraph in text.split("\n\n"):
        piece = paragraph if not current else current + "\n\n" + paragraph
        if len(piece) > 4000 and current:
            chunks.append(current)
            current = paragraph
        else:
            current = piece
    if current:
        chunks.append(current)

    for chunk in chunks:
        payload = urllib.parse.urlencode(
            {
                "chat_id": channel,
                "text": chunk,
                "disable_web_page_preview": "true",
            }
        ).encode()
        request = urllib.request.Request(
            f"https://api.telegram.org/bot{token}/sendMessage", data=payload
        )
        with urllib.request.urlopen(request, timeout=30) as response:
            answer = json.loads(response.read().decode("utf-8"))
        if not answer.get("ok"):
            raise RuntimeError(f"Telegram refused the message: {answer}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Auto-Telegram news digest")
    parser.add_argument("--dry-run", action="store_true",
                        help="print the digest instead of publishing it")
    parser.add_argument("--limit", type=int, default=8,
                        help="maximum posts in one digest (default 8)")
    parser.add_argument("--style", choices=["short", "detailed", "fun"],
                        default="short", help="digest style")
    args = parser.parse_args(argv)

    sources = load_sources()
    if not sources:
        print("No sources. Add public channel usernames to sources.txt, "
              "one per line, for example: ssternenko")
        return 2

    all_posts: list[Post] = []
    for channel in sources:
        try:
            posts = fetch_channel(channel)
            print(f"@{channel}: {len(posts)} posts in preview")
            all_posts.extend(posts)
        except Exception as error:  # one bad source must not kill the digest
            print(f"@{channel}: could not fetch ({error})")

    state = load_state()
    fresh = fresh_posts(all_posts, state)[: args.limit]
    if not fresh:
        print("Nothing new since the last run.")
        return 0

    digest = format_digest(fresh, style=args.style)
    if args.dry_run:
        print("\n--- DIGEST PREVIEW (not published) ---\n")
        print(digest)
        return 0

    env = load_env()
    token = env.get("TELEGRAM_BOT_TOKEN", "")
    channel = env.get("TELEGRAM_CHANNEL", "")
    if not token or not channel:
        print("Set TELEGRAM_BOT_TOKEN and TELEGRAM_CHANNEL in .env first "
              "(see .env.example). Use --dry-run to preview without them.")
        return 2

    publish(token, channel, digest)
    remember(fresh, state)
    print(f"Published {len(fresh)} posts to {channel}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
