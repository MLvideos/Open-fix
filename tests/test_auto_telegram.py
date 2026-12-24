import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from auto_telegram import (
    Post,
    format_digest,
    fresh_posts,
    parse_channel_page,
    summarize,
)

FIXTURE = """
<div class="tgme_widget_message" data-post="Sternenko/101">
  <div class="tgme_widget_message_text js-message_text">Перша новина дня. Деталі тут.<br>Ще рядок.</div>
  <time datetime="2026-12-24T10:00:00+00:00"></time>
</div>
<div class="tgme_widget_message" data-post="Sternenko/102">
  <div class="tgme_widget_message_text js-message_text">Терміново: ракетна атака по місту. Працює ППО, залишайтесь в укриттях.</div>
  <time datetime="2026-12-24T11:00:00+00:00"></time>
</div>
"""


class ParseTest(unittest.TestCase):
    def test_parses_posts_newest_first(self):
        posts = parse_channel_page(FIXTURE, "Sternenko")
        self.assertEqual([p.post_id for p in posts], ["102", "101"])
        self.assertEqual(posts[0].url, "https://t.me/Sternenko/102")
        self.assertIn("ракетна атака", posts[0].text)

    def test_summarize_title_and_body(self):
        title, body = summarize("Заголовок новини. Перша деталь. Друга деталь. Третя.")
        self.assertEqual(title, "Заголовок новини.")
        self.assertIn("Перша деталь.", body)

    def test_dedupe_by_id_and_text(self):
        post = Post("A", "1", "Одна і та сама новина про важливу подію дня.")
        copy = Post("B", "9", "Одна і та сама новина про важливу подію дня.")
        state = {"ids": [], "fingerprints": []}
        fresh = fresh_posts([post, copy], state)
        self.assertEqual(len(fresh), 1)

    def test_digest_has_source_link(self):
        digest = format_digest([Post("Sternenko", "102", "Терміново: атака. Деталі.")])
        self.assertIn("https://t.me/Sternenko/102", digest)
        self.assertIn("@Sternenko", digest)


if __name__ == "__main__":
    unittest.main()
