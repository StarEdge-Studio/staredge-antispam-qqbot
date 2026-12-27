import unittest
from contextlib import chdir
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import nonebot
from nonebot.adapters.onebot.v11 import Message, MessageSegment

# 插件导入时会读取工作目录的配置，测试不依赖本机白名单或数据库。
nonebot.init(log_level="ERROR")
with TemporaryDirectory() as directory, chdir(directory):
    Path("antispam.toml").write_text('[domain]\nmode = "whitelist"\nrules = ["safe.com"]\n', encoding="utf-8")
    from plugins.antispam import detection
    from plugins.antispam.config import _read_list


class DomainTest(unittest.TestCase):
    def test_ordinary_text(self):
        for text in (
            "0.3%，足够了",
            "增长 12.50% 或 0.03‰",
            "价格 9.99 元",
            "3.5kg，0.2s，2.4GHz",
            "2026.12.27",
            "Python 3.12.3",
            "v1.2.3-beta.4",
            "U.S.A.",
            "a.b.c",
            "photo.jpg report.pdf index.html whitelist.txt",
            "999.0.0.1",
            "bad-.com",
            "-bad.com",
            r"src/main.py ./README.md C:\downloads\file.zip",
            "x" * 64 + ".com",
        ):
            with self.subTest(text=text):
                self.assertEqual(detection._extract_domains(text), [])
                self.assertIsNone(detection._detect_text([text]))

    def test_only_host_is_checked(self):
        for text in (
            "访问 https://Sub.Safe.COM:443/files/v1.2.3/file.zip?name=demo.net#note.md",
            "sub.safe.com/path/index.html",
            "first.name@sub.safe.com",
            "https://user.name:pw@sub.safe.com/",
            "https://sub.safe.com/download?name=附件demo.zip",
            "first.name+tag@sub.safe.com",
        ):
            with self.subTest(text=text):
                self.assertEqual(detection._extract_domains(text), ["sub.safe.com"])
                self.assertIsNone(detection._detect_text([text]))

    def test_whitelist_checks_every_domain(self):
        for text in (
            "0.3%，足够了，另见 123.com",
            "safe.com bad.net",
            "bad.net safe.com",
            "https://safe.com/file.zip，另见bad.net哦",
            "https://safe.com/?next=https://bad.net",
            "https://safe.com@bad.net",
            "safe.com.bad.net",
            "unsafe.com",
            "t.me/test",
            "192.0.2.1:8080",
            "https://server.internal",
            "xn--e1afmkfd.xn--p1ai",
            "safe.com...bad.net",
            "https://safe.com/ok|bad.net",
            "safe.com?url=//bad.net",
            "https://file.zip",
            "file.zip",
        ):
            with self.subTest(text=text):
                hit = detection._detect_text([text])
                self.assertIsNotNone(hit)
                self.assertEqual(hit.label, "域名白名单外")

    def test_custom_whitelist_suffix_and_trailing_dot(self):
        config = replace(detection.config, domains=(".Safe.Internal.",))
        with patch.object(detection, "config", config):
            self.assertIsNone(detection._detect_text(["sub.safe.internal."]))
            self.assertIsNotNone(detection._detect_text(["safe.internal other.internal"]))

    def test_blacklist_and_custom_suffix(self):
        config = replace(detection.config, domain_mode="blacklist", domains=("bad.net", "bad.example"))
        with patch.object(detection, "config", config):
            self.assertIsNone(detection._detect_text(["0.3% https://safe.com/bad.net"]))
            hit = detection._detect_text(["safe.com", "SUB.BAD.NET"])
            self.assertEqual(hit.label, "域名黑名单-第1条")
            self.assertEqual(detection._detect_text(["bad.example"]).index, 2)


class ConfigTest(unittest.TestCase):
    def test_missing_file_keeps_other_checks_active(self):
        with TemporaryDirectory() as directory, patch("plugins.antispam.config.logger.warning") as warn:
            rules = _read_list("./whitelist.txt", Path(directory))
            warn.assert_called_once()
            self.assertEqual(rules, ())
        config = replace(detection.config, domains=rules, keyword_mode="blacklist", keywords=("引流",))
        with patch.object(detection, "config", config):
            self.assertIsNone(detection._detect_text(["example.net"]))
            self.assertEqual(detection._detect_text(["example.net 引流"]).kind, "关键词")

    def test_file_and_single_rule(self):
        with TemporaryDirectory() as directory:
            base = Path(directory)
            (base / "domains.txt").write_text("safe.com\n# comment\n\n", encoding="utf-8-sig")
            self.assertEqual(_read_list("domains.txt", base), ("safe.com",))
            self.assertEqual(_read_list("safe.com", base), ("safe.com",))

    def test_invalid_regex_does_not_reject_everything(self):
        config = replace(detection.config, regex_mode="whitelist", regexes=("[",))
        with patch.object(detection, "config", config):
            self.assertIsNone(detection._detect_text(["普通消息"]))
        with patch.object(detection, "config", replace(config, regexes=("[", "允许"))):
            self.assertIsNone(detection._detect_text(["允许"]))
            self.assertEqual(detection._detect_text(["其他"]).kind, "regex")


class MessageTest(unittest.IsolatedAsyncioTestCase):
    async def test_no_qr_download_without_domain_rules(self):
        message = Message(MessageSegment("image", {"url": "https://example.net/image.jpg"}))
        with (
            patch.object(detection, "config", replace(detection.config, domains=())),
            patch.object(detection, "_decode_qr_from_url") as decode,
        ):
            hit, _ = await detection.detect(AsyncMock(), SimpleNamespace(message=message))
            self.assertIsNone(hit)
            decode.assert_not_awaited()

    async def test_forward_and_qr_use_same_rules(self):
        bot = AsyncMock()
        bot.call_api.return_value = {"messages": [{"content": "0.3%，足够了"}]}
        message = Message(MessageSegment("forward", {"id": "1"}))
        message += MessageSegment("image", {"url": "https://example.net/image.jpg"})
        event = SimpleNamespace(message=message)
        with patch.object(detection, "_decode_qr_from_url") as decode:
            decode.return_value = ["3.14", "https://safe.com/file.zip"]
            hit, _ = await detection.detect(bot, event)
            self.assertIsNone(hit)
            decode.return_value = ["safe.com", "bad.net"]
            hit, content = await detection.detect(bot, event)
            self.assertEqual(hit.label, "域名白名单外")
            self.assertIn("[二维码]", content)
