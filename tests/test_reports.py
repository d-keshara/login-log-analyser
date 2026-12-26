"""The reports must be safe to open, honest and complete."""

import csv
import io
import json
import re
import unittest
from html.parser import HTMLParser
from unittest import mock

from loginlog import cli
from loginlog.report_data import csv_report, json_report, safe_cell
from loginlog.report_html import html_report
from loginlog.report_text import text_report
from loginlog.rules import Limits
from tests.helpers import LogTest, accepted, failed, login, web

ATTACK = [failed(seconds=i, pid=i) for i in range(12)]
SCRIPT = '<script>alert(1)</script>"\'&'


class TagList(HTMLParser):
    def __init__(self, text):
        super().__init__()
        self.tags, self.attributes = set(), set()
        self.feed(text)

    def handle_starttag(self, tag, attributes):
        self.tags.add(tag)
        self.attributes |= {name for name, _ in attributes}


class Html(LogTest):
    def test_hostile_text_is_escaped(self):
        lines = [failed(account=SCRIPT, seconds=i) for i in range(12)]
        page = html_report(self.report(lines, name="auth&log"))
        parsed = TagList(page)
        self.assertNotIn("script", parsed.tags)
        self.assertIn("&lt;script&gt;", page)
        self.assertFalse({name for name in parsed.attributes if name.startswith("on") or name == "style"})

    def test_policy_and_no_outside_files(self):
        page = html_report(self.report(ATTACK))
        self.assertIn("default-src 'none'", page)
        self.assertEqual(TagList(page).tags & {"script", "link", "img", "iframe", "form", "object"}, set())
        self.assertNotRegex(page, r"(src=|url\(|@import)")

    def test_timeline_stays_small(self):
        lines = [failed(seconds=0, iso=True), failed(iso=True).replace("2026-", "1995-")]
        report = self.report(lines)
        self.assertLessEqual(len(report.bars), 60)
        self.assertEqual(sum(bar[1] for bar in report.bars), 2)

    def test_long_tables_say_so(self):
        lines = [failed(f"192.0.2.{i}", seconds=i * 900) for i in range(80)]
        self.assertIn("Showing 50 of 80", html_report(self.report(lines)))


class Data(LogTest):
    def test_json(self):
        data = json.loads(json_report(self.report(ATTACK)))
        self.assertEqual(data["findings"][0]["rule"], "ssh-brute-force")
        self.assertEqual(data["limits"]["failures"], 10)
        self.assertTrue(data["complete"])

    def test_csv_formula(self):
        for text in ("=1+1", "+1", "-1", "@SUM(A1)", " =1"):
            self.assertTrue(safe_cell(text).startswith("'"))
        lines = [failed(f"192.0.2.{i}", '=HYPERLINK("http://example.com")', seconds=i) for i in range(1, 7)]
        rows = list(csv.DictReader(io.StringIO(csv_report(self.report(lines)))))
        self.assertEqual(rows[0]["account"], "'=HYPERLINK(\"http://example.com\")")


class EveryReport(LogTest):
    def all_reports(self, report):
        return {"text": text_report(report), "html": html_report(report),
                "json": json_report(report), "csv": csv_report(report)}

    def test_mask_hides_everything(self):
        lines = ATTACK + [failed("192.0.2.77", "nimal", 20), accepted(seconds=30)]
        for name, text in self.all_reports(self.report(lines, mask=True)).items():
            self.assertNotRegex(text, r"203\.0\.113|192\.0\.2|nimal|(?<!:)root", name)
            self.assertIn("address-1", text, name)

    def test_mask_works_for_web_logs(self):
        lines = [web("GET /home/nimal HTTP/1.1", 401, user="nimal", seconds=i) for i in range(12)]
        for name, text in self.all_reports(self.report(lines, mask=True)).items():
            self.assertNotRegex(text, r"203\.0\.113|nimal", name)

    def test_limits_are_shown(self):
        for name, text in self.all_reports(self.report(ATTACK, limits=Limits(failures=7, window=3))).items():
            self.assertRegex(text, r'7 from one address in 3 minutes|"failures": 7', name)

    def test_clean_result_is_honest(self):
        for text in (text_report(self.report([failed()])), html_report(self.report([failed()]))):
            self.assertRegex(re.sub(r"\s+", " ", text), "does not prove that there was no attack")

    def test_web_reports_say_what_is_not_known(self):
        self.assertIn("Web results are hints", text_report(self.report([login()])))


class CommandLine(LogTest):
    def test_exit_codes(self):
        self.assertEqual(self.run_tool(self.file([failed()]))[0], 0)
        self.assertEqual(self.run_tool(self.file(ATTACK))[0], 1)
        for path in (self.file(b"", "empty.log"), self.folder / "missing.log", self.folder):
            code, out, err = self.run_tool(path)
            self.assertEqual((code, out), (2, ""))
            self.assertIn("could not be completed", err)

    def test_incomplete_check_without_findings(self):
        code, out, _ = self.run_tool(self.file([failed()], "good.log"), self.file(b"", "bad.log"))
        self.assertEqual(code, 2)
        self.assertIn("incomplete", out)

    def test_incomplete_check_with_findings(self):
        code, out, _ = self.run_tool(self.file(ATTACK, "good.log"), self.file(b"", "bad.log"))
        self.assertEqual(code, 1)
        self.assertIn("there may be more", out)

    def test_reports_are_written(self):
        names = {kind: self.folder / f"my report.{kind}" for kind in ("html", "json", "csv")}
        self.run_tool(self.file(ATTACK), *(f"--{kind}={path}" for kind, path in names.items()))
        for path in names.values():
            self.assertGreater(path.stat().st_size, 200)

    def test_a_log_is_never_overwritten(self):
        path = self.file(ATTACK)
        before = path.read_bytes()
        code, _, err = self.run_tool(path, "--html", path)
        self.assertEqual((code, path.read_bytes()), (2, before))
        self.assertIn("not written over it", err)

    def test_wildcards(self):
        self.file(ATTACK, "a.log")
        self.assertEqual(self.run_tool(self.folder / "*.log")[0], 1)

    def test_wrong_options(self):
        path = self.file(ATTACK)
        for option in ("--window=0", "--failures=-1", "--failures=x", "--timezone=Colombo", "--collected=soon",
                       "--login-path=login"):
            self.assertEqual(self.run_tool(path, option)[0], 2, option)

    def test_terminal_codes_in_a_log_are_not_printed(self):
        lines = [failed(account="\x1b[2Jbad", seconds=i) for i in range(12)]
        self.assertNotIn("\x1b", self.run_tool(self.file(lines))[1])

    def test_guided_mode(self):
        path = self.file(ATTACK, "my log.log")
        answers = ["wrong.log", f'"{path}"', "", "Colombo", "+05:30", "y"]
        with (mock.patch("builtins.input", side_effect=answers), mock.patch.object(cli.webbrowser, "open") as opened,
              mock.patch.object(cli, "REPORT_FOLDER", self.folder / "reports")):
            code, out, _ = self.run_tool()
        self.assertEqual(code, 1)
        self.assertIn("address-1", out)
        self.assertIn("+05:30", out)
        opened.assert_called_once()

    def test_guided_mode_without_a_file(self):
        with mock.patch("builtins.input", side_effect=[""]):
            self.assertEqual(self.run_tool()[0], 2)


if __name__ == "__main__":
    unittest.main()
