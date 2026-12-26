"""Formats, dates, damaged files and hostile lines."""

import gzip
import os
import time
import unittest
from datetime import date, datetime, timezone

from loginlog.analysis import Settings, analyse
from loginlog.parsers import SshParser, WebParser
from loginlog.reader import LogError
from loginlog.times import parse_zone, show
from tests.helpers import COLLECTED, LogTest, accepted, failed, login, ssh, web


class Formats(LogTest):
    def test_detection(self):
        self.assertEqual(self.report([failed()]).files[0].format, "ssh")
        self.assertEqual(self.report([failed(iso=True)]).files[0].format, "ssh")
        self.assertEqual(self.report([login()]).files[0].format, "web")

    def test_common_format_without_agent(self):
        line = web(status=401).rsplit(' "-"', 1)[0]
        self.assertEqual(self.report([line]).addresses[0].web, 1)

    def test_gzip_with_any_name(self):
        data = gzip.compress("\n".join(failed(seconds=i) for i in range(10)).encode())
        self.assertEqual(len(self.report(data, "auth.log.2.gz").findings), 1)
        self.assertEqual(len(self.report(data, "no-extension").findings), 1)

    def test_windows_line_ends_and_encodings(self):
        text = "\r\n".join(failed(seconds=i) for i in range(10))
        for encoding in ("utf-8", "utf-8-sig", "utf-16"):
            self.assertEqual(len(self.report(text.encode(encoding)).findings), 1, encoding)

    def test_several_files_are_joined(self):
        one = self.file([failed(seconds=i) for i in range(5)], "auth.log.1")
        two = self.file([failed(seconds=i) for i in range(5, 10)], "auth.log")
        report = analyse([two, one], Settings(collected=COLLECTED))
        self.assertEqual(report.findings[0].count, 10)

    def test_same_content_is_counted_once(self):
        lines = [failed(seconds=i) for i in range(6)]
        report = analyse([self.file(lines, "a.log"), self.file(lines, "b.log")], Settings(collected=COLLECTED))
        self.assertEqual(report.addresses[0].failed, 6)
        self.assertEqual(report.problems, [])
        self.assertTrue(any("same content as a.log" in note for note in report.notes))


class FailedChecks(LogTest):
    """A check that did not happen must never look like good news."""

    def assert_error(self, data, text, **settings):
        with self.assertRaisesRegex(LogError, text):
            self.report(data, **settings)

    def test_unusable_files(self):
        self.assert_error(b"", "empty")
        self.assert_error(b"\n\n  \n", "empty")
        self.assert_error([b"\x00\xff".decode("latin-1") * 50] * 5, "not recognised")
        self.assert_error(["hello", "world"], "not recognised")
        self.assert_error([failed()], "no line could be read as a web log", format="web")

    def test_system_log_without_sshd(self):
        self.assert_error([ssh("session opened", program="cron")], "no lines from sshd")

    def test_missing_file_and_folder(self):
        for path, text in ((self.folder / "nothing.log", "not found"), (self.folder, "folder")):
            with self.assertRaisesRegex(LogError, text):
                analyse([path], Settings())

    def test_one_bad_file_makes_the_result_incomplete(self):
        good, bad = self.file([failed()], "good.log"), self.file(b"", "bad.log")
        report = analyse([good, bad], Settings(collected=COLLECTED))
        self.assertEqual(len(report.problems), 1)
        self.assertIn("incomplete", report.verdict)

    def test_damaged_gzip(self):
        data = gzip.compress(os.urandom(10) + ("\n" + "\n".join(
            failed(seconds=i, pid=i * 7919 % 65536) for i in range(3000))).encode())
        report = self.report(data[:len(data) // 2])
        self.assertIn("damaged", report.problems[0])

    def test_unreadable_lines_are_counted(self):
        report = self.report([failed(seconds=i) for i in range(20)] + ["what is this?"])
        self.assertEqual((report.files[0].unreadable, report.files[0].unreadable_at), (1, [21]))
        self.assertEqual(report.problems, [])
        self.assertTrue(any("line 21" in note for note in report.notes))

    def test_many_unreadable_lines_make_it_incomplete(self):
        report = self.report([failed(), failed(), "junk"])
        self.assertIn("1 of 3 lines", report.problems[0])


class Dates(LogTest):
    def first_and_last(self, lines, **settings):
        file = self.report(lines, **settings).files[0]
        return show(file.first, timezone.utc), show(file.last, timezone.utc)

    @staticmethod
    def at(stamp):
        return f"{stamp} web01 sshd[1]: Failed password for root from 203.0.113.5 port 1 ssh2"

    def test_new_year(self):
        lines = [self.at("Dec 31 23:59:58"), self.at("Jan  1 00:00:02")]
        self.assertEqual(self.first_and_last(lines, collected=date(2027, 1, 3)),
                         ("2026-12-31 23:59:58", "2027-01-01 00:00:02"))
        report = self.report(lines, collected=date(2027, 1, 3))
        self.assertTrue(any("crosses New Year" in note for note in report.notes))

    def test_late_line_at_new_year(self):
        lines = [self.at(s) for s in ("Dec 31 23:59:58", "Jan  1 00:00:00", "Dec 31 23:59:59", "Jan  1 00:00:01")]
        self.assertEqual(self.first_and_last(lines, collected=date(2027, 1, 3)),
                         ("2026-12-31 23:59:58", "2027-01-01 00:00:01"))

    def test_december_log_read_in_january(self):
        self.assertEqual(self.first_and_last([self.at("Dec 30 10:00:00")], collected=date(2027, 1, 3))[0],
                         "2026-12-30 10:00:00")

    def test_attack_across_new_year_is_one_finding(self):
        lines = [self.at(f"Dec 31 23:59:{50 + i}") for i in range(5)] + [self.at(f"Jan  1 00:00:0{i}") for i in range(5)]
        self.assertEqual(self.rules(lines, collected=date(2027, 1, 3)), ["ssh-brute-force"])

    def test_file_date_is_used_and_stated(self):
        path = self.file([self.at("Dec 30 10:00:00")])
        changed = datetime(2025, 1, 2, tzinfo=timezone.utc).timestamp()
        os.utime(path, (changed, changed))
        report = analyse([path], Settings())
        self.assertEqual(report.files[0].years, [2024])
        self.assertIn("the date the file was last changed", report.notes[0])

    def test_leap_day(self):
        self.assertEqual(self.first_and_last([self.at("Feb 29 10:00:00")], collected=date(2028, 3, 1))[0],
                         "2028-02-29 10:00:00")
        report = self.report([self.at("Feb 28 10:00:00"), self.at("Feb 29 10:00:00")], collected=date(2027, 3, 1))
        self.assertEqual(report.files[0].unreadable, 1)

    def test_impossible_dates_are_unreadable(self):
        parser = SshParser()
        for stamp in ("Feb 30 10:00:00", "Foo 10 10:00:00", "Jan 10 25:00:00", "2026-13-01T10:00:00Z",
                      "9999-01-01T00:00:00Z", "2026-01-01T00:00:00+99:00"):
            self.assertIsNone(parser.parse(self.at(stamp)), stamp)

    def test_zones(self):
        stamps = ["2026-12-10T10:00:00+05:30", "2026-12-10T04:30:00Z", "2026-12-10T04:30:00.123456+0000",
                  "2026-12-09T23:30:00-05:00"]
        self.assertEqual(len({SshParser().parse(self.at(stamp)).time for stamp in stamps}), 1)

    def test_zone_setting_applies_to_dates_without_one(self):
        self.assertEqual(self.first_and_last([self.at("Dec 10 10:00:00")], zone=parse_zone("+05:30"))[0],
                         "2026-12-10 04:30:00")

    def test_ssh_and_web_times_can_be_compared(self):
        line = web(status=401).replace("10:00:00 +0000", "15:30:00 +0530")
        self.assertEqual(WebParser(()).parse(line).time, SshParser().parse(failed(iso=True)).time)

    def test_wrong_zones(self):
        for text in ("", "Colombo", "+24:00", "+05:75", "5"):
            with self.assertRaises(ValueError):
                parse_zone(text)


class HostileLines(LogTest):
    def test_username_cannot_blame_another_address(self):
        fake = "x from 192.0.2.1 port 22 ssh2"
        event = SshParser().parse(failed(account=f"invalid user {fake}")).event
        self.assertEqual((event.address, event.account), ("203.0.113.5", fake))
        event = SshParser().parse(failed(account="root from 192.0.2.1 port 22 ssh2: x")).event
        self.assertEqual(event.address, "203.0.113.5")

    def test_username_cannot_fake_an_accepted_login(self):
        event = SshParser().parse(failed(account="a: Accepted password for root from 192.0.2.1 port 1 ssh2")).event
        self.assertEqual((event.kind, event.address), ("failed", "203.0.113.5"))

    def test_empty_username(self):
        self.assertEqual(SshParser().parse(failed(account="invalid user ")).event.account, "(empty)")

    def test_web_fields_cannot_fake_a_status(self):
        lines = [web(r'GET /\" 401 5 HTTP/1.1', 200), web(agent='x" 401 5 "-'),
                 web(user=r'a [10/Dec/2026:10:00:00 +0000] \"GET / HTTP/1.1\" 401 5')]
        self.assertEqual(self.report(lines).addresses, [])

    def test_bad_web_requests_are_still_read(self):
        report = self.report([web("-", 408), web(r"\x16\x03\x01", 400), web("GET http://[bad HTTP/1.1", 400)])
        self.assertEqual(report.files[0].unreadable, 0)

    def test_control_characters_become_visible(self):
        event = SshParser().parse(failed(account="a\x1b[2J\u202eb")).event
        self.assertEqual(event.account, r"a\u001b[2J\u202eb")

    def test_huge_repeat_number(self):
        self.assertIsNone(SshParser().parse(ssh("message repeated 999999999 times: [ Failed password for a from 192.0.2.1 port 1 ssh2]")))

    def test_huge_line_is_skipped(self):
        report = self.report([failed(seconds=i) for i in range(20)] + ["A" * 200_000, accepted(seconds=30)])
        self.assertEqual((report.files[0].lines, report.files[0].unreadable), (22, 1))

    def test_hostile_lines_are_fast(self):
        pieces = [" from ", " from a port 1 ", "invalid user ", " 1 port ", "a ", "[", '\\"', '" "', "::", "x"]
        start = time.perf_counter()
        for piece in pieces:
            text = piece * (30_000 // len(piece))
            SshParser().parse(failed(account=text) + "!")
            SshParser().parse(ssh("Invalid user " + text))
            SshParser().parse(ssh("Connection closed by invalid user " + text))
            SshParser().parse(text)
            WebParser(("/login",)).parse(web(text, user=text, agent=text) + "\x00")
            WebParser(("/login",)).parse("a - " + text)
            WebParser(("/login",)).parse(web(f"POST {'/' * 30_000} HTTP/1.1"))
        self.assertLess(time.perf_counter() - start, 3)


if __name__ == "__main__":
    unittest.main()
