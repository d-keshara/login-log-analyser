"""Shared by the tests: make small logs with reserved addresses and run the tool on them."""

import contextlib
import io
import tempfile
import unittest
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from loginlog.analysis import Settings, analyse
from loginlog.cli import main

START = datetime(2026, 12, 10, 10, 0, 0, tzinfo=timezone.utc)
COLLECTED = date(2026, 12, 20)


def ssh(message, seconds=0, pid=100, iso=False, program="sshd"):
    time = START + timedelta(seconds=seconds)
    stamp = time.isoformat() if iso else f"{time:%b} {time.day:>2} {time:%H:%M:%S}"
    return f"{stamp} web01 {program}[{pid}]: {message}"


def failed(address="203.0.113.5", account="root", seconds=0, **options):
    return ssh(f"Failed password for {account} from {address} port 4000 ssh2", seconds, **options)


def accepted(address="203.0.113.5", account="root", seconds=0, method="password", **options):
    return ssh(f"Accepted {method} for {account} from {address} port 4000 ssh2", seconds, **options)


def web(request="GET / HTTP/1.1", status=200, address="203.0.113.5", user="-", seconds=0, agent="Mozilla/5.0"):
    time = START + timedelta(seconds=seconds)
    return f'{address} - {user} [{time:%d/%b/%Y:%H:%M:%S} +0000] "{request}" {status} 512 "-" "{agent}"'


def login(status=200, **options):
    return web("POST /login HTTP/1.1", status, **options)


class LogTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)

    def file(self, lines, name="auth.log"):
        path = self.folder / name
        data = lines if isinstance(lines, bytes) else ("\n".join(lines) + "\n").encode()
        path.write_bytes(data)
        return path

    def report(self, lines, name="auth.log", **settings):
        settings.setdefault("collected", COLLECTED)
        return analyse([self.file(lines, name)], Settings(**settings))

    def rules(self, lines, **settings):
        return [finding.rule.id for finding in self.report(lines, **settings).findings]

    def run_tool(self, *arguments):
        """Return (exit code, normal output, error output)."""
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = main([str(argument) for argument in arguments])
            except SystemExit as stop:  # argparse stops this way on a wrong option
                code = stop.code
        return code, out.getvalue(), err.getvalue()
