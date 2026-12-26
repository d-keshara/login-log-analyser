"""Read log files one line at a time and collect the login events in them."""

import gzip
import hashlib
import io
import zlib
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from .parsers import NOT_COUNTED, SshParser, WebParser
from .text import clean
from .times import YearFinder, to_seconds

MAX_LINE = 32_000         # longer lines are counted as unreadable, to protect memory
SAMPLE_LINES = 500        # lines used to recognise the format
MAX_UNREADABLE = 0.10     # above this share, the result is called incomplete
DAMAGED = (EOFError, gzip.BadGzipFile, zlib.error)


class LogError(Exception):
    """The file could not be used. The message is shown to the user."""


@dataclass
class FileResult:
    name: str
    format: str = ""
    lines: int = 0             # blank lines are left out
    unreadable: int = 0
    unreadable_at: list = field(default_factory=list)  # the first few line numbers
    events: list = field(default_factory=list)
    keys_not_counted: int = 0
    first: float | None = None
    last: float | None = None
    zone_missing: bool = False
    collected: str = ""        # the date used to work out missing years
    years: list = field(default_factory=list)
    problem: str = ""          # why the file, or part of it, was not checked
    same_as: str = ""          # an earlier file with the same content
    fingerprint: str = ""

    def skip_line(self, number):
        self.unreadable += 1
        if len(self.unreadable_at) < 5:
            self.unreadable_at.append(number)


def open_lines(path, digest=None):
    """Yield (line number, text). The text is None when a line is too long."""
    with open(path, "rb") as raw:
        compressed = raw.peek(2)[:2] == b"\x1f\x8b"
        stream = gzip.GzipFile(fileobj=raw) if compressed else raw
        encoding = "utf-16" if stream.peek(2)[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
        # backslashreplace keeps invalid bytes visible instead of stopping or hiding them.
        lines = io.TextIOWrapper(stream, encoding, errors="backslashreplace", newline="\n")
        number = 0
        while text := lines.readline(MAX_LINE):
            number += 1
            too_long = False
            if digest:
                digest.update(text.encode("utf-8", "backslashreplace"))
            while len(text) == MAX_LINE and not text.endswith("\n"):
                too_long = True
                text = lines.readline(MAX_LINE)
            yield number, None if too_long else text.rstrip("\r\n")


def detect_format(path, zone, login_paths):
    """Try both parsers on the first lines and choose the one that reads more of them."""
    parsers = [SshParser(zone), WebParser(login_paths)]
    scores = [0, 0]
    seen = 0
    try:
        for _, text in open_lines(path):
            if text is None or not text.strip():
                continue
            seen += 1
            for index, parser in enumerate(parsers):
                scores[index] += parser.parse(text) is not None
            if seen == SAMPLE_LINES:
                break
    except DAMAGED:
        pass  # read_log reports the damage
    if max(scores) == 0:
        raise LogError("the format was not recognised" if seen else "the file is empty or damaged")
    return parsers[scores.index(max(scores))].name


def read_log(path, settings):
    """Read one file. Raises LogError when nothing in it could be checked."""
    path = Path(path)
    result = FileResult(clean(path.name))
    if path.is_dir():
        raise LogError("this is a folder; choose the log files inside it")
    if not path.is_file():
        raise LogError("file not found")

    result.format = settings.format
    if settings.format == "auto":
        result.format = detect_format(path, settings.zone, settings.login_paths)
    parser = SshParser(settings.zone) if result.format == "ssh" else WebParser(settings.login_paths)

    years = YearFinder()
    waiting = []   # (event, year shift, date) until the last line fixes the year
    ends = []      # first and last date without a year
    relevant = 0
    digest = hashlib.sha256()
    try:
        for number, text in open_lines(path, digest):
            if text is not None and not text.strip():
                continue
            result.lines += 1
            line = parser.parse(text) if text is not None else None
            if line is None:
                result.skip_line(number)
                continue
            relevant += line.relevant
            result.zone_missing |= line.zone_missing

            if line.yearless:
                stamp = (years.place(*line.yearless[:2]), *line.yearless)
                ends = [ends[0] if ends else stamp, stamp]
            else:
                result.first = line.time if result.first is None else min(result.first, line.time)
                result.last = line.time if result.last is None else max(result.last, line.time)

            event = line.event
            if event is None:
                continue
            if event.kind == NOT_COUNTED:
                result.keys_not_counted += line.repeats
                continue
            event.file, event.line = result.name, number
            if line.yearless:
                waiting.append((event, stamp, line.repeats))
            else:
                event.time = line.time
                result.events += [event] * line.repeats
    except DAMAGED:
        result.problem = f"the file is damaged; only the first {result.lines} lines were checked"

    if result.lines == 0:
        raise LogError("the file is empty or damaged")
    if result.unreadable == result.lines:
        raise LogError(f"no line could be read as a {result.format} log")
    if relevant == 0:
        raise LogError("it has no lines from sshd, so there are no SSH logins to check")
    result.fingerprint = digest.hexdigest()

    if ends:
        set_years(result, years, waiting, ends, settings, path)
    if result.unreadable > result.lines * MAX_UNREADABLE and not result.problem:
        result.problem = f"{result.unreadable} of {result.lines} lines could not be read"
    return result


def set_years(result, years, waiting, ends, settings, path):
    """Complete the dates that had no year, now that the last line has been seen."""
    collected = settings.collected or datetime.fromtimestamp(path.stat().st_mtime, settings.zone).date()
    result.collected = collected.isoformat()

    def seconds(stamp):
        shift, month, day, hour, minute, second = stamp
        return to_seconds(years.year_of(shift, collected), month, day, hour, minute, second, settings.zone)

    for event, stamp, repeats in waiting:
        try:
            event.time = seconds(stamp)
        except ValueError:  # 29 February in a year that has none
            result.skip_line(event.line)
            continue
        result.events += [event] * repeats

    result.years = sorted({years.year_of(stamp[0], collected) for stamp in ends})
    for stamp in ends:
        try:
            time = seconds(stamp)
        except ValueError:
            continue
        result.first = time if result.first is None else min(result.first, time)
        result.last = time if result.last is None else max(result.last, time)
