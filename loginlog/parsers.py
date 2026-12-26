"""Turn one line of a log into a login event.

A parser returns None for a line it cannot read, so unreadable lines can be counted.
Patterns are simple and have fixed starting points, so a hostile line cannot make them slow.
"""

import re
from dataclasses import dataclass
from datetime import timezone
from urllib.parse import unquote

from .text import clean, clean_address
from .times import MONTHS, parse_zone, to_seconds

FAILED = "failed"        # SSH: a refused login. Web: only a hint of one.
ACCEPTED = "accepted"    # SSH: a login that worked. Web: a protected page was opened.
UNFINISHED = "unfinished"  # SSH: a connection that named an account but never logged in
NOT_COUNTED = "not counted"  # SSH: a refused key. Normal clients offer several keys in a row.

MAX_REPEATS = 1000


@dataclass(slots=True)
class Event:
    kind: str
    source: str            # "ssh" or "web"
    address: str
    account: str | None = None
    method: str = ""       # SSH: password, publickey... Web: refused, form or page
    status: int = 0        # web only
    session: str = ""      # SSH only: the server process that handled the connection
    time: float = 0.0
    file: str = ""
    line: int = 0


@dataclass(slots=True)
class LogLine:
    time: float | None = None    # None when the date has no year
    yearless: tuple | None = None  # (month, day, hour, minute, second)
    event: Event | None = None   # None for a normal line that is not about logging in
    repeats: int = 1
    relevant: bool = True        # False when the line is from another program
    zone_missing: bool = False


def pattern(text):
    return re.compile(text, re.ASCII)


class SshParser:
    """Linux auth.log or secure, with traditional or ISO dates."""

    name = "ssh"

    HEADER = pattern(
        r"(?:(?P<month>[A-Z][a-z]{2}) (?P<day>[ 0-9][0-9]) (?P<clock>[0-9]{2}:[0-9]{2}:[0-9]{2})"
        r"|(?P<iso>[0-9]{4}-[0-9]{2}-[0-9]{2})T(?P<iso_clock>[0-9]{2}:[0-9]{2}:[0-9]{2})"
        r"(?:[.,][0-9]{1,9})?(?P<zone>Z|[+-][0-9]{2}:?[0-9]{2})?)"
        r" (?P<host>\S+) (?P<program>[^\s\[:]+)(?:\[(?P<pid>[0-9]+)\])?: ?(?P<message>.*)"
    )
    PROGRAMS = {"sshd", "sshd-session", "sshd-auth"}  # newer OpenSSH versions use several names
    REPEATED = pattern(r"message repeated ([0-9]{1,9}) times: \[ ?(.*)\]")

    # "(.*) from" takes the LAST " from " in the line. A username may itself contain
    # " from 192.0.2.1 port 22", put there to blame another address.
    RESULT = pattern(
        r"(Failed|Accepted) (\S+) for (?:invalid user )?(.*) from (\S+) port [0-9]+(?: ssh2?)?(?:: .*)?")
    INVALID_USER = pattern(r"Invalid user (.*) from (\S+)(?: port [0-9]+)?")
    CLOSED = pattern(
        r"(?:Connection (?:closed|reset) by|Disconnected from|Disconnecting)"
        r" (?:authenticating|invalid) user (.*) (\S+) port [0-9]+(?:: .*)?(?: \[preauth\])?")

    def __init__(self, zone=timezone.utc):
        self.zone = zone

    def parse(self, text):
        header = self.HEADER.fullmatch(text)
        if not header:
            return None
        result = LogLine(relevant=header["program"] in self.PROGRAMS, zone_missing=not header["zone"])
        try:
            self.read_date(header, result)
        except (KeyError, ValueError):
            return None
        if not result.relevant:
            return result

        message = header["message"]
        repeated = self.REPEATED.fullmatch(message)
        if repeated:
            result.repeats, message = int(repeated[1]), repeated[2]
            if not 1 <= result.repeats <= MAX_REPEATS:
                return None
        try:
            result.event = self.read_message(message)
        except ValueError:
            return None
        if result.event:
            result.event.session = f"{header['host']} {header['pid']} {result.event.address}"
        return result

    def read_date(self, header, result):
        clock = header["clock"] or header["iso_clock"]
        hour, minute, second = (int(part) for part in clock.split(":"))
        if header["iso"]:
            year, month, day = (int(part) for part in header["iso"].split("-"))
            zone = parse_zone(header["zone"]) if header["zone"] else self.zone
            result.time = to_seconds(year, month, day, hour, minute, second, zone)
        else:
            month, day = MONTHS[header["month"]], int(header["day"])
            to_seconds(2000, month, day, hour, minute, second, self.zone)  # is it a real date?
            result.yearless = (month, day, hour, minute, second)

    def read_message(self, message):
        match = self.RESULT.fullmatch(message)
        if match:
            word, method, account, address = match.groups()
            if word == "Accepted":
                kind = ACCEPTED
            elif method == "password" or method.startswith("keyboard-interactive"):
                kind = FAILED
            else:
                kind = NOT_COUNTED
            return self.event(kind, address, account, clean(method, 40))
        match = self.INVALID_USER.fullmatch(message) or self.CLOSED.fullmatch(message)
        if match:
            return self.event(UNFINISHED, match[2], match[1], "none")
        return None

    def event(self, kind, address, account, method):
        address = clean_address(address)
        if address is None:
            raise ValueError("not an address")
        return Event(kind, "ssh", address, clean(account) or "(empty)", method)


class WebParser:
    """Apache and Nginx access logs in the common or combined format."""

    name = "web"

    LINE = pattern(
        r"(\S+) \S+ (.*?) "
        r"\[([0-9]{2})/([A-Z][a-z]{2})/([0-9]{4}):([0-9]{2}):([0-9]{2}):([0-9]{2}) ([+-][0-9]{4})\] "
        r'"((?:[^"\\]|\\.)*)" ([0-9]{3}) (?:[0-9]+|-)(?: .*)?')

    def __init__(self, login_paths):
        self.login_paths = {plain_path(path) for path in login_paths}
        self.protected = set()  # (address, path) pairs that were answered with 401

    def parse(self, text):
        match = self.LINE.fullmatch(text)
        if not match:
            return None
        address = clean_address(match[1])
        try:
            day, year, hour, minute, second = (int(match[i]) for i in (3, 5, 6, 7, 8))
            time = to_seconds(year, MONTHS[match[4]], day, hour, minute, second, parse_zone(match[9]))
        except (KeyError, ValueError):
            return None
        if address is None:
            return None
        account = None if match[2] == "-" else clean(match[2]) or "(empty)"
        return LogLine(time=time, event=self.read_request(address, account, match[10], int(match[11])))

    def read_request(self, address, account, request, status):
        words = request.split(" ")
        method, path = (words[0], plain_path(words[1])) if len(words) == 3 else ("", "")

        if method == "POST" and path in self.login_paths:
            return Event(FAILED, "web", address, account, "form", status)
        if status == 401:
            if path:
                self.protected.add((address, path))
            return Event(FAILED, "web", address, account, "refused", status)
        if status == 403:
            return Event(FAILED, "web", address, account, "refused", status)
        # A page that asked this address for a password has now been opened with a username.
        if account and 200 <= status < 400 and (address, path) in self.protected:
            self.protected.discard((address, path))
            return Event(ACCEPTED, "web", address, account, "page", status)
        return None


def plain_path(target):
    """'/Login/?next=/' and '/%6Cogin' are both '/login'."""
    path = unquote(target.partition("?")[0]).lower()
    while "//" in path:
        path = path.replace("//", "/")
    return path.rstrip("/") or "/"
