"""Join everything together: read the files, run the rules and build the report data."""

from dataclasses import dataclass, field
from datetime import date, timezone, tzinfo

from .parsers import FAILED, UNFINISHED
from .reader import FileResult, LogError, read_log
from .rules import Limits, find_all, group
from .text import Masker, clean
from .times import zone_name

LOGIN_PATHS = ("/login", "/signin", "/sign-in", "/admin/login", "/user/login", "/wp-login.php")

MINUTE, HOUR, DAY = 60, 3600, 86400
BAR_SIZES = [MINUTE, 5 * MINUTE, 10 * MINUTE, 30 * MINUTE, HOUR, 3 * HOUR, 6 * HOUR, 12 * HOUR, DAY, 7 * DAY]
MAX_BARS = 60


@dataclass
class Settings:
    limits: Limits = field(default_factory=Limits)
    format: str = "auto"
    zone: tzinfo = timezone.utc
    collected: date | None = None
    login_paths: tuple = LOGIN_PATHS
    mask: bool = False


@dataclass
class Row:
    """One line in the address or account table."""
    name: str
    failed: int = 0
    accepted: int = 0
    web: int = 0
    others: set = field(default_factory=set)  # accounts for an address, addresses for an account
    first: float = 0.0
    last: float = 0.0


@dataclass
class Report:
    settings: Settings
    files: list
    findings: list
    addresses: list
    accounts: list
    bars: list          # (start time, SSH failures, web hints)
    bar_size: int
    notes: list
    events: int

    @property
    def problems(self):
        return [f"{file.name}: {file.problem}" for file in self.files if file.problem]

    @property
    def verdict(self):
        if any(finding.rule.level == "Critical" for finding in self.findings):
            return "Possible break-in: a password login was accepted after many failures"
        if any(finding.rule.level == "High" for finding in self.findings):
            return "Signs of password guessing were found"
        if self.findings:
            return "Possible signs of password guessing were found"
        if self.problems:
            return "The check is incomplete, so this is not a clean result"
        return "No pattern reached the limits"

    @property
    def advice(self):
        if self.findings:
            return "Every finding needs a person to confirm it, because normal activity can look the same."
        return ("This does not prove that there was no attack. Slow guessing, guessing from many addresses "
                "and events missing from these logs would not show here.")


def analyse(paths, settings):
    """Check the files. Raises LogError if none of them could be used."""
    files, events, fingerprints = [], [], {}
    for path in paths:
        try:
            result = read_log(path, settings)
        except (LogError, OSError) as error:
            reason = error.strerror if isinstance(error, OSError) and error.strerror else str(error)
            name = clean(getattr(path, "name", str(path)))
            files.append(FileResult(name, problem=f"not checked, {reason}"))
            continue
        if result.fingerprint in fingerprints:
            result.same_as = fingerprints[result.fingerprint]
        else:
            fingerprints[result.fingerprint] = result.name
            events += result.events
        result.events = []
        files.append(result)

    if not fingerprints:
        raise LogError("\n".join(f"{file.name}: {file.problem}" for file in files))

    events.sort(key=lambda event: event.time)  # lines from the same second keep their order
    events = settle_unfinished(events)
    if settings.mask:
        mask_events(events)

    findings = find_all(events, settings.limits)
    bars, bar_size = timeline(events)
    return Report(settings, files, findings, table(events, "address", "account"),
                  table([e for e in events if e.account], "account", "address"),
                  bars, bar_size, make_notes(files, settings), len(events))


def settle_unfinished(events):
    """Count a connection that named an account but never logged in as one failure.

    Servers that accept only keys write no "Failed password" line, so this is the only trace of
    guessing. When the same connection also has a "Failed password" line, it was already counted.
    """
    counted = {event.session for event in events if event.source == "ssh" and event.kind == FAILED}
    kept = []
    for event in events:
        if event.kind == UNFINISHED:
            if event.session in counted:
                continue
            counted.add(event.session)
            event.kind = FAILED
        kept.append(event)
    return kept


def mask_events(events):
    """Done before the rules run, so no later step ever sees a real address or account."""
    masker = Masker()
    done = set()
    for event in events:
        if id(event) not in done:  # a repeated line is one event listed several times
            done.add(id(event))
            event.address = masker.label("address", event.address)
            event.account = masker.label("account", event.account)


def table(events, name, other):
    rows = []
    for value, chosen in group(events, name).items():
        row = Row(value, first=chosen[0].time, last=chosen[-1].time)
        for event in chosen:
            if event.source == "web":
                row.web += event.kind == FAILED
            elif event.kind == FAILED:
                row.failed += 1
            else:
                row.accepted += 1
            if getattr(event, other):
                row.others.add(getattr(event, other))
        rows.append(row)
    return sorted(rows, key=lambda row: (-row.failed - row.web, row.first))


def timeline(events):
    """Count failures in equal steps of time, using at most MAX_BARS steps."""
    failed = [event for event in events if event.kind == FAILED]
    if not failed:
        return [], 0
    start, end = failed[0].time, failed[-1].time
    size = next((s for s in BAR_SIZES if (end - start) / s < MAX_BARS - 1), None)
    if size is None:
        size = (int((end - start) / DAY / (MAX_BARS - 1)) + 1) * DAY
    start -= start % size
    bars = [[start + size * i, 0, 0] for i in range(int((end - start) // size) + 1)]
    for event in failed:
        bars[int((event.time - start) // size)][1 if event.source == "ssh" else 2] += 1
    return bars, size


def make_notes(files, settings):
    """Everything the tool assumed. A reader must be able to check it."""
    notes = []
    zone = zone_name(settings.zone)
    for file in files:
        if file.same_as:
            notes.append(f"{file.name}: not counted, because it has the same content as {file.same_as}.")
            continue
        if file.years:
            source = "set with --collected" if settings.collected else "the date the file was last changed"
            years = " and ".join(str(year) for year in file.years)
            note = (f"{file.name}: its dates have no year. The log was taken to end on or before "
                    f"{file.collected} ({source}), which gives {years}.")
            if len(file.years) > 1:
                note += " It crosses New Year."
            notes.append(note + " If this is wrong, set the date with --collected.")
        if file.keys_not_counted:
            notes.append(f"{file.name}: {file.keys_not_counted} refused SSH keys were not counted as failures, "
                         "because normal SSH programs offer several keys.")
        if file.unreadable:
            lines = ", ".join(str(number) for number in file.unreadable_at)
            more = " and others" if file.unreadable > len(file.unreadable_at) else ""
            notes.append(f"{file.name}: {file.unreadable} line(s) could not be read and were not checked "
                         f"(line {lines}{more}).")
    if any(file.zone_missing for file in files):
        notes.append(f"Some dates have no time zone. They were read as {zone}. If the server uses another "
                     "zone, set it with --timezone.")
    notes.append(f"All times are shown in {zone}.")
    if any(file.format == "web" for file in files):
        notes.append("Web results are hints. An access log does not record whether a password was right, and it "
                     "has no username for a login form. Login pages checked: " + ", ".join(settings.login_paths) + ".")
    if settings.mask:
        notes.append("Addresses and accounts are hidden behind labels. Inside this report, the same label always means the same value.")
    return notes
