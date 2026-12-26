"""The detection rules: what counts as suspicious, why, and how serious it is.

A rule can only say that a log LOOKS like an attack. A person has to decide.
"""

from collections import Counter, deque
from dataclasses import dataclass

from .parsers import ACCEPTED, FAILED

MITRE = "https://attack.mitre.org/techniques/"
BRUTE_FORCE = ("MITRE ATT&CK T1110, Brute Force", MITRE + "T1110/")
GUESSING = ("MITRE ATT&CK T1110.001, Password Guessing", MITRE + "T1110/001/")
SPRAYING = ("MITRE ATT&CK T1110.003, Password Spraying", MITRE + "T1110/003/")
STUFFING = ("MITRE ATT&CK T1110.004, Credential Stuffing", MITRE + "T1110/004/")
VALID_ACCOUNTS = ("MITRE ATT&CK T1078, Valid Accounts", MITRE + "T1078/")

LEVELS = ["Critical", "High", "Medium"]


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    level: str
    reason: str       # why this pattern matters
    false_alarm: str  # what else could cause it
    action: str       # what to check next
    references: tuple


@dataclass(frozen=True)
class Limits:
    window: int = 10          # minutes
    failures: int = 10        # failures from one address in the window
    accounts: int = 5         # accounts tried by one address in the window
    addresses: int = 5        # addresses that tried one account in the window
    before_success: int = 5   # failures before a login that worked
    lookback: int = 60        # minutes to look back from that login


@dataclass
class Finding:
    rule: Rule
    address: str | None
    account: str | None
    count: int       # failures behind this finding
    first: float
    last: float
    summary: str
    evidence: str    # file and line to open first


RULES = {rule.id: rule for rule in [
    Rule("ssh-success-after-failures", "Password login accepted after many failures", "Critical",
         "A guessing attack that works ends with exactly this pattern.",
         "A person who forgot their password, or several people behind one shared address.",
         "Ask the account owner. If it was not them, treat the server as compromised: disconnect it, "
         "keep the logs, and change the passwords and keys.",
         (GUESSING, VALID_ACCOUNTS)),
    Rule("ssh-key-login-after-failures", "Key login accepted after many failures", "Medium",
         "A key cannot be guessed, but the same address also failed many logins.",
         "An office or VPN address shared by a normal user and a faulty script.",
         "Check that the key and the address belong to the account owner.",
         (VALID_ACCOUNTS,)),
    Rule("ssh-brute-force", "Many failed logins from one address", "High",
         "People fail a few times. Programs that guess passwords fail many times in minutes.",
         "A backup job or script with an old password.",
         "Block the address or limit its attempts, and prefer keys to passwords.",
         (GUESSING, BRUTE_FORCE)),
    Rule("ssh-many-accounts", "One address tried many accounts", "High",
         "Trying a few passwords on many accounts avoids account lockouts. "
         "Lists of stolen usernames and passwords look the same in a log.",
         "Several people behind one shared address.",
         "Block the address and check whether any of the accounts really exist.",
         (SPRAYING, STUFFING)),
    Rule("ssh-many-addresses", "Many addresses tried one account", "Medium",
         "Spreading guesses over many addresses avoids limits set for each address.",
         "Common names such as root and admin attract this on every public server.",
         "Turn off password login for this account, or allow it only from known addresses.",
         (BRUTE_FORCE,)),
    Rule("web-changed-response", "Web response changed after many attempts", "Medium",
         "After many similar answers, the server answered differently. A correct password can cause that.",
         "A person who forgot their password, or a redirect to an error page.",
         "Check the application's own login records. An access log cannot confirm a login.",
         (GUESSING, VALID_ACCOUNTS)),
    Rule("web-many-attempts", "Many web login attempts or refusals from one address", "Medium",
         "Many 401 or 403 answers, or many posts to a login page, can be password guessing.",
         "A broken link, an expired session, a vulnerability scanner or a shared address.",
         "Check the application's own login records and add a limit on login attempts.",
         (BRUTE_FORCE,)),
    Rule("web-many-accounts", "One address sent many usernames to the website", "Medium",
         "Trying a few passwords on many accounts avoids account lockouts.",
         "Several people behind one shared address or proxy.",
         "Check the application's own login records for these accounts.",
         (SPRAYING, STUFFING)),
    Rule("web-many-addresses", "Many addresses sent one username to the website", "Medium",
         "Spreading guesses over many addresses avoids limits set for each address.",
         "One account shared by a team or used by an app on many devices.",
         "Check the application's own login records for this account.",
         (BRUTE_FORCE,)),
]}


def find_all(events, limits):
    """Run every rule. Events must be sorted by time."""
    findings = []
    for source in ("ssh", "web"):
        chosen = [event for event in events if event.source == source]
        failed = [event for event in chosen if event.kind == FAILED]
        by_address = group(failed, "address")
        sprayers = many_accounts(source, by_address, limits)
        findings += sprayers
        findings += many_failures(source, by_address, limits, {f.address for f in sprayers})
        findings += many_addresses(source, chosen, limits)
        if source == "ssh":
            findings += success_after_failures(group(chosen, "address"), limits)
        else:
            findings += changed_response(group(chosen, "address"), limits)
    return sorted(findings, key=lambda f: (LEVELS.index(f.rule.level), -f.count, f.first))


def group(events, name):
    groups = {}
    for event in events:
        groups.setdefault(getattr(event, name), []).append(event)
    return groups


def busiest_window(events, minutes, limit, value=None):
    """Slide a window over the events and return (peak, start, end), or None below the limit.

    The size is the number of events in the window, or of different values if a name is given.
    Each event enters and leaves the window once, so this stays fast on large logs.
    """
    window, seen = deque(), Counter()
    peak, start, end = 0, None, None
    for event in events:
        window.append(event)
        seen[getattr(event, value) if value else None] += 1
        while window[0].time < event.time - minutes * 60:
            old = window.popleft()
            key = getattr(old, value) if value else None
            seen[key] -= 1
            if not seen[key]:
                del seen[key]
        size = len(seen) if value else len(window)
        if size >= limit:
            peak = max(peak, size)
            start = window[0].time if start is None else start
            end = event.time
    return (peak, start, end) if peak else None


def place(event):
    return f"{event.file}, line {event.line}"


def make(rule_id, events, peak_times, summary, address=None, account=None):
    _, start, end = peak_times
    first = next(event for event in events if event.time >= start)
    return Finding(RULES[rule_id], address, account, len(events), start, end, summary, place(first))


def names(values, limit=5):
    """'a, b, c and 4 more', most common first."""
    common = [value for value, _ in Counter(values).most_common()]
    extra = f" and {len(common) - limit} more" if len(common) > limit else ""
    return ", ".join(common[:limit]) + extra


def many_failures(source, by_address, limits, sprayers):
    for address, events in by_address.items():
        burst = busiest_window(events, limits.window, limits.failures)
        if not burst:
            continue
        accounts = Counter(event.account for event in events if event.account)
        # Already reported as many accounts, unless one account was also hit hard.
        if address in sprayers and max(accounts.values()) < limits.failures:
            continue
        if source == "ssh":
            what = f"{len(events)} failed logins"
            summary = f"{what}, up to {burst[0]} in {limits.window} minutes. Accounts: {names(e.account for e in events)}."
            yield make("ssh-brute-force", events, burst, summary, address)
        else:
            forms = sum(event.method == "form" for event in events)
            summary = (f"{forms} posts to a login page and {len(events) - forms} other 401 or 403 answers, "
                       f"up to {burst[0]} in {limits.window} minutes.")
            yield make("web-many-attempts", events, burst, summary, address)


def many_accounts(source, by_address, limits):
    findings = []
    for address, events in by_address.items():
        events = [event for event in events if event.account]
        burst = busiest_window(events, limits.window, limits.accounts, "account")
        if burst:
            total = len({event.account for event in events})
            summary = (f"{total} accounts tried in {len(events)} failures, up to {burst[0]} accounts in "
                       f"{limits.window} minutes: {names(e.account for e in events)}.")
            findings.append(make(f"{source}-many-accounts", events, burst, summary, address))
    return findings


def many_addresses(source, events, limits):
    named = [event for event in events if event.account]
    for account, all_events in group(named, "account").items():
        failed = [event for event in all_events if event.kind == FAILED]
        burst = busiest_window(failed, limits.window, limits.addresses, "address")
        if not burst:
            continue
        total = len({event.address for event in failed})
        summary = (f"{total} addresses caused {len(failed)} failures, up to {burst[0]} addresses in "
                   f"{limits.window} minutes: {names(e.address for e in failed)}.")
        accepted = [e.address for e in all_events
                    if e.kind == ACCEPTED and burst[1] <= e.time <= burst[2] + limits.lookback * 60]
        if source == "ssh" and accepted:
            summary += (f" The account was also logged in to {len(accepted)} time(s) during or soon after this, "
                        f"from {names(accepted)}. Check that these were the owner.")
        yield make(f"{source}-many-addresses", failed, burst, summary, account=account)


def success_after_failures(by_address, limits):
    """The most important rule: did the guessing work?"""
    for address, events in by_address.items():
        failures = deque()
        hits = {}  # (rule, account) -> [first login, failures before it, number of logins]
        for event in events:
            while failures and failures[0].time < event.time - limits.lookback * 60:
                failures.popleft()
            if event.kind == FAILED:
                failures.append(event)
            elif event.kind == ACCEPTED and len(failures) >= limits.before_success:
                by_password = event.method == "password" or event.method.startswith("keyboard-interactive")
                rule_id = "ssh-success-after-failures" if by_password else "ssh-key-login-after-failures"
                hit = hits.setdefault((rule_id, event.account), [event, list(failures), 0])
                hit[2] += 1
        for (rule_id, account), (login, before, logins) in hits.items():
            same = sum(event.account == account for event in before)
            summary = (f"Login to {account} accepted ({login.method}) after {len(before)} failures from the same "
                       f"address in {limits.lookback} minutes, {same} of them for this account.")
            if logins > 1:
                summary += f" {logins} such logins in total."
            yield Finding(RULES[rule_id], address, account, len(before), before[0].time, login.time,
                          summary, place(login))


def changed_response(by_address, limits):
    """Web only: many answers of one kind, then a better one."""
    for address, events in by_address.items():
        recent, ranks = deque(), Counter()
        for event in events:
            rank = answer_rank(event)
            if rank is None:
                continue
            while recent and recent[0][0].time < event.time - limits.lookback * 60:
                ranks[recent.popleft()[1]] -= 1
            # A page opened with a username is compared with 401 answers, a form with other forms.
            kind = "refused" if event.method == "page" else event.method
            same_or_better = sum(n for (k, r), n in ranks.items() if k == kind and r >= rank)
            worse = sum(n for (k, r), n in ranks.items() if k == kind and r < rank)
            if worse >= limits.before_success and not same_or_better:
                before = [old for old, (k, _) in recent if k == kind]
                if event.method == "page":
                    what = f"a protected page was then opened with the username {event.account} (status {event.status})"
                else:
                    what = f"a post to a login page was then answered with status {event.status}"
                summary = (f"After {worse} attempts answered with {names(str(e.status) for e in before)}, {what}. "
                           "This may be a successful login, but this log cannot confirm it.")
                yield Finding(RULES["web-changed-response"], address, event.account, worse,
                              before[0].time, event.time, summary, place(event))
                break  # one finding for each address is enough
            recent.append((event, (kind, rank)))
            ranks[kind, rank] += 1


def answer_rank(event):
    """0 = clearly refused, 1 = a normal page, 2 = a redirect. None = says nothing about a login.

    Many sites show the form again (200) after a wrong password and redirect (302) after a right one.
    """
    if event.status in (400, 401, 422) or (event.status == 403 and event.method == "form"):
        return 0
    if 200 <= event.status < 300:
        return 1
    if event.status in (302, 303):
        return 2
    return None
