"""The short report shown in the terminal."""

import textwrap

from .rules import LEVELS
from .times import show, zone_name

MAX_FINDINGS = 15


def limits_used(limits):
    """The settings behind the result, in words. Shown in every report."""
    return [
        ("Many failures", f"{limits.failures} from one address in {limits.window} minutes"),
        ("Many accounts", f"{limits.accounts} tried by one address in {limits.window} minutes"),
        ("Many addresses", f"{limits.addresses} trying one account in {limits.window} minutes"),
        ("Success after failures", f"{limits.before_success} failures in the {limits.lookback} minutes before"),
    ]


def totals(report):
    return {
        "failed": sum(row.failed for row in report.addresses),
        "accepted": sum(row.accepted for row in report.addresses),
        "web": sum(row.web for row in report.addresses),
    }


def period(report):
    times = [t for file in report.files if not file.same_as for t in (file.first, file.last) if t is not None]
    zone = report.settings.zone
    if not times:
        return "unknown"
    return f"{show(min(times), zone)} to {show(max(times), zone)} {zone_name(zone)}"


def wrapped(text, indent="  "):
    return textwrap.fill(text, 92, initial_indent=indent, subsequent_indent=indent, break_on_hyphens=False)


def text_report(report):
    zone = report.settings.zone
    count = totals(report)
    out = ["LOGIN LOG REPORT", "", f"  Period:         {period(report)}"]
    for file in report.files:
        if not file.problem.startswith("not checked"):
            out.append(f"  File:           {file.name} ({file.format}, {file.lines} lines)")
    if any(file.format == "ssh" for file in report.files):
        out.append(f"  SSH logins:     {count['failed']} failed, {count['accepted']} accepted")
    if any(file.format == "web" for file in report.files):
        out.append(f"  Web hints:      {count['web']} login posts or refused pages")

    if report.findings:
        out += ["", "FINDINGS"]
    for finding in report.findings[:MAX_FINDINGS]:
        out += ["", f"[{finding.rule.level.upper()}] {finding.rule.title}",
                f"  {finding.address or 'Account ' + finding.account}",
                wrapped(finding.summary),
                f"  {show(finding.first, zone)} to {show(finding.last, zone)}. See {finding.evidence}."]
    if len(report.findings) > MAX_FINDINGS:
        out += ["", f"{len(report.findings) - MAX_FINDINGS} more findings are in the HTML, JSON and CSV reports."]

    out += ["", "LIMITS USED"]
    out += [f"  {name + ':':<24}{value}" for name, value in limits_used(report.settings.limits)]
    out += ["", "NOTES"] + [wrapped("- " + note).replace("\n  ", "\n    ") for note in report.notes]
    if report.problems:
        out += ["", "NOT FULLY CHECKED"] + [wrapped(problem) for problem in report.problems]

    out += ["", "RESULT", f"  {report.verdict}."]
    if report.findings:
        levels = [finding.rule.level for finding in report.findings]
        out.append("  " + ", ".join(f"{levels.count(level)} {level.lower()}" for level in LEVELS if level in levels))
        if report.problems:
            out.append("  Some of the logs were not checked, so there may be more.")
    out.append(wrapped(report.advice))
    return "\n".join(out)
