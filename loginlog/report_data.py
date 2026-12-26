"""Reports for other programs: JSON with everything, and CSV with the findings."""

import csv
import io
import json
from datetime import timedelta

from . import __version__
from .report_text import limits_used, period, totals
from .times import EPOCH, zone_name


def iso(seconds, zone):
    return (EPOCH + timedelta(seconds=seconds)).astimezone(zone).isoformat(timespec="seconds")


def finding_values(finding, zone):
    return {
        "level": finding.rule.level,
        "rule": finding.rule.id,
        "title": finding.rule.title,
        "address": finding.address or "",
        "account": finding.account or "",
        "failures": finding.count,
        "first": iso(finding.first, zone),
        "last": iso(finding.last, zone),
        "summary": finding.summary,
        "evidence": finding.evidence,
        "reference": finding.rule.references[0][1],
    }


def json_report(report):
    zone = report.settings.zone

    def rows(items, others):
        return [{"name": row.name, "ssh_failed": row.failed, "ssh_accepted": row.accepted, "web_hints": row.web,
                 others: len(row.others), "first": iso(row.first, zone), "last": iso(row.last, zone)}
                for row in items]

    return json.dumps({
        "tool": "Login Log Analyser",
        "version": __version__,
        "verdict": report.verdict,
        "note": report.advice,
        "complete": not report.problems,
        "period": period(report),
        "time_zone": zone_name(zone),
        "limits": vars(report.settings.limits),
        "login_paths": list(report.settings.login_paths),
        "masked": report.settings.mask,
        "totals": totals(report),
        "files": [{"name": f.name, "format": f.format, "lines": f.lines, "unreadable": f.unreadable,
                   "keys_not_counted": f.keys_not_counted, "problem": f.problem, "same_as": f.same_as}
                  for f in report.files],
        "findings": [finding_values(finding, zone) for finding in report.findings],
        "addresses": rows(report.addresses, "accounts"),
        "accounts": rows(report.accounts, "addresses"),
        "notes": report.notes,
    }, indent=2)


def safe_cell(value):
    """Stop a spreadsheet from running a username such as =HYPERLINK(...) as a formula."""
    if isinstance(value, str) and value.lstrip()[:1] in tuple("=+-@"):
        return "'" + value
    return value


def csv_report(report):
    limits = "; ".join(f"{name}: {value}" for name, value in limits_used(report.settings.limits))
    complete = "no" if report.problems else "yes"
    output = io.StringIO()
    columns = ["level", "rule", "title", "address", "account", "failures", "first", "last",
               "summary", "evidence", "reference", "all_logs_checked", "limits"]
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(columns)
    for finding in report.findings:
        values = finding_values(finding, report.settings.zone)
        values.update(all_logs_checked=complete, limits=limits)
        writer.writerow([safe_cell(values[name]) for name in columns])
    return output.getvalue()
