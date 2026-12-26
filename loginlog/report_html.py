"""The HTML report: one file with no scripts, no outside files and a strict security policy.

Every value goes through escape(), even those the tool made itself.
"""

import base64
import hashlib
from datetime import datetime
from html import escape
from pathlib import Path

from . import __author__, __version__
from .report_text import limits_used, period, totals
from .times import show, zone_name

MAX_ROWS = 50
CHART_HEIGHT = 100


def html_report(report, now=None):
    zone = report.settings.zone
    made = (now or datetime.now(zone)).strftime("%Y-%m-%d %H:%M")
    css = Path(__file__).with_name("report.css").read_text(encoding="utf-8")
    # The policy blocks everything except this exact style sheet.
    digest = base64.b64encode(hashlib.sha256(css.encode()).digest()).decode()
    policy = f"default-src 'none'; style-src 'sha256-{digest}'; base-uri 'none'; form-action 'none'"
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{policy}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>Login log report, {made}</title>
<style>{css}</style>
</head>
<body>
<header><p class="tool">Login Log Analyser</p><p>Report made {made} {escape(zone_name(zone))}</p></header>
<main>
{summary(report)}
{timeline(report)}
{findings(report)}
{activity_table("Addresses", "address", "Accounts", report.addresses, zone)}
{activity_table("Accounts", "account", "Addresses", report.accounts, zone)}
{method(report)}
</main>
<footer><p>Login Log Analyser {__version__} by {escape(__author__)}. This report may contain personal data.
Share it only with people who need it, and delete it when it is no longer needed.</p></footer>
</body>
</html>
"""


def table(columns, rows, name):
    """Build a table. Each cell also carries its column name, which is shown on narrow screens."""
    head = "".join(f'<th scope="col">{escape(column)}</th>' for column in columns)
    body = "".join(
        "<tr>" + "".join(f'<td data-label="{escape(column)}">{cell(value)}</td>'
                         for column, value in zip(columns, row)) + "</tr>\n"
        for row in rows)
    return f'<table class="{name}">\n<thead><tr>{head}</tr></thead>\n<tbody>\n{body}</tbody>\n</table>'


class Code(str):
    """Text shown in a fixed-width font: addresses and accounts."""


def cell(value):
    if isinstance(value, Code):
        return f"<code>{escape(value)}</code>"
    if isinstance(value, int):
        return f"{value:,}"
    return f"<span>{escape(str(value))}</span>"


def summary(report):
    count = totals(report)
    facts = [("Period", period(report))]
    if any(file.format == "ssh" for file in report.files):
        facts.append(("SSH logins", f"{count['failed']:,} failed, {count['accepted']:,} accepted"))
    if any(file.format == "web" for file in report.files):
        facts.append(("Web hints", f"{count['web']:,} login posts or refused pages"))
    facts.append(("Seen", f"{len(report.addresses):,} addresses, {len(report.accounts):,} accounts"))
    items = "".join(f"<div><dt>{name}</dt><dd>{escape(value)}</dd></div>" for name, value in facts)
    problems = ""
    if report.problems:
        lines = "".join(f"<li>{escape(problem)}</li>" for problem in report.problems)
        problems = f'<div class="problem"><p>Not everything was checked:</p><ul>{lines}</ul></div>'
    return f"<h1>{escape(report.verdict)}</h1>\n<p>{escape(report.advice)}</p>\n{problems}\n<dl class=\"facts\">{items}</dl>"


def findings(report):
    if not report.findings:
        return ""
    zone = report.settings.zone
    groups = {}
    for finding in report.findings:  # already sorted, most serious first
        groups.setdefault(finding.rule.id, []).append(finding)
    parts = ["<h2>Findings</h2>"]
    for items in groups.values():
        rule = items[0].rule
        rows = [(Code(f.address or f.account), f.summary, show(f.first, zone), show(f.last, zone), f.evidence)
                for f in items[:MAX_ROWS]]
        who = "Address" if items[0].address else "Account"
        links = ", ".join(f'<a href="{escape(url)}" rel="noreferrer">{escape(name)}</a>'
                          for name, url in rule.references)
        parts.append(f"""<section class="finding">
<h3><span class="level {rule.level.lower()}">{rule.level}</span> {escape(rule.title)}</h3>
<p>{escape(rule.reason)}</p>
{table((who, "What happened", "First", "Last", "Look at"), rows, "events")}
{shortened(len(items))}
<p><b>Next step:</b> {escape(rule.action)}</p>
<p><b>Could also be:</b> {escape(rule.false_alarm)}</p>
<p class="quiet">Reference: {links}</p>
</section>""")
    return "\n".join(parts)


def shortened(total):
    if total <= MAX_ROWS:
        return ""
    return f'<p class="quiet">Showing {MAX_ROWS} of {total:,}. The JSON report has all of them.</p>'


def duration(seconds):
    for size, unit in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if seconds % size == 0:
            number = seconds // size
            return f"{number} {unit}s" if number > 1 else f"1 {unit}"
    return f"{seconds} seconds"


def timeline(report):
    """Draw the bars as SVG. The labels are normal text, so they stay readable on a phone."""
    if not report.bars:
        return ""
    zone = report.settings.zone
    highest = max(ssh + web for _, ssh, web in report.bars)
    shapes = []
    for index, (start, ssh, web) in enumerate(report.bars):
        if not ssh + web:
            continue
        ssh_height = ssh / highest * CHART_HEIGHT
        web_height = web / highest * CHART_HEIGHT
        text = f"{show(start, zone)[:16]}: {ssh} SSH failures, {web} web hints"
        shapes.append(f"<g><title>{text}</title>"
                      f'<rect class="ssh" x="{index + 0.1:.1f}" y="{CHART_HEIGHT - ssh_height:.2f}" width="0.8" height="{ssh_height:.2f}"/>'
                      f'<rect class="web" x="{index + 0.1:.1f}" y="{CHART_HEIGHT - ssh_height - web_height:.2f}" width="0.8" height="{web_height:.2f}"/></g>')
    ends = report.bars[0][0], report.bars[-1][0] + report.bar_size
    step = duration(report.bar_size)
    busy = [(show(start, zone)[:16], ssh, web) for start, ssh, web in report.bars if ssh + web]
    return f"""<h2>Failures over time</h2>
<p class="legend"><span class="key ssh"></span> Failed SSH logins <span class="key web"></span> Web hints</p>
<p class="quiet">Each bar covers {step}. The highest bar is {highest:,}.</p>
<svg class="chart" viewBox="0 0 {len(report.bars)} {CHART_HEIGHT}" preserveAspectRatio="none" role="img" aria-label="Failures over time. The same numbers are in the table below.">
{chr(10).join(shapes)}
</svg>
<p class="axis"><span>{show(ends[0], zone)[:16]}</span><span>{show(ends[1], zone)[:16]}</span></p>
<details><summary>Show the numbers</summary>
{table(("From", "SSH failures", "Web hints"), busy, "numbers")}
</details>"""


def activity_table(title, column, other, items, zone):
    if not items:
        return ""
    rows = [(Code(row.name), row.failed, row.accepted, row.web, len(row.others),
             show(row.first, zone), show(row.last, zone)) for row in items[:MAX_ROWS]]
    columns = (column.capitalize(), "SSH failed", "SSH accepted", "Web hints", other, "First seen", "Last seen")
    return f"<h2>{title}</h2>\n{table(columns, rows, 'activity')}\n{shortened(len(items))}"


def method(report):
    files = [(file.name, file.format or "unknown", file.lines, file.unreadable,
              file.problem or (f"Same as {file.same_as}" if file.same_as else "Checked")) for file in report.files]
    notes = "".join(f"<li>{escape(note)}</li>" for note in report.notes)
    return f"""<h2>How this check was made</h2>
<h3>Files</h3>
{table(("File", "Format", "Lines", "Unreadable", "Result"), files, "files")}
<h3>Limits used</h3>
{table(("Pattern", "Reported from"), limits_used(report.settings.limits), "limits")}
<h3>Notes and assumptions</h3>
<ul>{notes}</ul>"""
