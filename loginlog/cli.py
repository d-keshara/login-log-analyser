"""The command line: read the options, run the check and write the reports."""

import argparse
import glob
import sys
import webbrowser
from datetime import date, datetime
from pathlib import Path

from . import __author__, __version__
from .analysis import LOGIN_PATHS, Settings, analyse
from .reader import LogError
from .report_data import csv_report, json_report
from .report_html import html_report
from .report_text import text_report
from .rules import Limits
from .text import clean
from .times import parse_zone

NOTHING, FOUND, ERROR = 0, 1, 2
REPORT_FOLDER = Path(__file__).resolve().parent.parent / "reports"


def positive(text):
    if not text.isdecimal() or not 1 <= int(text) <= 1_000_000:
        raise argparse.ArgumentTypeError("must be a whole number, 1 or more")
    return int(text)


def zone(text):
    try:
        return parse_zone(text)
    except ValueError:
        raise argparse.ArgumentTypeError("use UTC or an offset such as +05:30") from None


def day(text):
    try:
        return date.fromisoformat(text)
    except ValueError:
        raise argparse.ArgumentTypeError("use a date such as 2027-01-03") from None


def build_parser():
    parser = argparse.ArgumentParser(
        prog="login_log.py", description="Find likely brute-force attempts in SSH and web server logs.",
        epilog="Exit codes: 0 no findings, 1 findings, 2 the check failed or is incomplete with no findings.")
    parser.add_argument("--version", action="version", version=f"Login Log Analyser {__version__} by {__author__}")
    parser.add_argument("paths", nargs="+", metavar="PATH", help="one or more log files; .gz files are supported")

    reading = parser.add_argument_group("reading the logs")
    reading.add_argument("--format", choices=("auto", "ssh", "web"), default="auto", help="default: auto")
    reading.add_argument("--timezone", type=zone, default="UTC", metavar="ZONE",
                         help="zone for dates that have none, and for the report: UTC or +05:30 (default: UTC). "
                              "For a negative offset write --timezone=-05:00")
    reading.add_argument("--collected", type=day, metavar="DATE",
                         help="the day the logs were copied, used when dates have no year "
                              "(default: the date each file was last changed)")
    reading.add_argument("--login-path", action="append", metavar="PATH",
                         help="a login page of your website, such as /account/login; repeat for more. "
                              "Replaces the default list")

    limits = parser.add_argument_group("limits")
    for name, text in [
        ("window", "minutes in which failures are counted together"),
        ("failures", "failures from one address in the window"),
        ("accounts", "accounts tried by one address in the window"),
        ("addresses", "addresses that tried one account in the window"),
        ("before-success", "failures before a login that worked"),
        ("lookback", "minutes to look back from a login that worked"),
    ]:
        default = getattr(Limits, name.replace("-", "_"))
        limits.add_argument("--" + name, type=positive, default=default, metavar="N", help=f"{text} (default: {default})")

    output = parser.add_argument_group("reports")
    output.add_argument("--html", type=Path, metavar="FILE", help="write an HTML report")
    output.add_argument("--json", type=Path, metavar="FILE", help="write everything as JSON")
    output.add_argument("--csv", type=Path, metavar="FILE", help="write the findings as CSV")
    output.add_argument("--open", action="store_true", help="save an HTML report in the reports folder and open it")
    output.add_argument("--mask", action="store_true", help="hide addresses and accounts in every report")
    return parser


def expand(names):
    """Windows does not expand names such as *.log, so do it here."""
    paths = []
    for name in names:
        found = [] if Path(name).exists() else sorted(glob.glob(name))
        paths += [Path(item) for item in found or [name]]
    return list(dict.fromkeys(paths))


def write_report(path, text, inputs, encoding="utf-8"):
    if any(path.exists() and item.exists() and path.samefile(item) for item in inputs):
        raise LogError(f"{clean(str(path), 300)} is one of the logs, so the report was not written over it")
    path.write_text(text, encoding=encoding, newline="\n")
    print(f"Report saved: {clean(str(path), 300)}")


def check(options):
    if options.login_path and not all(path.startswith("/") for path in options.login_path):
        raise LogError("a login path must start with /, such as /account/login")
    paths = expand(options.paths)
    limits = Limits(options.window, options.failures, options.accounts, options.addresses,
                    options.before_success, options.lookback)
    login_paths = tuple(clean(path) for path in options.login_path or LOGIN_PATHS)
    report = analyse(paths, Settings(limits, options.format, options.timezone, options.collected,
                                     login_paths, options.mask))
    print(text_report(report))
    print()

    if options.html:
        write_report(options.html, html_report(report), paths)
    if options.json:
        write_report(options.json, json_report(report), paths)
    if options.csv:
        write_report(options.csv, csv_report(report), paths, "utf-8-sig")  # so Excel reads all letters
    if options.open:
        REPORT_FOLDER.mkdir(exist_ok=True)
        path = REPORT_FOLDER / f"login-report-{datetime.now():%Y%m%d-%H%M%S-%f}.html"
        write_report(path, html_report(report), paths)
        webbrowser.open(path.as_uri())

    if report.findings:
        return FOUND
    return ERROR if report.problems else NOTHING


def guided():
    """Ask simple questions, for people who do not want to type commands."""
    print("Login Log Analyser")
    print("Drag a log file into this window (or paste its path), then press Enter.")
    print("Add as many files as you like. Press Enter on an empty line to start.\n")
    paths = []
    while answer := input("Log file: ").strip().strip("\"'"):
        if Path(answer).is_file():
            paths.append(answer)
        else:
            print("  That file was not found. Try again.")
    if not paths:
        print("No file was given, so nothing was checked.")
        return ERROR

    print("\nSome logs do not say which time zone they use. Sri Lanka is +05:30.")
    while True:
        offset = input("Time zone of the server (Enter for UTC): ").strip() or "UTC"
        try:
            parse_zone(offset)
            break
        except ValueError:
            print("  Use UTC or an offset such as +05:30.")
    arguments = [f"--timezone={offset}", "--open"]
    if input("Hide addresses and accounts in the report? (y/N): ").strip().lower() in ("y", "yes"):
        arguments.append("--mask")
    print()
    return check(build_parser().parse_args([*arguments, "--", *paths]))


def main(arguments=None):
    for output in (sys.stdout, sys.stderr):
        if hasattr(output, "reconfigure"):
            output.reconfigure(errors="backslashreplace")
    arguments = sys.argv[1:] if arguments is None else arguments
    try:
        return check(build_parser().parse_args(arguments)) if arguments else guided()
    except (LogError, OSError) as error:
        print("Error: the check could not be completed.", file=sys.stderr)
        for line in str(error).split("\n"):
            print(f"  {clean(line, 400)}", file=sys.stderr)
        return ERROR
    except (EOFError, KeyboardInterrupt):
        print("\nStopped.", file=sys.stderr)
        return ERROR
