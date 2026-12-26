# How it works

```text
login_log.py        starts the program
loginlog/
  cli.py            reads the options, runs the check and writes the reports
  reader.py         opens files, recognises the format and counts unreadable lines
  parsers.py        turns one line into a login event
  times.py          dates, missing years and time zones
  rules.py          the detection rules and their limits
  analysis.py       joins the files, runs the rules and builds the tables
  text.py           makes hostile text safe, and hides personal data
  report_text.py    the terminal report
  report_html.py    the HTML report, styled by report.css
  report_data.py    the JSON and CSV reports
```

A log goes through four steps: **line, event, finding, report**. After the second step, SSH and web logs have the same shape, so the rules do not need to know the file format.

## The window

"10 failures in 10 minutes" is checked with a **sliding window**. Events are sorted by time. Each new event enters the window, and events older than 10 minutes leave it. If 10 or more are inside, the limit is reached.

Counting by the clock instead (10:00 to 10:10, 10:10 to 10:20) would miss an attack that starts at 10:05. Each event enters and leaves once, so the work grows in line with the size of the log.

For password spraying, the same window counts different accounts instead of events. For an attack from many places, it counts different addresses.

## What counts as an SSH failure

| Log line | Counted? | Reason |
|---|---|---|
| `Failed password` or `Failed keyboard-interactive` | Yes | A wrong password |
| `Failed publickey` | No | Normal SSH programs offer several keys in a row. The report shows the number. |
| `Invalid user` or `Connection closed by authenticating user` | Only if the same connection has no `Failed password` line | On a server that accepts only keys, this is the only trace of guessing |

One attempt can produce three lines. The process number after `sshd` links them, so the attempt is counted once.

## The missing year

Traditional SSH logs write `Dec 31 23:59:58`, with no year. The tool finds it in two steps:

1. **Order.** Each line is placed in the year that puts it closest to the line before it. From 31 December to 1 January is one day forward, not 364 days back.
2. **Anchor.** The last line cannot be later than the day the log was collected. That is the date given with `--collected`, or the date the file was last changed. This fixes the last line's year, and the others follow.

The report always states this assumption. A gap of more than six months inside one file would give a wrong year.

## What a web log can prove

| Seen in the log | What it means |
|---|---|
| `401` | A password was asked for or refused. The first `401` is normal. |
| `403` | Refused for any reason, not only a login |
| `POST` to a login page | Someone sent the form. The result is unknown. |
| The answer changes after many attempts | A correct password can cause this. So can other things. |

Many sites show the form again (`200`) after a wrong password and redirect (`302`) after a right one. The tool reports that change, but it never says that a web login succeeded.

## Hostile text

Attackers choose the usernames, paths and browser names that are written to a log.

| Danger | Protection |
|---|---|
| A username such as `x from 192.0.2.1 port 22` that blames someone else | The parser uses the last address in the line, which the server wrote |
| Terminal codes that hide or change output | Control and invisible characters become visible codes such as `\u001b` |
| HTML or scripts in a username | Every value is escaped, and the page's security policy blocks all scripts |
| A CSV cell that starts with `=` and runs as a formula | An apostrophe is added in front |
| A line that makes a pattern very slow | Patterns are simple, lines have a maximum length, and a test measures the time |
| A very long line or a compressed file that grows very large | Files are read one line at a time. Lines over 32,000 characters are counted as unreadable. |

Web paths and browser names are never shown in a report. They are not needed, so leaving them out is the safest choice.

## Safety decisions

| Decision | Reason |
|---|---|
| An empty, damaged or unknown file is an error | "No attacks found" would be false |
| Over 10% unreadable lines makes the check incomplete | Too much is missing to trust a quiet result |
| Hiding happens before the rules run | No later step can leak a real address or account |
| The same file given twice is counted once | Double counting could turn a mistake into an attack |
| A report cannot be saved over one of the logs | Logs are evidence |
