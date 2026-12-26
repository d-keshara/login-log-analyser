# Login Log Analyser

[![Tests](https://github.com/d-keshara/login-log-analyser/actions/workflows/tests.yml/badge.svg)](https://github.com/d-keshara/login-log-analyser/actions/workflows/tests.yml)

Turns SSH and web server logs into a clear report of likely password-guessing attacks. The first question it answers is the most important one: **did a login work after many failures?**

- Reads Linux SSH logs and Apache or Nginx access logs, including `.gz` files
- Plain Python with no packages to install
- Works offline and sends nothing anywhere
- Says what it assumed, what it could not read and what it cannot know

![The HTML report for the sample logs: a possible break-in, a chart of failures over time and the first finding](docs/report.png)

## Example

`python demo.py` makes sample logs with made-up attacks, then checks them. This is part of the output:

```text
[CRITICAL] Password login accepted after many failures
  203.0.113.45
  Login to backup accepted (password) after 48 failures from the same address in 60 minutes,
  48 of them for this account.
  2026-12-31 23:54:00 to 2027-01-01 00:06:15. See auth.log, line 52.

[HIGH] One address tried many accounts
  2001:db8::25
  8 accounts tried in 8 failures, up to 8 accounts in 10 minutes: admin, test, oracle,
  ubuntu, git and 3 more.
  2027-01-01 02:00:00 to 2027-01-01 02:02:20. See auth.log, line 53.

RESULT
  Possible break-in: a password login was accepted after many failures.
  1 critical, 2 high, 3 medium
```

The attack crosses midnight on New Year's Eve, and this log format has no year. The tool still puts the lines in the right order.

## Use it

You need Python 3.10 or newer.

```text
git clone https://github.com/d-keshara/login-log-analyser.git
cd login-log-analyser
```

### The easy way (Windows)

- **Drop one or more log files** on `Login Log Analyser.bat`, or
- **Double-click** it and follow the questions.

The HTML report opens in your browser and is saved in the `reports` folder.

### Any system

```text
python login_log.py auth.log
python login_log.py auth.log auth.log.1 access.log --html report.html
```

Run `python login_log.py` alone for the guided questions.

| Common option | What it does |
|---|---|
| `--html`, `--json`, `--csv` `FILE` | Write a report |
| `--mask` | Hide addresses and accounts in every report |
| `--timezone +05:30` | Time zone of a log that does not state one |
| `--collected 2027-01-03` | The day the logs were copied, for logs without a year |
| `--login-path /account/login` | The login page of your website |
| `--failures 20 --window 5` | Change the limits |

The [manual](docs/manual.md#8-options) has all of them.

**Exit codes:** `0` no findings, `1` findings, `2` the check failed, or was incomplete and found nothing.

## What it finds

| Pattern | Default limit | Level | Reference |
|---|---|---|---|
| Password login accepted after many failures | 5 failures in the 60 minutes before | Critical | [T1110.001](https://attack.mitre.org/techniques/T1110/001/), [T1078](https://attack.mitre.org/techniques/T1078/) |
| Many failures from one address | 10 in 10 minutes | High | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) |
| One address trying many accounts | 5 accounts in 10 minutes | High | [T1110.003](https://attack.mitre.org/techniques/T1110/003/), [T1110.004](https://attack.mitre.org/techniques/T1110/004/) |
| Many addresses trying one account | 5 addresses in 10 minutes | Medium | [T1110](https://attack.mitre.org/techniques/T1110/) |
| Key login accepted after many failures | 5 failures in the 60 minutes before | Medium | [T1078](https://attack.mitre.org/techniques/T1078/) |

Web logs use the same ideas, but every web finding is **Medium** and is worded as a hint. An access log does not record whether a password was right.

## Limitations

- This is a learning project that reads saved logs. It does not watch a server or block anyone. [Fail2ban](https://github.com/fail2ban/fail2ban) blocks addresses as attacks happen, and a SIEM such as [Wazuh](https://wazuh.com) collects and links events from many systems. Use those to protect real servers.
- "No pattern reached the limits" does not prove that there was no attack. Slow guessing stays below the limits, and an attacker who controls a server can change its logs.
- The default limits are starting points. Each system needs its own.
- An access log has no username for a login form, so attacks on web accounts are only partly visible.
- Behind a proxy or CDN, every visitor may appear to have the same address.
- IPv6 attackers can change address easily. Each address is counted separately.
- Time zones are fixed offsets, so a log that crosses a daylight saving change can be an hour off.
- It reads only the formats listed above, not Windows event logs, the binary systemd journal, JSON logs or custom formats.
- Login events are held in memory: about 650 MB and 16 seconds for one million failed logins on a normal laptop.

## Documentation

- [User manual](docs/manual.md): installation, reading the report, options, privacy and troubleshooting
- [How it works](docs/how-it-works.md): the design and the reasons behind it
- [Changelog](CHANGELOG.md)

## Tests

```text
python -m unittest
```

The tests use made-up logs with addresses reserved for documentation. They cover attacks, normal activity, hostile lines, New Year and time zones.

## Author and licence

Made by [Dhananjana Keshara (D. Kezara)](https://github.com/d-keshara). Released under the [MIT License](LICENSE).

Check only logs you own or have permission to read.
