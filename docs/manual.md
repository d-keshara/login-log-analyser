# Login Log Analyser: User Manual

| | |
|---|---|
| **Version** | 1.0.0 |
| **Date** | December 2026 |
| **Author** | Dhananjana Keshara (D. Kezara) |
| **Repository** | [github.com/d-keshara/login-log-analyser](https://github.com/d-keshara/login-log-analyser) |
| **Licence** | MIT |

## Contents

1. [What the tool does](#1-what-the-tool-does)
2. [Requirements](#2-requirements)
3. [Installation](#3-installation)
4. [Quick start](#4-quick-start)
5. [Reading the results](#5-reading-the-results)
6. [What to do about a finding](#6-what-to-do-about-a-finding)
7. [Main tasks](#7-main-tasks)
8. [Options](#8-options)
9. [Troubleshooting](#9-troubleshooting)
10. [Privacy and limits](#10-privacy-and-limits)
11. [Updating and removing](#11-updating-and-removing)
12. [Support](#12-support)

## 1. What the tool does

Login Log Analyser reads saved login records from a server and reports patterns that look like password guessing. It looks for:

- a login that worked after many failures
- many failures from one address
- one address trying many accounts
- many addresses trying one account

It reads logs only. It does not change the server or block anyone.

## 2. Requirements

| Item | Needed |
|---|---|
| Python | 3.10 or newer |
| Other packages | None |
| Internet | Only to download the tool |

To check what you have, run `python --version`. On some Linux and macOS systems, the command is `python3`.

### Logs it can read

| Log | Usual place on the server |
|---|---|
| SSH on Debian and Ubuntu | `/var/log/auth.log` |
| SSH on Red Hat, Fedora and similar | `/var/log/secure` |
| Apache | `/var/log/apache2/access.log` or `/var/log/httpd/access_log` |
| Nginx | `/var/log/nginx/access.log` |

Older files, such as `auth.log.1` and `auth.log.2.gz`, also work. If a server keeps SSH records only in the systemd journal, save them as text first:

```text
journalctl -t sshd -t sshd-session -o short-iso > ssh.log
```

## 3. Installation

```text
git clone https://github.com/d-keshara/login-log-analyser.git
```

Or choose **Code > Download ZIP** on GitHub and extract it.

To try the tool on safe, made-up logs, open the folder in a terminal and run:

```text
python demo.py
```

On Windows you can also double-click `demo.py`. The report opens in your browser, and the window waits until you press Enter.

## 4. Quick start

### Windows, without commands

1. Copy the log from the server to your computer.
2. Drop the file on `Login Log Analyser.bat`. You can drop several files together.
3. Read the report that opens in your browser.

To set the time zone or hide personal data, double-click `Login Log Analyser.bat` and answer the questions.

### Any system, in a terminal

```text
python login_log.py PATH
```

Replace `PATH` with one or more log files. Put quotes around a path that contains spaces.

## 5. Reading the results

The result is one of these:

| Result | Meaning |
|---|---|
| Possible break-in | A password login was accepted after many failures. Check this first. |
| Signs of password guessing | A strong pattern was found, but no login that worked after it |
| Possible signs of password guessing | Only weaker patterns or web hints were found |
| No pattern reached the limits | Nothing passed the limits. This does **not** prove that there was no attack. |
| The check is incomplete | Some logs could not be read, and nothing was found in the rest |

Each finding shows who, what, when, and the file and line to open first. The HTML report also explains why the pattern matters, the next step, and what else could cause it.

| Level | Meaning |
|---|---|
| Critical | An attack may have worked |
| High | Very likely an attack |
| Medium | Worth a look; common on public servers, or only a hint |

**SSH and web results are different.** An SSH log says whether a login was accepted. A web access log does not. The report calls web events "hints", and a person must check the application's own login records.

Below the findings, the report lists the files, the limits and every assumption. Read these before you act on the result.

## 6. What to do about a finding

**A login worked after many failures**

1. Ask the account owner if it was them.
2. If not, disconnect the server from the network, but keep it and its logs as evidence.
3. Change the passwords and keys used on it, and look for new accounts, keys and scheduled tasks.
4. Restore the server from a backup made before the login.
5. If personal data may have been exposed, check your legal duties. In Sri Lanka, see the Personal Data Protection Act No. 9 of 2022.

**Guessing that has not worked**

1. Use SSH keys and turn off password login.
2. Limit attempts with a tool such as [Fail2ban](https://github.com/fail2ban/fail2ban).
3. Allow SSH only from known addresses or a VPN, if you can.
4. On a website, limit login attempts and offer a second login step.

Blocking single addresses helps only for a short time, because attackers change them.

## 7. Main tasks

### Check several logs together

```text
python login_log.py auth.log auth.log.1 access.log --html report.html
```

The files are joined by time, so the order does not matter.

### Set the time zone

Many SSH logs do not state their time zone. The tool reads them as UTC and says so. For a server set to Sri Lankan time:

```text
python login_log.py auth.log --timezone +05:30
```

For a negative offset, use an equals sign: `--timezone=-05:00`. The report uses the same zone. A log that states its own zone is converted.

### Check an old log

Traditional SSH logs have no year. The tool uses the date the file was last changed. Copying a file can change that date, so give the day the log was collected:

```text
python login_log.py auth.log --collected 2025-02-01
```

### Set the login page of a website

```text
python login_log.py access.log --login-path /account/login
```

This replaces the default list: `/login`, `/signin`, `/sign-in`, `/admin/login`, `/user/login` and `/wp-login.php`. Repeat the option to add more pages.

### Hide personal data

```text
python login_log.py auth.log --mask --html report.html
```

Addresses and accounts become labels such as `address-1` and `account-1`. Inside one report, the same label always means the same value.

### Adjust the limits

Too many findings? Raise the limits. Looking for slow guessing? Use a longer window:

```text
python login_log.py auth.log --window 1440 --failures 30
```

This finds 30 failures from one address within a day. Every report shows the limits used.

## 8. Options

| Option | Purpose | Default |
|---|---|---|
| `PATH ...` | One or more log files. Patterns such as `*.log` work. | |
| `--format` | `ssh`, `web` or `auto` | `auto` |
| `--timezone ZONE` | Zone for dates without one, and for the report | `UTC` |
| `--collected DATE` | The day the logs were copied | Date the file was last changed |
| `--login-path PATH` | A login page of your website | Six common pages |
| `--window N` | Minutes in which failures are counted together | 10 |
| `--failures N` | Failures from one address in the window | 10 |
| `--accounts N` | Accounts tried by one address in the window | 5 |
| `--addresses N` | Addresses that tried one account in the window | 5 |
| `--before-success N` | Failures before a login that worked | 5 |
| `--lookback N` | Minutes to look back from that login | 60 |
| `--html FILE` | Write an HTML report | |
| `--json FILE` | Write everything as JSON | |
| `--csv FILE` | Write the findings as CSV | |
| `--open` | Save an HTML report in the `reports` folder and open it | |
| `--mask` | Hide addresses and accounts | Off |
| `--version`, `--help` | Show the version or help | |

An existing report with the same name is replaced. The tool refuses to write over a log it is reading.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Everything was checked and no pattern reached the limits |
| 1 | At least one finding |
| 2 | The check failed, or it was incomplete and found nothing |

## 9. Troubleshooting

| Problem | What to do |
|---|---|
| "Python 3.10 or newer was not found" | Install Python and tick **Add python.exe to PATH**, then open a new window. |
| "the format was not recognised" | Check that the file is one of the logs in section 2. If you know the type, add `--format ssh` or `--format web`. |
| "it has no lines from sshd" | This is a general system log. Use `auth.log` or `secure`. |
| "the file is empty or damaged" | The log may have just been rotated. Try the older file, such as `auth.log.1`. |
| "lines could not be read" | Open the file at the line numbers shown. The log may use a custom format. |
| "this is a folder" | Choose the files inside it, or use a pattern such as `logs/*.log`. |
| The year is wrong | Use `--collected` with the day the log was copied. |
| The times are wrong by some hours | Use `--timezone` with the server's zone. |
| No web attempts are shown | Set your own login page with `--login-path`. |
| Every web address is the same | The server is behind a proxy. Set it to log the visitor's real address. |
| Dropping a file on the launcher fails | A file name with `&`, `%` or `^` can confuse Windows. Rename it, or double-click the launcher and paste the path. |

## 10. Privacy and limits

- The tool works offline and sends nothing anywhere.
- **IP addresses and usernames are personal data** when they can be linked to a person. In Sri Lanka, the Personal Data Protection Act No. 9 of 2022 covers them. Have a clear reason to check a log, share reports only with people who need them, and delete them after a set time.
- People sometimes type a password in the username box, so a list of failed accounts can contain real passwords.
- `--mask` hides addresses and accounts in every report. File names are still shown. Someone who has the original log can match the labels to people again, so a masked report is safer, but not anonymous.
- Reports in the `reports` folder stay there until you delete them. Git ignores that folder.
- The tool can miss attacks and give false alarms. The [README](../README.md#limitations) lists the known limits.
- Check only logs you own or have permission to read.

## 11. Updating and removing

**Update:** run `git pull` in the tool's folder, or download the new ZIP. See the [changelog](../CHANGELOG.md).

**Remove:** delete the tool's folder. This also deletes the reports inside it. The tool changes nothing else on your computer.

## 12. Support

Open an [issue on GitHub](https://github.com/d-keshara/login-log-analyser/issues) with the version, your system, the command and the error message.

**Never include a real log in an issue.** Replace the addresses and usernames with made-up ones.

---

Written by **Dhananjana Keshara (D. Kezara)** · [GitHub](https://github.com/d-keshara) · [Portfolio](https://portfolio.dkezara.com)
