"""Make sample logs with made-up attacks, then check them.

Run: python demo.py
Every address is from the ranges reserved for documentation, so none belongs to anyone.
"""

import os
import subprocess
import sys
import webbrowser
from datetime import datetime, timedelta
from pathlib import Path

HERE = Path(__file__).resolve().parent
FOLDER = HERE / "reports" / "demo"


def ssh_line(time, pid, message):
    return f"{time:%b} {time.day:>2} {time:%H:%M:%S} web01 sshd[{pid}]: {message}"


def ssh_log():
    lines = []
    midnight = datetime(2027, 1, 1)

    # A normal evening: one mistake, then a correct password.
    start = midnight - timedelta(hours=5)
    lines.append((start, 900, "Failed password for nimal from 198.51.100.20 port 50100 ssh2"))
    lines.append((start + timedelta(seconds=9), 900, "Accepted password for nimal from 198.51.100.20 port 50100 ssh2"))
    lines.append((start + timedelta(hours=1), 910, "Accepted publickey for deploy from 198.51.100.7 port 50200 ssh2: ED25519 SHA256:example"))

    # One address guesses one account across New Year, and gets in.
    start = midnight - timedelta(minutes=6)
    for i in range(48):
        lines.append((start + timedelta(seconds=15 * i), 1000 + i, "Failed password for backup from 203.0.113.45 port 40122 ssh2"))
    lines.append((start + timedelta(seconds=735), 1050, "Accepted password for backup from 203.0.113.45 port 40190 ssh2"))

    # One address tries many names.
    start = midnight + timedelta(hours=2)
    for i, name in enumerate(("admin", "test", "oracle", "ubuntu", "git", "postgres", "user", "ftp")):
        lines.append((start + timedelta(seconds=20 * i), 1100 + i, f"Failed password for invalid user {name} from 2001:db8::25 port 41000 ssh2"))

    # Many addresses try one name.
    start = midnight + timedelta(hours=4)
    for i in range(9):
        lines.append((start + timedelta(seconds=45 * i), 1200 + i, f"Failed password for root from 192.0.2.{10 + i} port 42000 ssh2"))

    return [ssh_line(*line) for line in sorted(lines)]


def web_log():
    def line(time, address, request, status, agent="Mozilla/5.0"):
        return f'{address} - - [{time:%d/%b/%Y:%H:%M:%S} +0000] "{request} HTTP/1.1" {status} 512 "-" "{agent}"'

    start = datetime(2027, 1, 1, 5, 0)
    lines = [line(start + timedelta(minutes=i), "198.51.100.20", f"GET /page-{i}", 200) for i in range(20)]
    start += timedelta(minutes=20)
    for i in range(25):
        lines.append(line(start + timedelta(seconds=8 * i), "203.0.113.99", "POST /wp-login.php", 200, "<script>alert(1)</script>"))
    lines.append(line(start + timedelta(seconds=208), "203.0.113.99", "POST /wp-login.php", 302))
    return lines


def main():
    FOLDER.mkdir(parents=True, exist_ok=True)
    (FOLDER / "auth.log").write_text("\n".join(ssh_log()) + "\n", encoding="utf-8")
    (FOLDER / "access.log").write_text("\n".join(web_log()) + "\n", encoding="utf-8")
    command = ["login_log.py", "auth.log", "access.log", "--collected", "2027-01-01", "--html", "report.html"]
    print(f"Sample logs are in {FOLDER}\n\n$ python {' '.join(command)}\n", flush=True)
    result = subprocess.run([sys.executable, str(HERE / "login_log.py"), *command[1:]], cwd=FOLDER)
    if result.returncode != 1:  # 1 means that findings were reported
        sys.exit("The demo did not work: the made-up attacks were not found.")


def run_in_window():
    """Keep the window open: Windows closes it when a double-clicked script ends."""
    code = 1
    try:
        main()
        code = 0
        webbrowser.open((FOLDER / "report.html").as_uri())
    except SystemExit as error:
        print(f"\n{error}")
    except OSError as error:
        print(f"\nThe demo did not work: {error}")
    try:
        input("\nPress Enter to close. ")
    except (EOFError, KeyboardInterrupt):
        pass
    sys.exit(code)


if __name__ == "__main__":
    # Automatic runs have no keyboard, so they never wait.
    if os.name == "nt" and sys.stdin.isatty() and sys.stdout.isatty():
        run_in_window()
    else:
        main()
