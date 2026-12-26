"""Make text from a log safe to show, and hide personal data when asked.

Attackers choose the usernames that end up in a log, so that text is never trusted.
"""

import ipaddress
import re

HOST_NAME = re.compile(r"[A-Za-z0-9._-]{1,253}")


def clean(text, limit=100):
    """Turn control and invisible characters into visible codes, and shorten long text.

    Without this, a username could contain codes that recolour or erase the terminal.
    """
    shown = "".join(c if c.isprintable() else f"\\u{ord(c):04x}" for c in text[:limit])
    return shown + "..." if len(text) > limit else shown


def clean_address(text):
    """Return an IP address in its standard form, a plain host name, or None."""
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return text if HOST_NAME.fullmatch(text) else None
    # ::ffff:192.0.2.1 is the same computer as 192.0.2.1.
    return str(getattr(address, "ipv4_mapped", None) or address)


class Masker:
    """Replace each address and account with a label such as address-1.

    The same value always gets the same label, so patterns stay visible.
    """

    def __init__(self):
        self.labels = {}
        self.counts = {"address": 0, "account": 0}

    def label(self, kind, value):
        if value is None:
            return None
        if (kind, value) not in self.labels:
            self.counts[kind] += 1
            self.labels[kind, value] = f"{kind}-{self.counts[kind]}"
        return self.labels[kind, value]
