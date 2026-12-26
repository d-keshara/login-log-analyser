"""Read the date formats used in logs, and work out missing years and time zones.

Every time becomes one number: seconds since 1 January 1970 UTC.
Logs written in different zones can then be compared.
"""

import re
from datetime import date, datetime, timedelta, timezone

MONTHS = {name: number for number, name in enumerate(
    "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), start=1)}
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
ZONE = re.compile(r"([+-])([0-9]{2}):?([0-9]{2})")


def parse_zone(text):
    """Read 'UTC', 'Z', '+05:30' or '+0530'. Raises ValueError for anything else."""
    if text.upper() in ("UTC", "Z"):
        return timezone.utc
    match = ZONE.fullmatch(text)
    if not match or int(match[3]) > 59:
        raise ValueError(f"not a time zone: {text}")
    offset = timedelta(hours=int(match[2]), minutes=int(match[3]))
    return timezone(-offset if match[1] == "-" else offset)  # refuses 24 hours or more


def zone_name(zone):
    return "UTC" if zone.utcoffset(None) == timedelta(0) else str(zone)


def to_seconds(year, month, day, hour, minute, second, zone):
    """Raises ValueError if the date does not exist, such as 30 February."""
    if not 1990 <= year <= 2100:
        raise ValueError("year out of range")
    moment = datetime(year, month, day, hour, minute, min(second, 59), tzinfo=zone)
    return (moment - EPOCH).total_seconds()


def show(seconds, zone):
    return (EPOCH + timedelta(seconds=seconds)).astimezone(zone).strftime("%Y-%m-%d %H:%M:%S")


class YearFinder:
    """Work out the year for syslog dates such as 'Dec 31 23:59:58', which have none.

    Step 1, while reading: place each line in the year that puts it closest to the line
    before it. Dec 31 then Jan 1 is one day forward, not 364 days back.
    Step 2, at the end: the last line cannot be later than the day the log was collected.
    That fixes its year, and the years of all the other lines follow from it.
    """

    def __init__(self):
        self.shift = 0  # years after (or before) the first line
        self.last_date = None

    def place(self, month, day):
        current = date(2000, month, day)  # 2000 is a leap year, so 29 February is allowed
        if self.last_date:
            days = (current - self.last_date).days
            if days < -183:
                self.shift += 1
            elif days > 183:
                self.shift -= 1
        self.last_date = current
        return self.shift

    def last_year(self, collected):
        # One spare day, because the log and this computer may be in different time zones.
        limit = collected + timedelta(days=1)
        last = (self.last_date.month, self.last_date.day)
        return limit.year if last <= (limit.month, limit.day) else limit.year - 1

    def year_of(self, shift, collected):
        return self.last_year(collected) + shift - self.shift
