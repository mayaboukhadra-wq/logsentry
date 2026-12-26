"""LogSentry - Weeks 1-2: parse an authentication log and detect brute-force attempts.

Only use this on logs you own or have written permission to analyse.
"""
import argparse
import re
import sys
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta

# ---- Detection settings (change them here, in one place) -------------------
FAIL_THRESHOLD = 5      # flag an IP with this many failures ...
WINDOW_SECONDS = 120    # ... inside this time window (2 minutes)
TOP_N = 5               # how many entries to show in the "top" lists
# ----------------------------------------------------------------------------

TIME_FORMAT = "%Y-%m-%d %H:%M:%S"

LINE_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})"
    r" \| user=(?P<user>\w+)"
    r" \| ip=(?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
    r" \| status=(?P<status>SUCCESS|FAILED)$"
)


def parse_line(line):
    """Return a dict with timestamp, user, ip, status - or None if no match.

    The timestamp is converted to a datetime object.
    """
    match = LINE_PATTERN.match(line.strip())
    if not match:
        return None
    entry = match.groupdict()
    try:
        entry["timestamp"] = datetime.strptime(entry["timestamp"], TIME_FORMAT)
    except ValueError:  # e.g. month 13 - looks right but is not a real date
        return None
    return entry


def parse_file(path):
    """Read the file line by line. Return (entries, skipped_lines)."""
    entries, skipped = [], []
    with open(path, "r", encoding="utf-8") as f:
        for number, line in enumerate(f, start=1):
            if not line.strip():
                continue
            entry = parse_line(line)
            if entry:
                entries.append(entry)
            else:
                skipped.append((number, line.strip()))
    return entries, skipped


def failed_per_ip(entries):
    """Counter of failed logins per IP."""
    return Counter(e["ip"] for e in entries if e["status"] == "FAILED")


def failed_per_user(entries):
    """Counter of failed logins per username."""
    return Counter(e["user"] for e in entries if e["status"] == "FAILED")


def detect_bruteforce(entries, threshold=FAIL_THRESHOLD, window_seconds=WINDOW_SECONDS):
    """Flag IPs with `threshold` or more failures inside `window_seconds`.

    Sliding window: for each IP, keep the failure times that are still inside
    the window; drop the oldest ones as the window moves forward.
    Returns a list of alerts, sorted by failure count (highest first).
    """
    window = timedelta(seconds=window_seconds)

    # 1. collect failure times per IP, then sort them by time
    times_by_ip = defaultdict(list)
    for e in entries:
        if e["status"] == "FAILED":
            times_by_ip[e["ip"]].append(e["timestamp"])

    alerts = []
    for ip, times in times_by_ip.items():
        times.sort()
        recent = deque()
        best_count, best_start, best_end = 0, None, None
        for t in times:
            recent.append(t)
            while t - recent[0] > window:   # oldest failure is outside the window
                recent.popleft()
            if len(recent) > best_count:
                best_count, best_start, best_end = len(recent), recent[0], t
        if best_count >= threshold:
            alerts.append({
                "ip": ip,
                "failures": best_count,
                "first": best_start,
                "last": best_end,
                "rule": f">= {threshold} failures in {window_seconds}s",
            })
    return sorted(alerts, key=lambda a: a["failures"], reverse=True)


def print_summary(entries, skipped):
    success = sum(1 for e in entries if e["status"] == "SUCCESS")
    failed = sum(1 for e in entries if e["status"] == "FAILED")
    print("\n===== SUMMARY =====")
    print(f"Total parsed lines : {len(entries)}")
    print(f"Successful logins  : {success}")
    print(f"Failed logins      : {failed}")
    print(f"Malformed (skipped): {len(skipped)}")
    for number, text in skipped:
        print(f"  line {number}: {text}")


def print_top(title, counter, n=TOP_N):
    print(f"\n===== {title} =====")
    if not counter:
        print("  (none)")
    for name, count in counter.most_common(n):
        print(f"  {name:<15} {count}")


def print_alerts(alerts):
    print("\n===== ALERTS =====")
    if not alerts:
        print("  No suspicious activity detected.")
    for a in alerts:
        print(f"  [ALERT] {a['ip']}: {a['failures']} failed logins "
              f"between {a['first']:%H:%M:%S} and {a['last']:%H:%M:%S} "
              f"({a['rule']})")


def main():
    parser = argparse.ArgumentParser(description="LogSentry: brute-force login detector")
    parser.add_argument("path", nargs="?", default="sample_auth.log", help="log file to analyse")
    parser.add_argument("--threshold", type=int, default=FAIL_THRESHOLD, help="failures needed to flag an IP")
    parser.add_argument("--window", type=int, default=WINDOW_SECONDS, help="time window in seconds")
    parser.add_argument("--verbose", action="store_true", help="print every parsed line")
    args = parser.parse_args()

    try:
        entries, skipped = parse_file(args.path)
    except FileNotFoundError:
        print(f"Error: file '{args.path}' not found.")
        sys.exit(1)

    if args.verbose:
        for e in entries:
            print(f"{e['timestamp']:{TIME_FORMAT}}  user={e['user']:<8} "
                  f"ip={e['ip']:<14} {e['status']}")

    print_summary(entries, skipped)
    print_top(f"TOP {TOP_N} FAILED LOGINS BY IP", failed_per_ip(entries))
    print_top(f"TOP {TOP_N} FAILED LOGINS BY USER", failed_per_user(entries))
    print_alerts(detect_bruteforce(entries, args.threshold, args.window))


if __name__ == "__main__":
    main()
