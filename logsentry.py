import re
import sys

LINE_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})"
    r" \| user=(?P<user>\w+)"
    r" \| ip=(?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
    r" \| status=(?P<status>SUCCESS|FAILED)$"
)


def parse_line(line):
    """Return a dict with timestamp, user, ip, status - or None if no match."""
    match = LINE_PATTERN.match(line.strip())
    return match.groupdict() if match else None


def parse_file(path):
    """Read the file line by line. Return (entries, skipped_lines)."""
    entries, skipped = [], []
    with open(path, "r", encoding="utf-8") as f:
        for number, line in enumerate(f, start=1):
            if not line.strip():
                continue
            entry = parse_line(line)
            if entry:
                print(f"{entry['timestamp']}  user={entry['user']:<8} "
                      f"ip={entry['ip']:<14} {entry['status']}")
                entries.append(entry)
            else:
                skipped.append((number, line.strip()))
    return entries, skipped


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


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "sample_auth.log"
    try:
        entries, skipped = parse_file(path)
    except FileNotFoundError:
        print(f"Error: file '{path}' not found.")
        sys.exit(1)
    print_summary(entries, skipped)


if __name__ == "__main__":
    main()