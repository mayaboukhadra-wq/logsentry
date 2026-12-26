# LogSentry: Brute-force Login Detector

A Python tool that reads login logs and flags suspicious repeated failed sign-ins.

## Legal and ethical note
Scanning or attacking systems you do not own or have written permission to test is illegal.
LogSentry must only be used on logs from systems you own or are explicitly authorised to analyse.
This project uses **only generated sample logs** with made-up users and private IP addresses.

## Week 1: what it does
- Reads `sample_auth.log` line by line.
- Extracts timestamp, username, IP address and status (SUCCESS / FAILED) with a regular expression using named groups.
- Stores each parsed line as a dictionary in a list.
- Prints a summary: total, successful and failed logins.
- Skips malformed lines and counts them instead of crashing.

## Log format
`2026-12-14 08:00:03 | user=alice | ip=192.168.1.10 | status=SUCCESS`

## Week 2: brute-force detection
- Timestamps are converted to `datetime` objects.
- Counts failed logins per IP and per user and prints the top 5.
- **Rule:** flag an IP with 5 or more failed logins within 2 minutes (sliding time window).
- Threshold and window are configurable at the top of `logsentry.py` (`FAIL_THRESHOLD`, `WINDOW_SECONDS`) or from the command line.
- `sample_auth.log` contains a burst from `192.168.1.50` (flagged) and 5 slow failures spread over an hour from `192.168.1.70` (not flagged).

## Usage
```bash
python logsentry.py                          # uses sample_auth.log
python logsentry.py other_file.log           # custom file
python logsentry.py --threshold 3 --window 60
python logsentry.py --verbose                # also print every parsed line
```

## Tests
```bash
pip install pytest
pytest
```

## Files
- `sample_auth.log` - sample log (59 lines, includes 2 malformed lines)
- `logsentry.py` - parser and detection logic
- `test_logsentry.py` - pytest tests (suspicious and normal patterns)
