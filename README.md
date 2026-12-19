# LogSentry: Brute-force Login Detector

A Python tool that reads login logs and (in later weeks) flags suspicious repeated failed sign-ins.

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

## Usage
```bash
python logsentry.py                 # uses sample_auth.log
python logsentry.py other_file.log  # custom file
```

## Files
- `sample_auth.log` - sample log (52 lines, includes 2 malformed lines)
- `logsentry.py` - the parser
