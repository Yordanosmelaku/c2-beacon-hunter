# C2 Beacon Hunter

Finds malware that "calls home" on a regular timer in network connection logs.

Python 3 only, no extra packages.

## What it finds

- Connections that repeat at regular intervals, even with some jitter
- Requests that keep the same size
- Zeek `conn.log` and simple CSV files

## Usage

```bash
python3 beacon_hunter.py samples/connections.csv
```

Output with the included sample data:

```
[SCORE 95] 10.0.0.15 -> 203.0.113.66:443  16 connections, about every 59.0s (timing 0.93, size 0.99)
1 possible beacon(s)
```

Run the tests with `python3 -m unittest`.

## Good to know

- Software updaters and monitoring agents also beacon. Use `--allow IP` for known good destinations.
- Beacons with very large random delays score lower.

MITRE ATT&CK: T1071, T1571
