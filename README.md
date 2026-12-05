# PyRecon

PyRecon checks a computer for open doors.

A computer on a network has 65,535 doors, called ports. Most are shut. Some are open, because a program waits behind them. PyRecon knocks on each door in a range. When a door is open, it listens to what the program says. Programs often say their name and version.

Then PyRecon looks up every known security hole for that version. It puts the most dangerous ones first: the ones hackers use right now.

Only scan computers you own or have permission to test.

## How to use it
```
pip install requests pandas pytest
python main.py
```
Pick 1 to scan. Try `scanme.nmap.org` with ports `20-100`. That site allows test scans.

## Menu
1. Scan a host: find open doors and what answers.
2. View reports: open a saved scan.
3. Scan history: see every scan you ran.
4. Rank CVEs: list the security holes for your last scan, most dangerous first.
5. Exit.

## Tests
```
python -m pytest
```
