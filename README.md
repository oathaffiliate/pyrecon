# PyRecon

PyRecon finds open ports on a computer and the software behind them. Then it lists the known security holes in that software.

## How it works
1. A computer has 65,535 ports. A port is open when a program listens on it.
2. PyRecon tries to connect to each port in the range you give.
3. On each open port, PyRecon reads the reply. The reply often gives the software name and version.
4. PyRecon finds the known security holes (CVEs) for that version.
5. PyRecon puts the CVEs in order. CVEs that attackers use now come first.

Scan only computers that you own or have permission to scan.

## Run it
```
pip install requests pandas pytest
python main.py
```
Select 1 to scan. For a test, scan `scanme.nmap.org`, ports `20-100`. The owners of that site permit test scans.

## Menu
1. Scan a host: find the open ports and the software on them.
2. View reports: show a saved scan.
3. Scan history: show all your scans.
4. Rank CVEs from the last scan: show the CVEs for your last scan, most dangerous first.
5. Exit: stop the program.

## Test it
```
python -m pytest
```
