# PyRecon

A network recon tool in Python. It scans the TCP ports of a host, reads the banner of each open port, and finds the software and version. Then it finds the known CVEs for that software and ranks them by danger.

Scan only hosts you own or have permission to test: 127.0.0.1, your own lab VMs, or scanme.nmap.org.

## What it does
- Scans a port range with TCP connect, 100 ports at a time.
- Reads banners and gets the product and version with regular expressions.
- Gets the page title from web ports.
- Flags risky ports (FTP, Telnet, SMTP, NetBIOS, SMB, RDP) with the reason.
- Saves each scan as a text report and a JSON report, and in a SQLite history.
- Ranks CVEs the way vulnerability teams do: CISA KEV first (attacks seen now), then EPSS (chance of attack in 30 days), then CVSS (how bad).

## Run
```
pip install requests pandas pytest
python main.py
```
Test with a local web server: run `python -m http.server 8000` in a second terminal, then scan 127.0.0.1 ports 7990-8010.

## Tests
```
python -m pytest
```
The tests need no internet. They start their own small server on this PC.

## Files
| File | Job |
|---|---|
| main.py | menu and user input |
| validate.py | checks for targets, ports, menu choices |
| scanner.py | Scanner, ScanResult, banner and title parsing |
| report.py | Report base class, TextReport, JSONReport, CVEReport |
| db.py | SQLite scan history, pandas summaries |
| vulns.py | NVD, CISA KEV and FIRST EPSS lookups and ranking |
| tests/test_pyrecon.py | pytest tests |

## Limits
- Matches are based on the banner version only. Linux vendors often fix bugs but keep the old version number, so some CVEs may already be fixed on the target.
- CVE lookup works only for the products in `CPE_NAMES` in vulns.py.
- The NVD API allows 5 requests in 30 seconds without a key. Answers are saved in data/cache, so a second lookup is instant.
