""" PyRecon: a network recon and reporting tool. """

from datetime import datetime

from db import ScanDB
from report import CVEReport, JSONReport, TextReport, list_reports, read_report
from scanner import Scanner
from validate import validate_choice, validate_port_range, validate_target, validate_yes_no
from vulns import find_and_rank

MENU = """
=== PyRecon ===
1) Scan a host
2) View reports
3) Scan history
4) Rank CVEs from the last scan
5) Exit"""


def ask(prompt, check):
    """ Ask until the answer passes check. Return the checked value. """
    while True:
        try:
            return check(input(prompt))
        except ValueError as e:
            print(f"Error: {e}")


def do_scan(db):
    print("\n[!] Scan only hosts you own or have permission to test.")
    if not ask("Do you have permission to scan this target? (y/n): ", validate_yes_no):
        print("Scan canceled.")
        return
    name, ip = ask("Target (IP or hostname): ", validate_target)
    start, end = ask("Port range (example 20-100): ", lambda text: validate_port_range(*split_range(text)))

    print(f"Scanning {ip} ports {start}-{end}...")
    results = Scanner(ip, hostname=name).run(start, end)
    for r in results:
        print(r)
    if not results:
        print("No open ports found.")

    try:
        for report in (TextReport(name, results), JSONReport(name, results)):
            print("Report saved:", report.save())
        db.save_scan(ip, results)
    except OSError as e:
        print(f"Could not save the results: {e}")


def split_range(text):
    """ Split "20-100" into ("20", "100"). Raise ValueError for bad format. """
    parts = text.split("-")
    if len(parts) != 2:
        raise ValueError("Enter the range as start-end. Example: 20-100")
    return parts[0], parts[1]


def describe(name):
    """ Turn "scan_host_20261205_113207.txt" into "Dec 05 11:32 AM  scan   host". """
    try:
        kind, rest = name.rsplit(".", 1)[0].split("_", 1)
        target, day, clock = rest.rsplit("_", 2)
        when = datetime.strptime(day + clock, "%Y%m%d%H%M%S")
    except ValueError:    # not a name PyRecon made: show it as it is
        return name
    return f"{when:%b %d %I:%M %p}  {kind:<5}  {target}"


def do_view_reports():
    # JSON copies are for other programs. The name ends in the time stamp, so this sorts newest first.
    names = sorted((n for n in list_reports() if n.endswith(".txt")),
                   key=lambda n: n[-19:], reverse=True)
    if not names:
        print("No reports found.")
        return
    for i, name in enumerate(names, start=1):
        print(f"{i}) {describe(name)}")
    options = [str(i) for i in range(1, len(names) + 1)]
    choice = ask("Open which report? ", lambda text: validate_choice(text, options))
    print()
    print(read_report(names[int(choice) - 1]))


def do_history(db):
    history = db.history()
    if history.empty:
        print("No scans yet. Run a scan first.")
        return
    print("\nAll scans:")
    print(history.to_string(index=False))
    print("\nMost common open ports:")
    print(db.port_summary().to_string(index=False))


def do_cves(db):
    target, services = db.latest_services()
    if target is None:
        print("No scans yet. Run a scan first.")
        return
    if not services:
        print(f"The last scan of {target} found no software versions to look up.")
        return
    print(f"Finding CVEs for {target}. The first lookup can take a minute.")
    try:
        ranked, skipped = find_and_rank(services)
    except LookupError as e:
        print(f"Error: {e}. Check your internet connection and try again.")
        return
    for item in skipped:
        print(f"  No CVE data for {item}")
    if ranked.empty:
        print("No CVEs found for the software on this target.")
        return
    print(f"\n{len(ranked)} CVEs found. Top 10:")
    print(ranked.head(10).to_string(index=False))
    print("Report saved:", CVEReport(target, ranked).save())


def main():
    db = ScanDB()
    actions = {"1": lambda: do_scan(db), "2": do_view_reports,
               "3": lambda: do_history(db), "4": lambda: do_cves(db)}
    try:
        while True:
            print(MENU)
            choice = ask("Choose: ", lambda text: validate_choice(text, ["1", "2", "3", "4", "5"]))
            if choice == "5":
                break
            actions[choice]()
    except KeyboardInterrupt:
        print("\nExiting.")
    finally:
        db.close()


if __name__ == "__main__":
    main()

#fin