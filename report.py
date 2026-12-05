""" Save scan results as report files, and read them back. """

import json
import os
from datetime import datetime

REPORT_DIR = "reports"


class Report:
    """ The base class for all reports. Subclasses choose the file format. """

    extension = "txt"
    kind = "scan"

    def __init__(self, target, results):
        self.target = target
        self.results = results
        self.stamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    def render(self):
        """ Return the report text. Each subclass must replace this. """
        raise NotImplementedError("Subclasses must define render().")

    def save(self):
        """ Write the report to the reports folder and return its path. """
        os.makedirs(REPORT_DIR, exist_ok=True)
        name = f"{self.kind}_{self.target}_{self.stamp}.{self.extension}"
        path = os.path.join(REPORT_DIR, name)
        with open(path, "w", encoding="utf-8") as f:
            f.write(self.render())
        return path


class TextReport(Report):
    """ A plain text scan report that people can read. """

    def render(self):
        lines = [f"PyRecon scan report - {self.target} - {self.stamp}", ""]
        lines += [str(r) for r in self.results] or ["No open ports found."]
        return "\n".join(lines) + "\n"


class JSONReport(Report):
    """ A JSON scan report that other programs can read. """

    extension = "json"

    def render(self):
        data = {"target": self.target, "time": self.stamp,
                "open_ports": [r.to_dict() for r in self.results]}
        return json.dumps(data, indent=2)


class CVEReport(Report):
    """ A text report of ranked CVEs. results is a pandas DataFrame. """

    kind = "cves"

    def render(self):
        lines = [f"PyRecon CVE report - {self.target} - {self.stamp}",
                 "Order: CISA KEV first, then EPSS, then CVSS.", ""]
        if self.results.empty:
            lines.append("No CVEs found.")
        for _, row in self.results.iterrows():
            kev = "KEV" if row["kev"] else "   "
            lines.append(f"{row['cve']:<16} {kev}  EPSS {row['epss']:.3f}  "
                         f"CVSS {row['cvss']:>4}  {row['service']}")
        return "\n".join(lines) + "\n"


def list_reports():
    """ Return the report file names, oldest first, or [] if there are none. """
    try:
        return sorted(os.listdir(REPORT_DIR))
    except FileNotFoundError:
        return []


def read_report(name):
    """ Return the text of one report file. """
    with open(os.path.join(REPORT_DIR, name), encoding="utf-8") as f:
        return f.read()
