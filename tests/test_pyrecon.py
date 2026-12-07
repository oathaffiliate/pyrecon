""" Tests for PyRecon. Run: python -m pytest """

import json
import socket
import threading

import pytest

import report
from main import describe
from db import ScanDB
from scanner import ScanResult, Scanner, get_title, parse_banner
from validate import validate_choice, validate_port_range, validate_target, validate_yes_no
from vulns import parse_nvd, rank, to_cpe


# ---------- validate.py ----------

def test_port_range_good():
    assert validate_port_range("20", "100") == (20, 100)


@pytest.mark.parametrize("start, end", [("abc", "80"), ("-5", "10"), ("0", "80"),
                                        ("1", "70000"), ("500", "20")])
def test_port_range_bad(start, end):
    with pytest.raises(ValueError):
        validate_port_range(start, end)


def test_target_ip():
    assert validate_target("127.0.0.1") == ("127.0.0.1", "127.0.0.1")


@pytest.mark.parametrize("target", ["", "not a host!"])
def test_target_bad(target):
    with pytest.raises(ValueError):
        validate_target(target)


def test_choice():
    assert validate_choice(" 2 ", ["1", "2", "3"]) == "2"
    with pytest.raises(ValueError):
        validate_choice("9", ["1", "2", "3"])


def test_yes_no():
    assert validate_yes_no("Y") is True
    assert validate_yes_no("no") is False
    with pytest.raises(ValueError):
        validate_yes_no("maybe")


# ---------- scanner.py ----------

@pytest.mark.parametrize("banner, expected", [
    ("SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13", ("OpenSSH", "6.6.1p1")),
    ("HTTP/1.1 200 OK\r\nServer: Apache/2.4.7 (Ubuntu)\r\n", ("Apache", "2.4.7")),
    ("220 (vsFTPd 2.3.4)", ("vsFTPd", "2.3.4")),
    ("hello", (None, None)),
])
def test_parse_banner(banner, expected):
    assert parse_banner(banner) == expected


def test_get_title():
    assert get_title("<html><title> My Page </title></html>") == "My Page"
    assert get_title("<html>no title</html>") == ""


def test_risky_port_flag():
    assert "plain text" in ScanResult(23).risk
    assert ScanResult(8080).risk == ""


@pytest.fixture
def local_server():
    """ Start a local server that sends a banner. Return its port. """
    server = socket.socket()
    server.bind(("127.0.0.1", 0))    # port 0 = let the OS pick a free port
    server.listen()
    port = server.getsockname()[1]

    def serve():
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            conn.sendall(b"SSH-2.0-OpenSSH_7.4\r\n")
            conn.close()

    threading.Thread(target=serve, daemon=True).start()
    yield port
    server.close()


def test_open_port_found(local_server):
    results = Scanner("127.0.0.1").run(local_server, local_server)
    assert len(results) == 1
    assert results[0].product == "OpenSSH"


def test_closed_port_is_closed():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    free_port = s.getsockname()[1]
    s.close()    # nothing listens on this port now
    assert Scanner("127.0.0.1", timeout=0.5).scan_port(free_port) is False


# ---------- report.py ----------

def test_reports_saved(tmp_path, monkeypatch):
    monkeypatch.setattr(report, "REPORT_DIR", str(tmp_path))
    results = [ScanResult(21, "220 (vsFTPd 2.3.4)")]
    text_path = report.TextReport("127.0.0.1", results).save()
    json_path = report.JSONReport("127.0.0.1", results).save()
    assert "vsFTPd" in open(text_path).read()
    assert json.load(open(json_path))["open_ports"][0]["port"] == 21
    assert len(report.list_reports()) == 2


def test_describe_report_name():
    assert describe("scan_scanme.nmap.org_20261205_114505.txt") == "Dec 05 11:45 AM  scan   scanme.nmap.org"
    assert describe("notes.txt") == "notes.txt"


def test_base_report_needs_render():
    with pytest.raises(NotImplementedError):
        report.Report("127.0.0.1", []).render()


# ---------- db.py ----------

def test_database_history():
    db = ScanDB(":memory:")
    db.save_scan("127.0.0.1", [ScanResult(22, "SSH-2.0-OpenSSH_7.4"), ScanResult(80)])
    assert db.history()["open_ports"].tolist() == [2]
    target, services = db.latest_services()
    assert target == "127.0.0.1"
    assert services == [(22, "OpenSSH", "7.4")]
    db.close()


# ---------- vulns.py ----------

def test_to_cpe():
    assert to_cpe("OpenSSH", "6.6.1p1") == "cpe:2.3:a:openbsd:openssh:6.6.1:p1:*:*:*:*:*:*"
    assert to_cpe("Apache", "2.4.7") == "cpe:2.3:a:apache:http_server:2.4.7:*:*:*:*:*:*:*"
    assert to_cpe("SimpleHTTP", "0.6") is None


def test_parse_nvd():
    data = {"vulnerabilities": [
        {"cve": {"id": "CVE-1", "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}]}}},
        {"cve": {"id": "CVE-2", "metrics": {}}},
    ]}
    assert parse_nvd(data) == [{"cve": "CVE-1", "cvss": 9.8}, {"cve": "CVE-2", "cvss": 0.0}]


def test_rank_order():
    findings = [{"cve": "CVE-A", "service": "x", "cvss": 10.0},
                {"cve": "CVE-B", "service": "x", "cvss": 5.0},
                {"cve": "CVE-C", "service": "x", "cvss": 7.0}]
    ranked = rank(findings, kev={"CVE-B"}, epss={"CVE-A": 0.1, "CVE-C": 0.9})
    # KEV first, then higher EPSS, even with a lower CVSS
    assert ranked["cve"].tolist() == ["CVE-B", "CVE-C", "CVE-A"]
