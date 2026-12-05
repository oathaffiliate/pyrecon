""" Scan TCP ports, grab banners, and find the software on each open port. """

import re
import socket
from concurrent.futures import ThreadPoolExecutor
from html.parser import HTMLParser

# Ports that are risky when open
RISKY_PORTS = {
    21: "FTP - sends passwords in plain text",
    23: "Telnet - sends passwords in plain text",
    25: "SMTP - can be an open mail relay",
    139: "NetBIOS - leaks host and share names",
    445: "SMB - a common ransomware target",
    3389: "RDP - a common brute-force target",
}

# Regexes for product and version. The first match wins.
BANNER_PATTERNS = [
    re.compile(r"SSH-[\d.]+-(?P<product>OpenSSH)_(?P<version>[\w.]+)"),
    re.compile(r"Server:\s*(?P<product>[A-Za-z][\w-]*)/(?P<version>[\d.]+)"),
    re.compile(r"220[ -].*?(?P<product>vsFTPd|ProFTPD)\s+(?P<version>[\d.]+\w*)", re.I),
    re.compile(r"(?P<product>[A-Za-z][\w-]+)[/ _]v?(?P<version>\d+(?:\.\d+)+\w*)"),
]


def parse_banner(banner):
    """ Find the product and version in a banner. """
    for pattern in BANNER_PATTERNS:
        match = pattern.search(banner)
        if match and match.group("product").upper() != "HTTP":
            return match.group("product"), match.group("version")
    return None, None


class TitleParser(HTMLParser):
    """ Scrape the <title> text from an HTML page. """

    def __init__(self):
        super().__init__()
        self.title = ""
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        if tag == "title":
            self._in_title = True

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_title:
            self.title += data.strip()


def get_title(html):
    """ Return the <title> text of an HTML page, or "" if it has none. """
    parser = TitleParser()
    parser.feed(html)
    return parser.title


class ScanResult:
    """ One open port and what the scan found on it. """

    def __init__(self, port, banner="", title=""):
        self.port = port
        self.banner = banner.splitlines()[0] if banner else ""
        self.product, self.version = parse_banner(banner)
        self.title = title
        self.risk = RISKY_PORTS.get(port, "")

    def to_dict(self):
        """ Return the result as a dict, for JSON reports and the database. """
        return {"port": self.port, "banner": self.banner,
                "product": self.product, "version": self.version,
                "title": self.title, "risk": self.risk}

    def __str__(self):
        line = f"Port {self.port:<6} OPEN  {self.banner or '(no banner)'}"
        if self.product:
            line += f"  -> {self.product} {self.version}"
        if self.title:
            line += f'  title: "{self.title}"'
        if self.risk:
            line += f"  [!] {self.risk}"
        return line


class Scanner:
    """ A TCP connect scanner for one target. """

    def __init__(self, target, timeout=1.0, hostname=None):
        self.target = target
        self.timeout = timeout
        self.hostname = hostname or target

    def scan_port(self, port):
        """ Return True if the port accepts a TCP connection. """
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(self.timeout)
            return s.connect_ex((self.target, port)) == 0    # 0 means the connection worked

    def _talk(self, port, message=None):
        """ Connect, send an optional message, and return the reply text. """
        try:
            with socket.create_connection((self.target, port), timeout=self.timeout) as s:
                if message:
                    s.sendall(message)
                return s.recv(4096).decode(errors="ignore")
        except OSError:    # socket.timeout is a kind of OSError
            return ""

    def grab_banner(self, port):
        """ Return the text a service sends, or "" if it sends nothing. """
        banner = self._talk(port)
        if not banner:
            banner = self._talk(port, f"HEAD / HTTP/1.0\r\nHost: {self.hostname}\r\n\r\n".encode())
        return banner.strip()

    def grab_title(self, port):
        """ Request the home page and return its <title>, or "". """
        page = self._talk(port, f"GET / HTTP/1.0\r\nHost: {self.hostname}\r\n\r\n".encode())
        return get_title(page)

    def run(self, start, end):
        """ Scan ports start to end and return a list of ScanResult. """
        ports = range(start, end + 1)
        with ThreadPoolExecutor(max_workers=100) as pool:
            open_flags = list(pool.map(self.scan_port, ports))
        open_ports = [port for port, is_open in zip(ports, open_flags) if is_open]

        results = []
        for port in open_ports:
            banner = self.grab_banner(port)
            title = self.grab_title(port) if banner.startswith("HTTP/") else ""
            results.append(ScanResult(port, banner, title))
        return results
