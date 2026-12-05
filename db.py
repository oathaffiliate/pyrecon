""" Keep a history of every scan in a SQLite database. """

import sqlite3
from datetime import datetime

import pandas as pd

DB_FILE = "pyrecon.db"


class ScanDB:
    """ A SQLite database of scans and the open ports each scan found. """

    def __init__(self, filename=DB_FILE):
        """ Open the database and make the tables if they do not exist. """
        self.conn = sqlite3.connect(filename)
        self.conn.execute("""CREATE TABLE IF NOT EXISTS scans (
                                 id INTEGER PRIMARY KEY,
                                 target TEXT, scanned_at TEXT)""")
        self.conn.execute("""CREATE TABLE IF NOT EXISTS ports (
                                 scan_id INTEGER, port INTEGER,
                                 product TEXT, version TEXT, risk TEXT)""")
        self.conn.commit()

    def close(self):
        self.conn.close()

    def save_scan(self, target, results):
        """ Save one scan and its open ports. Return the new scan id. """
        cur = self.conn.execute("INSERT INTO scans (target, scanned_at) VALUES (?, ?)",
                                (target, datetime.now().isoformat(timespec="seconds")))
        scan_id = cur.lastrowid
        self.conn.executemany(
            "INSERT INTO ports VALUES (?, ?, ?, ?, ?)",
            [(scan_id, r.port, r.product, r.version, r.risk) for r in results])
        self.conn.commit()
        return scan_id

    def history(self):
        """ Return a DataFrame with one row per scan and its open port count. """
        return pd.read_sql_query(
            """SELECT s.id, s.target, s.scanned_at, COUNT(p.port) AS open_ports
               FROM scans s LEFT JOIN ports p ON p.scan_id = s.id
               GROUP BY s.id ORDER BY s.id""", self.conn)

    def port_summary(self):
        """ Return a DataFrame of how often each port was open, most first. """
        df = pd.read_sql_query("SELECT port, risk FROM ports", self.conn)
        if df.empty:
            return df
        summary = df.groupby("port").agg(times_open=("port", "size"),
                                         risk=("risk", "first"))
        return summary.sort_values("times_open", ascending=False).reset_index()

    def latest_services(self):
        """ Return (target, list of (port, product, version)) for the last scan. """
        row = self.conn.execute("SELECT id, target FROM scans ORDER BY id DESC LIMIT 1").fetchone()
        if row is None:
            return None, []
        services = self.conn.execute(
            "SELECT port, product, version FROM ports WHERE scan_id = ? AND product IS NOT NULL",
            (row[0],)).fetchall()
        return row[1], services
