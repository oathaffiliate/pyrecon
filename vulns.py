""" Find known CVEs for a service version and rank them by danger. """

import json
import os
import re
import time

import pandas as pd
import requests

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
CACHE_DIR = os.path.join("data", "cache")
NVD_WAIT = 6.5    # NVD allows 5 requests in 30 seconds without an API key

# Banner name -> (vendor, product) in NVD CPE names
CPE_NAMES = {
    "openssh": ("openbsd", "openssh"),
    "apache": ("apache", "http_server"),
    "vsftpd": ("beasts", "vsftpd"),
    "proftpd": ("proftpd", "proftpd"),
    "nginx": ("f5", "nginx"),
}


def to_cpe(product, version):
    """ Turn a product and version from a banner into an NVD CPE name. """
    names = CPE_NAMES.get((product or "").lower())
    match = re.match(r"(\d+(?:\.\d+)*)(p\d+)?", version or "")
    if not names or not match:
        return None
    number, update = match.group(1), match.group(2) or "*"
    return f"cpe:2.3:a:{names[0]}:{names[1]}:{number}:{update}:*:*:*:*:*:*"


def _cached_get(url, params, cache_name):
    """ Return JSON from the cache file, or download it and save it. """
    path = os.path.join(CACHE_DIR, cache_name)
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            return json.load(f), True
    try:
        response = requests.get(url, params=params, timeout=30)
        response.raise_for_status()
    except requests.RequestException as e:
        raise LookupError(f"Could not reach {url.split('/')[2]}: {e}")
    data = response.json()
    os.makedirs(CACHE_DIR, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f)
    return data, False


def parse_nvd(data):
    """ Turn an NVD response into a list of dicts with cve and cvss. """
    cves = []
    for item in data.get("vulnerabilities", []):
        cve = item["cve"]
        score = 0.0
        metrics = cve.get("metrics", {})
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):    # newest first
            if metrics.get(key):
                score = metrics[key][0]["cvssData"]["baseScore"]
                break
        cves.append({"cve": cve["id"], "cvss": score})
    return cves


def lookup_cves(cpe):
    """ Return the CVEs for one CPE name (see parse_nvd). """
    safe = re.sub(r"[^\w.-]", "_", cpe)
    data, from_cache = _cached_get(NVD_URL, {"cpeName": cpe, "resultsPerPage": 2000},
                                   f"nvd_{safe}.json")
    if not from_cache:
        time.sleep(NVD_WAIT)
    return parse_nvd(data)


def load_kev():
    """ Return the set of CVE ids on the CISA KEV list. """
    data, _ = _cached_get(KEV_URL, None, "kev.json")
    return {v["cveID"] for v in data["vulnerabilities"]}


def get_epss(cve_ids):
    """ Return a dict of CVE id -> EPSS score (0 to 1). """
    scores = {}
    ids = sorted(cve_ids)
    for i in range(0, len(ids), 50):    # the API takes about 50 ids at a time
        batch = ids[i:i + 50]
        data, _ = _cached_get(EPSS_URL, {"cve": ",".join(batch)},
                              f"epss_{batch[0]}_{len(batch)}.json")
        for row in data.get("data", []):
            scores[row["cve"]] = float(row["epss"])    # the API sends numbers as text
    return scores


def rank(findings, kev, epss):
    """ Put CVEs in danger order: KEV first, then EPSS, then CVSS. """
    df = pd.DataFrame(findings, columns=["cve", "service", "cvss"])
    df["kev"] = df["cve"].isin(kev)
    df["epss"] = df["cve"].map(epss).fillna(0.0)
    df = df.drop_duplicates("cve")
    df = df.sort_values(["kev", "epss", "cvss"], ascending=False)
    return df[["cve", "service", "kev", "epss", "cvss"]].reset_index(drop=True)


def find_and_rank(services):
    """ Look up and rank the CVEs for a list of (port, product, version). """
    findings, skipped = [], []
    for port, product, version in services:
        cpe = to_cpe(product, version)
        if cpe is None:
            skipped.append(f"{port}: {product} {version}")
            continue
        print(f"  Looking up {product} {version} (port {port})...")
        for item in lookup_cves(cpe):
            item["service"] = f"{product} {version} ({port})"
            findings.append(item)
    if not findings:
        return rank([], set(), {}), skipped
    kev = load_kev()
    epss = get_epss({f["cve"] for f in findings})
    return rank(findings, kev, epss), skipped
