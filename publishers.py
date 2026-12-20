"""Bounded passive downloads and source-specific parsing of public ARTEX reporting."""

import csv
import hashlib
import io
import json
import re
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

from bs4 import BeautifulSoup
from pypdf import PdfReader

REPORTS = json.loads(Path(__file__).with_name("reports.json").read_text())
RAW = "https://raw.githubusercontent.com/"
STATIC = {
    "RL": "https://3375217.fs1.hubspotusercontent-na1.net/hubfs/3375217/ReveringLabs_IOCs_artex.csv",
    "TAL": RAW + "Cisco-Talos/IOCs/main/2026/11/artex-and-beyond.txt",
    "SIG": RAW + "cisagov/Detection_Rules/develop/Sigma_Rules/2026/ARTEX/CISA_SIGMA_261455_r1v1_ARTEX_TLP_CLEAR",
    "TD": RAW + "ThreatDefence/agentic-attack-detections/main/iocs/indicators.csv",
    "PAN": RAW + "PaloAltoNetworks/Unit42-timely-threat-intel/main/2026-10-30-activity-using-ARTEX-agentic-AI.txt",
    "S9": "https://research.cafesecurity.com/artex/indicators/indicators.csv",
}
REPOS = {
    "PAN": ("PaloAltoNetworks/Unit42-timely-threat-intel", "main"),
    "TAL": ("Cisco-Talos/IOCs", "main"),
    "SIG": ("cisagov/Detection_Rules", "develop"),
}
BLOGS = {
    "MS": "https://www.microsoft.com/en-us/security/blog/",
    "AWS": "https://aws.amazon.com/blogs/security/",
    "SOP": "https://www.sophos.com/en-us/blog/",
    "NVISO": "https://blog.nviso.eu/",
}
INDEXES = {key: f"https://api.github.com/repos/{repo}/git/trees/{ref}?recursive=1"
           for key, (repo, ref) in REPOS.items()}
INDEXES.update({key: base + ("feed" if key == "SOP" else "feed/") for key, base in BLOGS.items()})


@dataclass(frozen=True)
class Feed:
    key: str
    url: str
    parser: str
    citation: str


@dataclass(frozen=True)
class Observation:
    kind: str
    value: str
    citation: str = ""
    reported: str = ""
    review: str = ""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise ValueError("redirect requires publisher review")


def fetch(url):
    # Only fixed publisher URLs and validated paths from their own indexes reach here.
    opener = urllib.request.build_opener(NoRedirect())
    request = urllib.request.Request(url, headers={"User-Agent": "ARTEX-Intel/1.0 (+https://github.com/intel-sauron-ai/artex_intel)"})
    limit = 8 * 1024 * 1024
    for attempt in range(3):
        try:
            with opener.open(request, timeout=25) as response:
                data = response.read(limit + 1)
                if response.status != 200 or not 100 <= len(data) <= limit:
                    raise ValueError("unexpected status or response length")
                return data
        except (OSError, urllib.error.URLError) as exc:
            if attempt == 2 or (isinstance(exc, urllib.error.HTTPError)
                                and exc.code < 500 and exc.code != 429):
                raise
            time.sleep(2 ** attempt)


def short_id(prefix, url):
    return prefix + "_" + hashlib.sha256(url.encode()).hexdigest()[:12].upper()


def discover(key, data):
    """Never use a feed's arbitrary download URL, HTML link or IOC as a destination."""
    if key in REPOS:
        repo, ref = REPOS[key]
        tree = json.loads(data)
        if tree.get("truncated") or not tree["tree"]:
            raise ValueError("incomplete Git tree")
        for item in tree["tree"]:
            path = item["path"]
            if (item["type"] != "blob" or "artex" not in path.lower()
                    or not re.fullmatch(r"[\w./-]{1,240}", path, re.ASCII)
                    or any(p in ("", ".", "..") for p in path.split("/"))):
                continue
            if key == "SIG":
                if not (path.startswith("Sigma_Rules/") and "TLP_CLEAR" in path):
                    continue
            elif not path.lower().endswith(".txt"):
                continue
            url = f"{RAW}{repo}/{ref}/{path}"
            citation = f"https://github.com/{repo}/blob/{ref}/{path}"
            yield Feed(short_id(key, citation), url, key, citation)
    else:
        if b"<!DOCTYPE" in data.upper() or b"<!ENTITY" in data.upper():
            raise ValueError("unexpected XML declarations")
        items = ET.fromstring(data).findall("./channel/item")
        if not items:
            raise ValueError("no RSS items")
        for item in items[:50]:
            url = (item.findtext("link") or "").strip()
            if (re.fullmatch(re.escape(BLOGS[key]) + r"[a-zA-Z0-9/_-]{1,220}", url)
                    and re.search(r"\bartex\b", url + " " + (item.findtext("title") or ""), re.I)):
                yield Feed(short_id(key, url), url, "blog", url)


def records(text, fields):
    reader = csv.DictReader(io.StringIO(text, newline=""), strict=True)
    if not fields.issubset(reader.fieldnames or ()) or len(set(reader.fieldnames)) != len(reader.fieldnames):
        raise ValueError("unexpected CSV header")
    for row in reader:
        if None in row or None in row.values():
            raise ValueError("ragged CSV record")
        yield row


def machine(key, text):
    if key == "TD":
        for row in records(text, {"type", "value", "source_url", "framework", "reported", "review_by"}):
            if "artex" not in row["framework"].lower().split():
                continue
            kind = row["type"].lower()
            if kind not in {"ipv4", "ipv6", "sha256", "sha1", "md5", "domain", "user_agent"}:
                continue
            if kind in ("ipv4", "ipv6") and "/" in row["value"]:
                continue  # Ranges belong to the separate contextual lookup.
            if not row["source_url"]:
                raise ValueError("missing upstream citation")
            yield Observation(kind, row["value"], row["source_url"], row["reported"], row["review_by"])
    elif key == "RL":
        for row in records(text, {"ip", "source"}):
            yield Observation("ip", row["ip"])
    elif key == "S9":
        for row in records(text, {"type", "indicator"}):
            kind = {"web_user_agent": "user_agent", "favicon_sha256": "sha256"}.get(row["type"])
            if kind:
                yield Observation(kind, row["indicator"])
    elif key == "SIG":
        if not re.search(r"(?im)^tlp:\s*CLEAR\s*$", text) or "artex" not in text.lower():
            raise ValueError("unexpected rule or marking")
        groups = {"sha256": "sha256", "md5": "md5", "sha1": "sha1", "domains": "domain", "ips": "ip"}
        kind = None
        for line in text.splitlines():
            if line.startswith("    ") and not line.startswith("     "):
                kind = groups.get(line.strip().removeprefix("keywords_").rstrip(":"))
            elif kind and (match := re.fullmatch(r"        - ['\"]([^'\"]+)['\"]\s*", line)):
                yield Observation(kind, match[1])
    elif key == "TAL":
        if not re.search(r"(?im)^ARTEX IPs:\s*$", text):
            raise ValueError("missing ARTEX IP heading")
        block = re.split(r"(?im)^ARTEX IPs:\s*$", text, maxsplit=1)[1]
        for line in block.splitlines():
            if line.strip().endswith(":"):
                break
            if line.strip():
                yield Observation("ip", line.strip())
    elif key == "PAN":
        if "INDICATORS:" not in text or "artex" not in text.lower():
            raise ValueError("missing Unit 42 indicators section")
        kind = None
        for line in text.split("INDICATORS:", 1)[1].splitlines():
            line = line.strip()
            if line.endswith(":"):
                kind = None
                if re.match(r"(?i)(?:artex[- ]related )?user[- ]agent", line):
                    kind = "user_agent"
                elif line.lower().startswith("ip addresses"):
                    kind = "ip"
                elif line.lower().startswith("sha256"):
                    kind = "sha256"
            elif kind and line:
                value = line.removeprefix("- ")
                yield Observation(kind, value if kind == "user_agent" else value.split()[0])


# Only read exact entries in known IOC sections. Never scrape every IP in the page.
SECTIONS = {
    "PSA": "IP Addresses", "FBI": "IP Addresses", "S3": "IOC Value",
    "S6": "Indicators of Compromise", "S7": "First / last seen (UTC)",
    "S10": "Indicators of compromise", "CTU": "Countermeasures and indicators",
    "CS": "Table 1. IOCs", "VP": "Indicators of Compromise (IOCs)",
    "CW": "Indicators of compromise (IOC)", "FIN": "Last seen",
    "AWS": "Appendix", "IIS": "December 15 Update: Indicators of compromise (IOCs)",
    "AHN": "IoC", "WIZ": "Indicators of Compromise", "INF": "Appendix A: Indicators of Compromise",
    "S4": "Observed (2026)", "ZGLOBAL": "Network indicators", "SOP": "Threat hunting indicators",
}
DIGESTS = {32: "md5", 40: "sha1", 64: "sha256"}


def report(key, text):
    lines = [s.strip() for s in text.splitlines() if s.strip()]
    positions = [n for n, line in enumerate(lines) if line == SECTIONS[key]]
    if not positions:
        raise ValueError("missing IOC table heading")
    lines = lines[positions[-1] + 1:]
    for i, line in enumerate(lines):
        if line in ("Advanced hunting", "Network and Behavioral Indicators", "MITRE ATT&CK",
                    "Additional resources", "References", "Related articles", "About the Author(s)", "Timeline (UTC)", "Tags"):
            break
        before = lines[i-1].lower() if i else ""
        after = lines[i+1].lower() if i+1 < len(lines) else ""
        if key == "FBI" and line == "Domains":
            break
        if key in ("FBI", "WIZ", "ZGLOBAL"):
            line = line.split()[0].split(":")[0] if key != "WIZ" or before == "ip address" else line
        value = line.replace("[.]", ".")
        if key not in ("SOP", "INF") and re.fullmatch(r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}", value):
            if key != "S7" or lines[i+1:i+3] == ["Copy", "ipv4"]:
                yield Observation("ipv4", value)
        elif key in {"S6", "CTU", "VP", "IIS", "AHN", "INF"} and len(value) in DIGESTS and re.fullmatch(r"[A-Fa-f0-9]+", value):
            yield Observation(DIGESTS[len(value)], value)
        elif ((key in {"S6", "IIS", "VP"} and "[.]" in line)
              or (key == "S10" and after in ("domain", "email domain"))):
            if re.fullmatch(r"[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", value):
                yield Observation("domain", value)
        elif ((key in ("CW", "AWS", "S10") and after == "user agent")
              or (key in ("WIZ", "INF") and before.startswith("user agent"))):
            yield Observation("user_agent", value)


def blog_tables(doc):
    # For newly discovered posts require an explicit IOC heading and typed table rows.
    kinds = {"ip": "ip", "ipv4": "ipv4", "ipv6": "ipv6", "ip address": "ip", "domain": "domain",
             "sha256": "sha256", "sha-256": "sha256", "md5": "md5", "sha1": "sha1", "user agent": "user_agent"}
    for table in doc.find_all("table"):
        heading = table.find_previous(["h2", "h3", "h4"])
        if not heading or not re.search(r"indicators of compromise|\biocs?\b", heading.get_text(" ", strip=True), re.I):
            continue
        rows = [[cell.get_text(" ", strip=True).lower() for cell in tr.find_all(["td", "th"])]
                for tr in table.find_all("tr")]
        if not rows or "type" not in rows[0] or "indicator" not in rows[0]:
            continue
        col, val = rows[0].index("type"), rows[0].index("indicator")
        for row in rows[1:]:
            if len(row) == len(rows[0]) and row[col] in kinds:
                yield Observation(kinds[row[col]], row[val])


def parse(feed, data):
    key = feed.parser
    if key in STATIC:
        yield from machine(key, data.decode("utf-8-sig"))
    elif key == "FBI":
        if not data.startswith(b"%PDF"):
            raise ValueError("expected FBI PDF")
        pdf = PdfReader(io.BytesIO(data))
        yield from report(key, "\n".join(page.extract_text() or "" for page in pdf.pages))
    else:
        doc = BeautifulSoup(data, "html.parser")
        body = doc.find("main") or doc.find("article") or doc
        if key == "blog":
            yield from blog_tables(body)
        else:
            yield from report(key, body.get_text("\n", strip=True))
