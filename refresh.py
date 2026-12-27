"""Merge validated publisher evidence into the existing public ARTEX lookup."""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import csv
import datetime as dt
import io
import ipaddress
import json
import os
from pathlib import Path
import re
from urllib.parse import urlsplit

from publishers import (
    DIGESTS, INDEXES, REPORTS, STATIC, SUPPLEMENTS, Feed, Observation, fetch, find_reports, parse, short_id,
)

ROOT = Path(__file__).resolve().parent
FIELDS = "indicator type priority context attack source_id source_url reported review_by snapshot".split()
SOURCES = "id description url lookup_values context_values".split()
HOST = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}")
LENGTH = {v: k for k, v in DIGESTS.items()}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def normalize(kind, raw):
    value = raw.strip().lower().replace("[.]", ".")
    require(value and len(value) <= 512 and value.isascii() and value.isprintable()
            and value[0] not in "=+-@" and not any(c in raw for c in "\r\n\t"), "unsafe value")
    if kind in ("ip", "ipv4", "ipv6"):
        address = ipaddress.ip_address(value)
        actual = "ipv" + str(address.version)
        require(kind in ("ip", actual) and address.is_global and not address.is_multicast
                and not address.is_reserved and "%" not in value, "invalid public IP")
        return actual, str(address)
    if kind in LENGTH:
        require(len(value) == LENGTH[kind] and re.fullmatch("[0-9a-f]+", value), "invalid digest")
    elif kind == "domain":
        value = value.removesuffix(".")
        require(len(value) <= 253 and HOST.fullmatch(value)
                and value.split(".")[-1] not in {"example", "test", "invalid", "localhost", "local", "internal"}
                and not re.search(r"(^|\.)example\.(org|net|com)$", value), "invalid domain")
    elif kind == "app_id":
        require(re.fullmatch(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", value), "invalid app ID")
    elif kind == "user_agent":
        require(len(value) >= 3 and not any(c in value for c in "<>*") and "://" not in value,
                "invalid user agent")
    else:
        raise ValueError("unrecognised type")
    return kind, value


def check_url(url):
    parsed = urlsplit(url)
    require(url.startswith("https://") and len(url) <= 1024 and parsed.hostname
            and HOST.fullmatch(parsed.hostname) and parsed.netloc == parsed.hostname
            and not re.search(r'[\s<>"\\\x00-\x1f]', url), "invalid HTTPS citation")


def dates(value):
    if not value:
        return set()
    parts = value.split(" | ")
    require(all(str(dt.date.fromisoformat(d)) == d for d in parts), "invalid date")
    return set(parts)


def read_table(path, fields):
    with path.open(encoding="utf-8-sig", newline="") as fh:
        reader = csv.DictReader(fh, strict=True)
        require(reader.fieldnames == fields, "changed header in " + path.name)
        items = list(reader)
    require(items and all(None not in r and None not in r.values() for r in items), "empty or ragged CSV")
    result = {r[fields[0]]: r for r in items}
    require(len(result) == len(items), "duplicate lookup key in " + path.name)
    return result


def encode(items, fields):
    buf = io.StringIO(newline="")
    writer = csv.DictWriter(buf, fieldnames=fields, lineterminator="\n")
    writer.writeheader()
    writer.writerows(items)
    return buf.getvalue().encode()


def validate(rows, sources):
    counts = Counter()
    for sid, src in sources.items():
        require(re.fullmatch("[A-Z0-9_]+", sid) and src["id"] == sid, "invalid source ID")
        check_url(src["url"])
    for value, row in rows.items():
        kind = row["type"]
        require(normalize(kind, value) == (kind, value) and row["indicator"] == value, "non-canonical key")
        require(row["priority"] in ("P1", "P2", "P3") and row["context"], "bad priority or context")
        ids = row["source_id"].split()
        require(ids and len(ids) == len(set(ids)) and all(k in sources for k in ids)
                and sources[ids[0]]["url"] == row["source_url"], "unresolved source")
        counts.update(ids)
        dates(row["reported"])
        dates(row["review_by"])
        require(len(dates(row["snapshot"])) == 1, "missing snapshot")
    require(all(int(src["lookup_values"]) == counts[sid] for sid, src in sources.items()),
            "inconsistent source counts")


def collect(sources, download=fetch, *, diagnostics=None):
    feeds = {url: Feed(k, url, k, sources[k]["url"]) for k, url in {**STATIC, **REPORTS}.items()}
    feeds.update({f.url: f for f in SUPPLEMENTS})
    errors, evidence, counts = {}, [], {}
    diagnostics = diagnostics if diagnostics is not None else {}
    diagnostics.update(indexes={}, inputs={})

    def failed(key, exc):
        # No untrusted publisher text in workflow commands or summaries.
        errors[key] = type(exc).__name__ + (" " + str(exc.code) if hasattr(exc, "code") else "")
        print(f"::warning::{key} skipped ({errors[key]}). Existing evidence retained.")

    with ThreadPoolExecutor(max_workers=5) as pool:
        pending = {k: pool.submit(find_reports, k, download) for k in INDEXES}
        for key, future in pending.items():
            try:
                found, fallback = future.result()
                diagnostics["indexes"][key] = "archive" if fallback else "ok"
                if fallback:
                    print(f"::notice::{key} API index unavailable. Used publisher archive filenames.")
                require(len(found) <= 40, "unexpected discovery volume")
                for feed in found:
                    feeds.setdefault(feed.url, feed)
            except Exception as exc:
                diagnostics["indexes"][key] = "failed"
                failed("index_" + key, exc)
        pending = {f: pool.submit(download, f.url) for f in feeds.values()}
        for feed, future in pending.items():
            diagnostics["inputs"][feed.key] = feed.citation
            stage = "download"
            try:
                found = set()
                data = future.result()
                stage = "parse or validate"
                for item in parse(feed, data):
                    kind, value = normalize(item.kind, item.value)
                    if item.citation:
                        check_url(item.citation)
                    dates(item.reported)
                    dates(item.review)
                    found.add(Observation(kind, value, item.citation, item.reported, item.review))
                stage = "no recognized indicator rows"
                require(found or feed.parser in ("SOP", "blog"), "missing IOC records")
                stage = "volume check"
                require(len(found) <= 20000, "excessive feed size")
                counts[feed.key] = len(found)
                evidence.extend((feed, obs) for obs in sorted(found, key=lambda x: (x.value, x.citation, x.reported, x.review)))
                print(f"{feed.key}: {len(found)} exact observations")
            except Exception as exc:
                failed(feed.key, exc)
                errors[feed.key] += " during " + stage
    require(len(set(counts) & set(STATIC)) >= 2, "fewer than two core feeds succeeded, refusing publication")
    return evidence, errors, counts


def merge(rows, sources, evidence, today):
    secondary = {r["url"]: sid for sid, r in sources.items() if sid.startswith("TD") and sid != "TD"}
    primary = {r["url"]: sid for sid, r in sources.items() if not sid.startswith("TD")}
    before = len(rows)
    changed = set()
    for feed, obs in evidence:
        url = obs.citation or feed.citation
        if obs.citation:
            sid = secondary.setdefault(url, short_id("TD", url))
            label = "Via ThreatDefence | ARTEX-tagged report"
        else:
            sid = primary.setdefault(url, feed.key)
            label = feed.description or feed.key.split("_")[0] + " | ARTEX report"
            if feed.published:
                label += " (" + feed.published + ")"
        src = sources.setdefault(sid, dict(id=sid, description=label, url=url, lookup_values="0", context_values="0"))
        require(src["url"] == url, "source ID collision")
        value = obs.value
        if value not in rows:
            if obs.review and min(dates(obs.review)) < today:
                continue
            rows[value] = dict(indicator=value, type=obs.kind, priority="P3",
                               context=feed.context or "Reported ARTEX-related lead. Verify role and date before use.",
                               attack="", source_id="", source_url=url, reported=feed.published, review_by="", snapshot=today)
        row = rows[value]
        require(row["type"] == obs.kind, "indicator type conflict")
        ids = row["source_id"].split()
        if sid not in ids:
            ids.append(sid)
            row["source_id"] = " ".join(ids)
            changed.add(value)
        for col, extra in [("reported", obs.reported), ("review_by", obs.review)]:
            merged = " | ".join(sorted(dates(row[col]) | dates(extra)))
            if merged != row[col]:
                row[col] = merged
                changed.add(value)
        if value in changed:
            row["snapshot"] = today
    added = len(rows) - before
    require(added <= max(100, before // 10), "unusually large addition, review upstream data")
    counts = Counter(s for r in rows.values() for s in r["source_id"].split())
    for sid, src in sources.items():
        src["lookup_values"] = str(counts[sid])
    validate(rows, sources)
    return added, len(changed) - added


def main(root, write, download=fetch, today=None):
    today = today or dt.datetime.now(dt.timezone.utc).date().isoformat()
    rows = read_table(root / "artex_iocs.csv", FIELDS)
    sources = read_table(root / "sources.csv", SOURCES)
    validate(rows, sources)
    diagnostics = {}
    evidence, errors, counts = collect(sources, download, diagnostics=diagnostics)
    original = set(rows)
    added, updated = merge(rows, sources, evidence, today)
    ordered = sorted(rows.values(), key=lambda r: (r["priority"], r["type"], r["indicator"]))
    expired = sum(any(d < today for d in dates(row["review_by"])) for row in ordered)
    additions = Counter(sid for key, row in rows.items() if key not in original
                        for sid in row["source_id"].split())
    summary = (f"ARTEX | {today} UTC | {len(rows)} unique | {added} added | {updated} enriched | "
               f"{expired} overdue for review | {len(counts)} inputs read | {len(errors)} failures")
    print(summary)
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
            print(summary, file=fh)
            print("\n| Source | Exact observations | New keys cited |\n|---|---:|---:|", file=fh)
            for key, total in sorted(counts.items()):
                print(f"| {key} | {total} | {additions[key]} |", file=fh)
            if not added and not updated:
                print("\nNo new exact indicators or citations. The lookup is unchanged.", file=fh)
            for key, reason in sorted(errors.items()):
                print(f"\n- Skipped {key} ({reason})", file=fh)
    if not write:
        return
    outputs = {"artex_iocs.csv": encode(ordered, FIELDS), "sources.csv": encode(sources.values(), SOURCES)}
    # Record every completed check separately from the dates of actual IOC changes.
    now = dt.datetime.now(dt.timezone.utc)
    status = dict(checked_utc=today, checked_at_utc=now.isoformat(timespec="seconds"),
                  collection_status="partial" if errors else "complete",
                  run_id=os.environ.get("GITHUB_RUN_ID"), unique=len(rows), overdue=expired,
                  priorities=dict(Counter(r["priority"] for r in ordered)),
                  added=added, enriched=updated, last_row_update=max(r["snapshot"] for r in ordered),
                  new_keys_by_source=dict(additions), observations=counts, failed=errors, **diagnostics)
    outputs["coverage.json"] = (json.dumps(status, indent=2, sort_keys=True) + "\n").encode()
    for name, data in outputs.items():
        path = root / name
        if not path.exists() or path.read_bytes() != data:
            temp = root / (name + ".tmp")
            temp.write_bytes(data)
            temp.replace(path)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="Save validated lookup, citations and coverage")
    main(ROOT, parser.parse_args().write)
