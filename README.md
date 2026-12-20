# ARTEX threat intelligence

[![Refresh ARTEX IOCs](https://github.com/intel-sauron-ai/artex_intel/actions/workflows/refresh.yml/badge.svg)](https://github.com/intel-sauron-ai/artex_intel/actions/workflows/refresh.yml)

[Download the live CSV](https://raw.githubusercontent.com/intel-sauron-ai/artex_intel/main/artex_iocs.csv) · [Review sources](sources.csv) · [Check runs](https://github.com/intel-sauron-ai/artex_intel/actions/workflows/refresh.yml)

This public lookup contains exact values from reporting on ARTEX, related tools and associated campaigns. A match is a lead for investigation. Some entries describe shared infrastructure, legitimate clients or historical addresses. **Do not use the full feed as a blocklist.**

## OpenCTI

Use one public CSV feed with this URL and no authentication.

```text
https://raw.githubusercontent.com/intel-sauron-ai/artex_intel/main/artex_iocs.csv
```

Choose UTF-8, a comma delimiter, double-quote quoting and a header row. In the [CSV mapper](https://docs.opencti.io/latest/administration/csv-mappers/), create conditional representations based on column B (`type`). Use column A (`indicator`) as the value for each matching representation.

| Column B | Map column A to |
| --- | --- |
| `ipv4` | IPv4 address value |
| `ipv6` | IPv6 address value |
| `domain` | Domain name value |
| `md5` | File hash MD5 |
| `sha1` | File hash SHA-1 |
| `sha256` | File hash SHA-256 |
| `user_agent` | User agent value if supported by the mapper |
| `app_id` | Application ID context only. Skip unless a suitable custom mapping exists. |

Use D (`context`) as a description and G (`source_url`) as an external reference where supported. C (`priority`) expresses analyst triage priority. Start with observables, especially for P3. Bare values in A need a separate transformation if you require STIX Indicator patterns. The optional E (`attack`) contains ATT&CK technique IDs. F (`source_id`) links to space-separated IDs in [sources.csv](sources.csv). Multiple IDs can refer to the same report.

[Configure the CSV feed](https://docs.opencti.io/latest/usage/import/csv-feed/), select the mapper, choose an interval, verify the preview and start ingestion. Hourly polling will pick up the next published revision without matching the GitHub schedule exactly. Only the CSV URL is required. This repository never connects to OpenCTI.

## Refresh policy

GitHub Actions runs on a hosted runner at 00:17, 06:17, 12:17 and 18:17 UTC. The actual start can vary with runner availability. A maintainer can also use **Actions → Refresh ARTEX IOCs → Run workflow**.

* The starting snapshot on 20 December 2026 contained 3,536 keys. The job reads 19 [public reports](reports.json) and six structured sources, including ThreatDefence, CISA, Unit 42, Cisco Talos, ReversingLabs and Café Security Research.
* It also looks for ARTEX reports in three publisher repositories and the Microsoft Security, AWS Security, Sophos and NVISO RSS feeds. New blog posts require a recognizable IOC section with typed table entries. This is selective collection. It cannot cover every article or document format.
* The job only requests publisher resources. Indicator values and upstream citations in downloaded data are never followed. Each supported source is parsed independently. Missing inputs and malformed sources generate warnings. Fewer than two working core sources, a type conflict, an invalid lookup or excessive additions stop publication.
* The merge keeps existing evidence and analyst priorities. New values start at P3 for review. Absence from a source does not withdraw an indicator. Review corrections, changes of ownership and outdated observations manually. No changes are pushed to a SIEM or a blocklist.
* H (`reported`) and I (`review_by`) preserve supplied dates, with multiple dates separated by ` | `. A blank date means unknown. J (`snapshot`) is the last publication date of that row in UTC. These dates do not establish first or last activity.
* Each accepted update is a single Git commit. Unchanged CSVs stay untouched. The source register tracks lookup membership, retaining the original context counts separately. `coverage.json` records coverage on changes, failures or recovery, and at least monthly. Check the Actions summary for each individual run.

## Local checks

Use Python 3.10 or later in a virtual environment. The test suite is offline. The refresh command contacts the configured public sources and defaults to a dry run. Add `--write` to update files locally.

```sh
python3 -m pip install --only-binary=:all: --require-hashes -r requirements.txt
python3 -B -m unittest -v
python3 -B refresh.py
```

## Attribution

Selected [Café Security Research indicators](https://research.cafesecurity.com/artex/indicators/) are filtered and normalized under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). [ThreatDefence](https://github.com/ThreatDefence/agentic-attack-detections) data is filtered by the ARTEX tag, normalized and merged under the [included MIT license](ThreatDefence-LICENSE.txt). Other references and their publishers are listed in the source register.
