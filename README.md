# ARTEX threat intelligence

[![Refresh ARTEX IOCs](https://github.com/intel-sauron-ai/artex_intel/actions/workflows/refresh.yml/badge.svg)](https://github.com/intel-sauron-ai/artex_intel/actions/workflows/refresh.yml)

[Download the live CSV](https://raw.githubusercontent.com/intel-sauron-ai/artex_intel/main/artex_iocs.csv) · [Review sources](sources.csv) · [Check runs](https://github.com/intel-sauron-ai/artex_intel/actions/workflows/refresh.yml) · [Latest collection results](coverage.json)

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

The [collection report](coverage.json) records each published check in UTC. Look at `checked_at_utc` for when the job finished collecting, `last_row_update` for the date of the most recent change to the lookup and `added` and `enriched` for changes in that run. A successful job with `collection_status` set to `partial` has skipped one or more inputs. See `failed` and the Actions summary for details.

* The 20 December 2026 baseline contained 3,536 keys. The job reads 19 [original public reports](reports.json), six structured sources and nine additional reports and datasets from VulnCheck, Previdian, Reco, eSentire, Darktrace, WorkOS and Wiz.
* The collector also discovers reports in the Unit 42, Talos and CISA repositories. If a GitHub index is unavailable, it reads the filenames in the publisher's public archive without extracting its contents. Unit 42 reports can contain both plain lists and typed sections.
* It checks seven RSS feeds for new ARTEX reporting from Microsoft Security, AWS Security, Sophos, NVISO, Reco, Darktrace and Previdian. Only supported IOC sections and exact values are imported. An article with no recognized indicators may contribute zero rows. Multiple publications can describe the same evidence.
* Mixed-framework datasets require explicit ARTEX references. The VulnCheck parser skips entries marked as shared egress or Tor exits. The WorkOS bulletin describes a research incident. Only the exact client strings from its table are used.
* The job only requests publisher resources. Indicator values and upstream citations in downloaded data are never followed. Each supported source is parsed independently. Missing inputs and malformed sources generate warnings. Fewer than two working core sources, a type conflict, an invalid lookup or excessive additions stop publication.
* The merge keeps existing evidence and analyst priorities. New values start at P3 for review. Absence from a source does not withdraw an indicator. Review corrections, changes of ownership and outdated observations manually. No changes are pushed to a SIEM or a blocklist.
* H (`reported`) and I (`review_by`) preserve supplied dates, with multiple dates separated by ` | `. A blank date means unknown. J (`snapshot`) is the last publication date of that row in UTC. These dates do not establish first or last activity.
* The workflow publishes the coverage report on every successful check alongside any changes to the lookup and source register. Unchanged CSV rows retain their previous dates. The register tracks lookup membership and preserves the original context counts.

## Local checks

Use Python 3.10 or later in a virtual environment. The test suite is offline. The refresh command contacts the configured public sources and defaults to a dry run. Add `--write` to update files locally.

```sh
python3 -m pip install --only-binary=:all: --require-hashes -r requirements.txt
python3 -B -m unittest -v
python3 -B refresh.py
```

## Attribution

Selected [Café Security Research indicators](https://research.cafesecurity.com/artex/indicators/) are filtered and normalized under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). [ThreatDefence](https://github.com/ThreatDefence/agentic-attack-detections) data is filtered by the ARTEX tag, normalized and merged under the [included MIT license](ThreatDefence-LICENSE.txt). Other references and their publishers are listed in the source register.
