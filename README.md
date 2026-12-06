# kev-gap

How long after a CVE record is published does CISA add it to the Known Exploited
Vulnerabilities (KEV) catalog? This is the script and data behind the KEV table in
"The Clock Starts Before Day Zero" on [jerrygamblin.com](https://jerrygamblin.com).

I am Jerry Gamblin. This is a personal project and the analysis and views are mine.

## What it finds

KEV catalog version 2026.12.04 (1,814 entries, all matched to a CVE record) against
cvelistV5 at commit `ccaf554` (6 December 2026). Each year covers KEV entries added
from 1 January to 4 December, so the three years are the same window. Percentages are
shares of that year's KEV additions, not of all CVEs.

| KEV additions, 1 Jan to 4 Dec | 2024 | 2025 | 2026 |
|---|---:|---:|---:|
| Entries added | 174 | 228 | 330 |
| Added before the CVE record was published | 5 (2.9%) | 5 (2.2%) | 7 (2.1%) |
| Same day as publication | 33 (19.0%) | 37 (16.2%) | 54 (16.4%) |
| 1 to 7 days after | 36 (20.7%) | 44 (19.3%) | 89 (27.0%) |
| 8 to 30 days after | 17 (9.8%) | 27 (11.8%) | 54 (16.4%) |
| 31 to 365 days after | 43 (24.7%) | 61 (26.8%) | 70 (21.2%) |
| Over a year after | 40 (23.0%) | 54 (23.7%) | 56 (17.0%) |
| Median gap, days | 20.5 | 31 | 10 |

- About one KEV addition in five was made on or before the day the CVE record went
  public: 38 of 174 (21.8%) in 2024, 42 of 228 (18.4%) in 2025, 61 of 330 (18.5%) in
  2026. That share has not grown.
- Additions 1 to 7 days after publication rose to 89 of 330 (27.0%) in 2026.
- The median gap fell from 31 days in 2025 to 10 in 2026. With entries more than a
  year old removed it still falls, from 8 days to 5.5.

The seven 2026 entries with a negative gap were checked by hand. See
[negative_gaps.md](negative_gaps.md).

## Limits

- KEV is a floor on exploitation. Absence from KEV does not mean a vulnerability is
  unexploited.
- `dateAdded` is when CISA added an entry, not when exploitation began.
- KEV dates carry no time zone and CVE record dates are UTC. An entry near midnight UTC
  can move between "before", "same day" and "1 day".
- The gap is measured from the CVE record's `datePublished`. A vendor advisory or fix
  is often public earlier than the record, and the hand check found exactly that.

## Run it

Python 3.9 or later, standard library only.

```bash
git clone https://github.com/CVEProject/cvelistV5
CVELIST=cvelistV5 python3 kev_gap.py
```

That reproduces the table from the KEV snapshot in `data/kev.json`, provided the
cvelistV5 clone still gives the same `datePublished` for those records. To run against
today's catalog, replace the snapshot first:

```bash
curl -sS -o data/kev.json https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
```

The comparison window follows the catalog's release date, so a newer catalog gives a
longer window for all three years.

## Files

| Path | What it is |
|---|---|
| `kev_gap.py` | The script |
| `data/kev.json` | CISA KEV catalog, version 2026.12.04 |
| `data/kev_gap.json` | Counts and medians per year |
| `data/kev_gap_rows.json` | One row per KEV entry: CVE, published date, added date, gap |
| `negative_gaps.md` | Hand check of the seven 2026 negative gaps |

## Sources and license

CVE records are from [CVEProject/cvelistV5](https://github.com/CVEProject/cvelistV5).
The KEV catalog is from [CISA](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).
The code is under the Apache License 2.0.

Data collected and analyzed on 6 December 2026.
