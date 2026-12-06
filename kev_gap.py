"""Days from CVE publication to KEV addition, 2024 to 2026.

Usage:
    CVELIST=/path/to/cvelistV5 python3 kev_gap.py

Inputs: a clone of https://github.com/CVEProject/cvelistV5 (path in the CVELIST
environment variable) and data/kev.json, the CISA KEV catalog. Writes
data/kev_gap.json and data/kev_gap_rows.json and prints the tables.

Gap = KEV dateAdded minus the UTC date of the CVE record's datePublished, in whole
days. Zero means added the same day the record was published; negative means CISA
added it before the record's publication date. KEV dates carry no time zone, so a
gap can be off by one day near midnight UTC.

Two views, each chosen so the years are compared on the same footing:

A. By KEV addition year: every KEV entry added 1 Jan to the catalog's release
   month-day of each year, split by gap. Each entry's gap is fixed, so no year is
   cut short.
B. By publication year: CVEs published 1 Jan to (that date minus 30 days) of each
   year, counted if added to KEV within 30 days of publication, so every CVE in
   every year had the same 30 days to be added.
"""
import json
import os
import statistics
import sys
from datetime import date, datetime, timedelta
from pathlib import Path

HERE = Path(__file__).resolve().parent
CVELIST = Path(os.environ.get("CVELIST", "cvelistV5"))
YEARS = (2024, 2025, 2026)


def record_path(cve_id):
    _, year, num = cve_id.split("-")
    bucket = num[:-3] + "xxx" if len(num) > 3 else "0xxx"
    return CVELIST / "cves" / year / bucket / f"{cve_id}.json"


def main():
    if not (CVELIST / "cves").is_dir():
        sys.exit(f"No cvelistV5 clone at {CVELIST}. Set CVELIST to its path.")
    kev = json.load(open(HERE / "data/kev.json"))
    cutoff = date.fromisoformat(kev["dateReleased"][:10])
    rows, missing = [], []
    for v in kev["vulnerabilities"]:
        p = record_path(v["cveID"])
        if not p.exists():
            missing.append(v["cveID"])
            continue
        meta = json.load(open(p))["cveMetadata"]
        pub = meta.get("datePublished")
        if not pub:
            missing.append(v["cveID"])
            continue
        pub_d = datetime.fromisoformat(pub.replace("Z", "+00:00")).date()
        added = date.fromisoformat(v["dateAdded"])
        rows.append({"cve": v["cveID"], "published": pub_d.isoformat(),
                     "added": added.isoformat(), "gap": (added - pub_d).days})

    def bucket(g):
        if g < 0:
            return "before publication"
        if g == 0:
            return "same day"
        if g <= 7:
            return "1 to 7 days"
        if g <= 30:
            return "8 to 30 days"
        if g <= 365:
            return "31 to 365 days"
        return "over a year"

    order = ["before publication", "same day", "1 to 7 days", "8 to 30 days",
             "31 to 365 days", "over a year"]
    out = {"kev_catalog": kev["catalogVersion"], "kev_count": kev["count"],
           "cutoff": cutoff.isoformat(), "matched": len(rows),
           "missing": missing, "by_added_year": {}, "by_published_year": {}}

    print(f"KEV {kev['catalogVersion']}, {kev['count']} entries, "
          f"{len(rows)} matched to cvelistV5, {len(missing)} missing")

    print(f"\nA. KEV entries added 1 Jan to {cutoff:%d %b} of each year, by gap")
    for y in YEARS:
        end = cutoff.replace(year=y)
        sel = [r for r in rows if date(y, 1, 1) <= date.fromisoformat(r["added"]) <= end]
        counts = {k: sum(bucket(r["gap"]) == k for r in sel) for k in order}
        gaps = sorted(r["gap"] for r in sel)
        med = statistics.median(gaps) if gaps else None
        within7 = sum(0 <= g <= 7 for g in gaps)
        out["by_added_year"][y] = {"n": len(sel), "median_gap": med,
                                   "counts": counts, "within_7_incl_same_day": within7}
        print(f"  {y}: n={len(sel)} median={med} " +
              ", ".join(f"{k}={v} ({v / len(sel):.1%})" for k, v in counts.items()))

    pub_end = cutoff - timedelta(days=30)
    print(f"\nB. CVEs published 1 Jan to {pub_end:%d %b}, added to KEV within 30 days")
    for y in YEARS:
        end = pub_end.replace(year=y)
        sel = [r for r in rows if date(y, 1, 1) <= date.fromisoformat(r["published"]) <= end
               and r["gap"] <= 30]
        counts = {k: sum(bucket(r["gap"]) == k for r in sel) for k in order[:4]}
        out["by_published_year"][y] = {"window_end": end.isoformat(), "n": len(sel),
                                       "counts": counts}
        print(f"  {y}: n={len(sel)} " + ", ".join(f"{k}={v}" for k, v in counts.items()))

    print("\nExamples, 2026 additions with negative gaps:")
    for r in sorted(rows, key=lambda r: r["gap"]):
        if r["gap"] < 0 and r["added"] >= "2026-01-01":
            print("  ", r)
    json.dump(out, open(HERE / "data/kev_gap.json", "w"), indent=1)
    json.dump(rows, open(HERE / "data/kev_gap_rows.json", "w"), indent=0)


if __name__ == "__main__":
    sys.exit(main())
