# The seven 2026 KEV entries added before their CVE record was published

Checked by hand on 6 December 2026. Record dates are from cvelistV5 at `ccaf554`, KEV
dates from catalog 2026.12.04, and vendor dates from the page or feed named in the last
column, fetched the same day.

| CVE | Product | Vendor advisory or fix public | KEV added | Record published (UTC) | Vendor date source |
|---|---|---|---|---|---|
| CVE-2026-60004 | Gitea | 27 Jul (1.27.1 release) | 25 Aug | 26 Aug 19:45 (CNA: MITRE) | blog.gitea.com/release-of-1.27.1, `datetime` attribute |
| CVE-2026-85706 | GitLab CE/EE | 10 Sep (19.3.2 patch release) | 11 Sep | 12 Sep 02:46 | docs.gitlab.com patch release page |
| CVE-2026-87886 | Acronis Backup plugins | 17 Sep 13:30 UTC (advisory SEC-10986) | 16 Sep | 17 Sep 22:57 | security-advisory.acronis.com/feed, `<updated>` field |
| CVE-2026-118527 | Ivanti Connect Secure | Not established | 30 Oct | 3 Nov 14:53 | See below |
| CVE-2026-132165 | Drupal core | 18 Nov 17:43 UTC (SA-CORE-2026-017) | 24 Nov | 26 Nov 00:44 | drupal.org/security/rss.xml, `pubDate` |
| CVE-2026-120705 | GeoServer | 23 Nov (advisory post); fixes in the October releases | 27 Nov | 30 Nov 17:39 | geoserver.org post of 23 Nov |
| CVE-2026-129243 | GeoServer | Same as above | 27 Nov | 30 Nov 17:39 | Same |

## What they are

In all seven, the CVE ID was reserved before CISA added the entry. In at least five,
the vendor's advisory or fixed release was public before the KEV addition, and the CVE
record was the last of the three to appear.

- **Gitea, Drupal, GeoServer (two CVEs): the record lagged the vendor.** Gitea's fix was
  out 30 days before the record. Drupal's advisory was out 7 days before. GeoServer's
  advisory post went up 7 days before the records, and it thanks users "for waiting
  patiently as CVE numbers are assigned".
- **GitLab: probably a time zone.** The record was published at 02:46 UTC on
  12 September, which is the evening of 11 September in US time zones. KEV gives a date
  with no time zone.
- **Acronis: CISA appears to be first, by one day.** KEV added it on 16 September and
  the advisory feed entry is dated 17 September 13:30 UTC. The feed field is
  `<updated>`, which may be a later edit and not first publication.
- **Ivanti: unresolved.** KEV and the CVE record both link an advisory page written for
  a different CVE (CVE-2026-104935, record published 13 October). The page is rendered
  by script and I did not read its update history.

Only these seven were checked by hand. How often a vendor advisory precedes the CVE
record across the whole KEV catalog was not measured.
