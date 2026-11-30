# Website Technology Signs Checker

Looks for signs of a small set of common technologies on a website's home page.

It returns what the source sends at the time of the run. If the source cannot be read, you get an error. No example data is substituted.

## What you get

One row per website with the technologies whose signs were found in the home page HTML and response headers.

## Limits

- About 30 signatures: far fewer than commercial detectors.
- Scripts are not run. "Not found" does not mean "not used", and a match can be wrong.
- If nothing is recognised, there is no result and no result charge.
- It obeys the site's robots.txt.

## Input

| Field | Meaning |
|---|---|
| `websiteUrls` | Website links or domains. |
| `maxWebsites` | Most websites per run. |

## Status

Not yet published on Apify Store. No price is set.
