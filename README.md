# Website Technology Signs Checker

Check a website's home page for signs of about 85 common technologies, such as site builders, shop systems, analytics tags, chat tools and hosting.

It returns what the source sends at the time of the run. If a source cannot be read, you get an error instead. No example data is substituted.

## What you get

| Field | What it is |
| --- | --- |
| `technologies` | Each recognised technology with a category |
| `summary` | The main site builder or CMS, shop system, analytics, marketing tools and CDN, when found |
| `totalTechnologiesFound` | How many were recognised |

## How to use it

1. Paste websites one per line.
2. Start the run.
3. Open the **Output** tab to see what was recognised.

## Input

| Field | What it does |
| --- | --- |
| `websiteUrls` | Website addresses or domains, one per line |
| `maxWebsites` | Most websites per run |

## Input example

```json
{
  "websiteUrls": [
    "allbirds.com",
    "angular.dev"
  ]
}
```

## Output example

One row from a test run on 1 December 2026. Long text and lists are shortened here with `…`.

```json
{
  "success": true,
  "domain": "allbirds.com",
  "websiteUrl": "https://allbirds.com",
  "totalTechnologiesFound": 4,
  "technologies": [
    {
      "name": "Microsoft Clarity",
      "category": "Analytics"
    },
    {
      "name": "Shopify",
      "category": "E-Commerce / CMS"
    },
    {
      "name": "Google Tag Manager",
      "category": "Tag Management"
    },
    {
      "name": "Cloudflare",
      "category": "CDN / Security"
    }
  ],
  "summary": {
    "cms": "Shopify",
    "ecommercePlatform": "Shopify",
    "analytics": [
      "Microsoft Clarity",
      "Google Tag Manager"
    ],
    "marketing": [],
    "cdn": "Cloudflare"
  },
  "extractedAt": "2026-12-01T07:03:13.754Z"
}
```

## Limits

- Far fewer rules than commercial detectors.
- Only the home page and its response headers are read, and page scripts are not run. "Not found" does not mean "not used".
- A match means a sign was found. It can be wrong or left over from something no longer used.
- Matches come from files the page loads, markup a platform writes, or response headers. Some older rules also match addresses that appear anywhere in the page.
- It obeys the site's robots.txt. If nothing is recognised, there is no row.

## Rules and privacy

- Check each website's terms.
- This tool is independent and isn't affiliated with or endorsed by any technology it names.

## FAQ

**Why is a tool I know about missing?**
It may load only after scripts run, sit on another page, or have no rule yet.

**Does it read every page?**
No, only the home page.

**Does it show versions?**
No.
