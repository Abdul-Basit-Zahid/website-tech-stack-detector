# Publishing Checklist: website-tech-stack-detector

## 1. Actor Metadata
- **Name:** `website-tech-stack-detector`
- **Title:** `Website Tech Stack & CMS Detector`
- **Description:** `Detects CMS platforms, e-commerce engines, analytics, advertising pixels, and web frameworks on any website.`
- **Version:** `0.1.0`
- **Category:** Developer Tools / Lead Generation / Competitor Analysis

## 2. Tested Performance
- Unit Tests: 4/4 passed via `node --test "test/*.test.js"`.
- SSRF security checks, multi-category detection, and HTTP header inspections verified.

## 3. PPE Pricing Setup
- **Primary Event:** `analyzed-website`
  - Title: `Analyzed Website`
  - Price: `$0.003`
  - Description: `Charged for each website analyzed with full CMS, analytics, pixel, and framework breakdown.`
- **Start Event:** `apify-actor-start`
  - Title: `Actor Start`
  - Price: `$0.00005`
  - Description: `Charged once per run start.`
- **Minimum Run Limit:** `$0.01`
- Remove default `apify-default-dataset-item` result charge.
