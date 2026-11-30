import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { isSafeUrl, detectTechnologiesFromContent, detectWebsiteTechStack } from '../src/detector.js';

describe('Website Tech Stack Detector Tests', () => {
  it('should block unsafe SSRF target URLs', () => {
    assert.equal(isSafeUrl('http://127.0.0.1/test'), false);
    assert.equal(isSafeUrl('http://localhost/'), false);
    assert.equal(isSafeUrl('http://10.1.2.3/'), false);
    assert.equal(isSafeUrl('https://example.com/'), true);
    assert.equal(isSafeUrl('https://shopify.com/'), true);
  });

  it('should detect Shopify and e-commerce tech from HTML', () => {
    const html = `
      <html>
        <head>
          <script src="https://cdn.shopify.com/s/files/1/00/theme.js"></script>
          <script src="https://www.googletagmanager.com/gtag/js?id=G-12345678"></script>
          <script src="https://static.klaviyo.com/onsite/js/klaviyo.js"></script>
        </head>
        <body class="flex flex-col px-4">
          <div id="shopify-section-header"></div>
        </body>
      </html>
    `;
    const headers = { server: 'cloudflare', 'cf-ray': '8294719284102-IAD' };

    const detected = detectTechnologiesFromContent(html, headers);
    const names = detected.map((t) => t.name);

    assert.ok(names.includes('Shopify'));
    assert.ok(names.includes('Google Analytics (GA4)'));
    assert.ok(names.includes('Klaviyo'));
    assert.ok(names.includes('Cloudflare'));
  });

  it('should detect Next.js and Vercel stack', () => {
    const html = `
      <html>
        <head>
          <script id="__NEXT_DATA__" type="application/json">{"props":{}}</script>
        </head>
        <body>
          <div id="__next">Hello Next</div>
        </body>
      </html>
    `;
    const headers = { 'x-vercel-id': 'iad1::82910-1284' };

    const detected = detectTechnologiesFromContent(html, headers);
    const names = detected.map((t) => t.name);

    assert.ok(names.includes('Next.js'));
    assert.ok(names.includes('Vercel'));
  });

  it('should detect tech stack for a website', async () => {
    const res = await detectWebsiteTechStack('allbirds.com');
    assert.equal(res.success, true);
    assert.ok(res.totalTechnologiesFound > 0);
    assert.ok(res.summary.ecommercePlatform || res.summary.cms);
  });
});

describe('robots.txt rules', () => {
  const rules = 'User-agent: *\nDisallow: /private\nAllow: /private/open\nDisallow: /*.json$\n\nUser-agent: OtherBot\nDisallow: /';
  it('blocks and allows the right paths', async () => {
    const { robotsAllows } = await import('../src/safe-http.js');
    assert.equal(robotsAllows(rules, '/'), true);
    assert.equal(robotsAllows(rules, '/private/x'), false);
    assert.equal(robotsAllows(rules, '/private/open'), true);
    assert.equal(robotsAllows(rules, '/products.json'), false);
    assert.equal(robotsAllows(rules, '/products.json?limit=2'), true);
    assert.equal(robotsAllows('User-agent: openwebcheck\nDisallow: /\n\nUser-agent: *\nAllow: /', '/'), false);
    assert.equal(robotsAllows('', '/anything'), true);
  });
});
