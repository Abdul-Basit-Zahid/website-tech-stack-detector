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

describe('added technology rules', () => {
  const assets = [["SvelteKit","/_app/immutable/entry/start.js"],["jQuery","/js/jquery-3.7.1.min.js"],["Bootstrap","/css/bootstrap.min.css"],["Font Awesome","https://kit.fontawesome.com/abc123.js"],["Google Fonts","https://fonts.googleapis.com/css2?family=Inter"],["Weebly","https://cdn2.editmysite.com/js/site/main.js"],["Framer","https://framerusercontent.com/sites/abc/main.mjs"],["Duda","https://dd-cdn.multiscreensite.com/runtime/a.js"],["Google Ads tag","https://www.googletagmanager.com/gtag/js?id=AW-123456"],["Microsoft Clarity","https://www.clarity.ms/tag/abcd"],["LinkedIn Insight Tag","https://snap.licdn.com/li.lms-analytics/insight.min.js"],["Pinterest Tag","https://s.pinimg.com/ct/core.js"],["Reddit Pixel","https://www.redditstatic.com/ads/pixel.js"],["X (Twitter) Pixel","https://static.ads-twitter.com/uwt.js"],["Snap Pixel","https://sc-static.net/scevent.min.js"],["Amplitude","https://cdn.amplitude.com/libs/analytics-browser-2.0.0-min.js.gz"],["Heap","https://cdn.heapanalytics.com/js/heap-123.js"],["FullStory","https://edge.fullstory.com/s/fs.js"],["Plausible","https://plausible.io/js/script.js"],["Fathom","https://cdn.usefathom.com/script.js"],["Matomo","https://stats.example.com/matomo.js"],["Cloudflare Web Analytics","https://static.cloudflareinsights.com/beacon.min.js"],["Sentry","https://browser.sentry-cdn.com/7.0.0/bundle.min.js"],["Datadog RUM","https://www.datadoghq-browser-agent.com/us1/v5/datadog-rum.js"],["New Relic","https://js-agent.newrelic.com/nr-1.js"],["Optimizely","https://cdn.optimizely.com/js/123.js"],["VWO","https://dev.visualwebsiteoptimizer.com/lib/123.js"],["Drift","https://js.driftt.com/include/1/a.js"],["Tawk.to","https://embed.tawk.to/abc/default"],["LiveChat","https://cdn.livechatinc.com/tracking.js"],["Mailchimp","https://chimpstatic.com/mcjs-connected/js/users/a.js"],["ActiveCampaign","https://trackcmp.net/visit"],["Marketo","https://munchkin.marketo.net/munchkin.js"],["Calendly widget","https://assets.calendly.com/assets/external/widget.js"],["Typeform embed","https://embed.typeform.com/next/embed.js"],["reCAPTCHA","https://www.google.com/recaptcha/api.js"],["hCaptcha","https://js.hcaptcha.com/1/api.js"],["Cloudflare Turnstile","https://challenges.cloudflare.com/turnstile/v0/api.js"],["OneTrust","https://cdn.cookielaw.org/scripttemplates/otSDKStub.js"],["Cookiebot","https://consent.cookiebot.com/uc.js"]];
  const markup = [["Angular","<app-root ng-version=\"17.0.0\">"],["Gatsby","<div id=\"___gatsby\">"],["Astro","<astro-island uid=\"1\">"],["Remix","<script>window.__remixContext = {}</script>"],["Drupal","<meta name=\"Generator\" content=\"Drupal 10 (https://www.drupal.org)\">"],["Joomla","<meta name=\"generator\" content=\"Joomla! - Open Source Content Management\">"],["PrestaShop","<script>var prestashop = {\"cart\":{}};</script>"]];
  const names = (html) => detectTechnologiesFromContent(html, {}).map((t) => t.name);
  const tag = (url) => (/\.css|googleapis/.test(url) ? '<link rel="stylesheet" href="' + url + '">' : '<script src="' + url + '"></script>');

  it('finds each one from the file the page loads', () => {
    for (const [name, url] of assets) assert.ok(names(tag(url)).includes(name), name + ' from ' + url);
  });
  it('finds each one from markup the platform writes', () => {
    for (const [name, sample] of markup) assert.ok(names(sample).includes(name), name);
  });
  it('ignores product names and addresses written as page text', () => {
    const words = assets.map(([name, url]) => name + ' ' + url).concat(markup.map(([name]) => name));
    const html = '<html><body><p>' + words.join('</p><p>') + '</p></body></html>';
    assert.deepEqual(names(html), []);
  });
  it('ignores an ordinary link to a product website', () => {
    assert.deepEqual(names('<a href="https://calendly.com/someone">Book</a><a href="https://plausible.io/">Plausible</a>'), []);
  });
});

describe('addresses inside scripts', () => {
  const names = (html) => detectTechnologiesFromContent(html, {}).map((t) => t.name);
  it('counts a loader script', () => {
    assert.ok(names('<script>var s=document.createElement("script");s.src="https://cdn.usefathom.com/script.js";</script>').includes('Fathom'));
  });
  it('ignores addresses kept as data', () => {
    const html = '<script type="application/json">{"sample":"https://cdn.usefathom.com/script.js"}</script>'
      + '<script type="application/ld+json">{"url":"https://plausible.io/js/script.js"}</script>';
    assert.deepEqual(names(html), []);
  });
});
