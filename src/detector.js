/**
 * Website Tech Stack & CMS Detector
 * Analyzes website HTML, scripts, meta tags, and headers to identify web technologies.
 */

import { safeFetch } from './safe-http.js';

const BLOCKED_DOMAINS = new Set(['localhost', '127.0.0.1', '0.0.0.0', '[::1]', 'internal']);

export function isSafeUrl(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    if (!['http:', 'https:'].includes(parsed.protocol)) return false;
    const hostname = parsed.hostname.toLowerCase();

    if (BLOCKED_DOMAINS.has(hostname)) return false;
    if (hostname.endsWith('.local') || hostname.endsWith('.internal')) return false;

    if (/^(127\.|10\.|192\.168\.|169\.254\.)/.test(hostname)) return false;
    if (/^172\.(1[6-9]|2[0-9]|3[0-1])\./.test(hostname)) return false;
    if (hostname.startsWith('::ffff:')) return false;

    return true;
  } catch {
    return false;
  }
}

/** The code of scripts a browser would run: inline, and not a block of stored data such as JSON. */
export function runnableScripts(html) {
  const code = [];
  for (const m of String(html).matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) {
    const type = (m[1].match(/\btype\s*=\s*["']?([^"'\s>]+)/i) || [])[1] || '';
    if (!type || /^(module|text\/javascript|application\/javascript|text\/partytown)$/i.test(type) || /^[a-f0-9]+-text\/javascript$/i.test(type)) code.push(m[2]);
  }
  return code.join('\n;\n');
}

/**
 * Matches a file the page loads: an address in a src or href attribute of a real tag, or a full address
 * in quotes inside a script the browser runs. A product name in the page's text or data does not match.
 */
const loads = (address) => {
  const inTag = new RegExp('<(?:script|link|iframe|img)\\b[^<>]*?\\s(?:src|href|data-src)\\s*=\\s*["\'][^"\'<>]*?(?:' + address + ')', 'i');
  const inScript = new RegExp('["\'](?:https?:)?//[^"\'\\s<>]*?(?:' + address + ')', 'i');
  return {
    match: (html) => String(html).match(inTag) || runnableScripts(html).match(inScript),
    test: (html) => inTag.test(html) || inScript.test(runnableScripts(html)),
  };
};

const ASSET_SIGNATURES = [
  ["SvelteKit", "JavaScript Framework", String.raw`/_app/immutable/`],
  ["jQuery", "JavaScript Library", String.raw`jquery(?:-\d+(?:\.\d+)*)?(?:\.slim)?(?:\.min)?\.js(?![a-z])`],
  ["Bootstrap", "UI Framework", String.raw`bootstrap(?:\.bundle)?(?:\.min)?\.(?:css|js)(?![a-z])`],
  ["Font Awesome", "Fonts / Icons", String.raw`(?:kit|use)\.fontawesome\.com/|font-?awesome(?:\.min)?\.css`],
  ["Google Fonts", "Fonts / Icons", String.raw`fonts\.googleapis\.com/css`],
  ["Weebly", "Website Builder", String.raw`cdn\d\.editmysite\.com/`],
  ["Framer", "Website Builder", String.raw`framerusercontent\.com/sites/`],
  ["Duda", "Website Builder", String.raw`dd-cdn\.multiscreensite\.com/`],
  ["Google Ads tag", "Advertising", String.raw`googletagmanager\.com/gtag/js\?id=AW-|googleadservices\.com/pagead/conversion`],
  ["Microsoft Clarity", "Analytics", String.raw`clarity\.ms/tag/`],
  ["LinkedIn Insight Tag", "Advertising", String.raw`snap\.licdn\.com/li\.lms-analytics/`],
  ["Pinterest Tag", "Advertising", String.raw`s\.pinimg\.com/ct/core\.js`],
  ["Reddit Pixel", "Advertising", String.raw`redditstatic\.com/ads/pixel\.js`],
  ["X (Twitter) Pixel", "Advertising", String.raw`static\.ads-twitter\.com/uwt\.js`],
  ["Snap Pixel", "Advertising", String.raw`sc-static\.net/scevent\.min\.js`],
  ["Amplitude", "Product Analytics", String.raw`cdn(?:\.eu)?\.amplitude\.com/(?:libs|script)/`],
  ["Heap", "Product Analytics", String.raw`cdn\.heapanalytics\.com/js/|cdn\.(?:us\.|eu\.)?heap-api\.com/`],
  ["FullStory", "Session Recording", String.raw`(?:edge\.)?fullstory\.com/s/fs\.js`],
  ["Plausible", "Analytics", String.raw`plausible\.io/js/`],
  ["Fathom", "Analytics", String.raw`cdn\.usefathom\.com/script\.js`],
  ["Matomo", "Analytics", String.raw`/(?:matomo|piwik)\.js(?![a-z])`],
  ["Cloudflare Web Analytics", "Analytics", String.raw`static\.cloudflareinsights\.com/beacon`],
  ["Sentry", "Error Monitoring", String.raw`(?:browser|js)\.sentry-cdn\.com/`],
  ["Datadog RUM", "Performance Monitoring", String.raw`datadoghq-browser-agent\.com/`],
  ["New Relic", "Performance Monitoring", String.raw`js-agent\.newrelic\.com/`],
  ["Optimizely", "A/B Testing", String.raw`cdn\.optimizely\.com/js/`],
  ["VWO", "A/B Testing", String.raw`dev\.visualwebsiteoptimizer\.com/`],
  ["Drift", "Live Chat / Support", String.raw`js\.driftt\.com/`],
  ["Tawk.to", "Live Chat / Support", String.raw`embed\.tawk\.to/`],
  ["LiveChat", "Live Chat / Support", String.raw`cdn\.livechatinc\.com/tracking\.js`],
  ["Mailchimp", "Email Marketing", String.raw`chimpstatic\.com/mcjs-connected/`],
  ["ActiveCampaign", "Email Marketing", String.raw`trackcmp\.net/`],
  ["Marketo", "CRM & Marketing", String.raw`munchkin\.marketo\.net/`],
  ["Calendly widget", "Scheduling", String.raw`assets\.calendly\.com/assets/external/widget\.(?:js|css)`],
  ["Typeform embed", "Forms", String.raw`embed\.typeform\.com/`],
  ["reCAPTCHA", "Security", String.raw`(?:google|recaptcha)\.(?:com|net)/recaptcha/(?:api|enterprise)\.js`],
  ["hCaptcha", "Security", String.raw`hcaptcha\.com/1/api\.js`],
  ["Cloudflare Turnstile", "Security", String.raw`challenges\.cloudflare\.com/turnstile/`],
  ["OneTrust", "Cookie Consent", String.raw`cdn\.cookielaw\.org/`],
  ["Cookiebot", "Cookie Consent", String.raw`consent\.cookiebot\.com/uc\.js`],
].map(([name, category, address]) => ({ name, category, patterns: [loads(address)] }));

const MARKUP_SIGNATURES = [
  ["Angular", "JavaScript Framework", String.raw`<[a-z][^<>]*\sng-version=["']\d`],
  ["Gatsby", "JavaScript Framework", String.raw`<div[^<>]*\sid=["']___gatsby["']`],
  ["Astro", "JavaScript Framework", String.raw`<astro-island[\s>]|<meta[^<>]+name=["']generator["'][^<>]+content=["']Astro v`],
  ["Remix", "JavaScript Framework", String.raw`<script[^>]*>\s*window\.__remixContext\s*=`],
  ["Drupal", "CMS", String.raw`<meta[^<>]+name=["']generator["'][^<>]+content=["']Drupal \d|data-drupal-selector=`],
  ["Joomla", "CMS", String.raw`<meta[^<>]+name=["']generator["'][^<>]+content=["']Joomla`],
  ["PrestaShop", "E-Commerce", String.raw`<meta[^<>]+name=["']generator["'][^<>]+content=["']PrestaShop|var prestashop\s*=\s*\{`],
].map(([name, category, source]) => ({ name, category, patterns: [new RegExp(source, 'i')] }));

export const TECH_SIGNATURES = [
  ...ASSET_SIGNATURES,
  ...MARKUP_SIGNATURES,
  // CMS / Frameworks
  { name: 'Shopify', category: 'E-Commerce / CMS', patterns: [/cdn\.shopify\.com/i, /window\.Shopify/i, /shopify-payment-button/i] },
  { name: 'WordPress', category: 'CMS', patterns: [/wp-content\//i, /wp-includes\//i, /<meta[^>]+content=["']WordPress/i] },
  { name: 'WooCommerce', category: 'E-Commerce', patterns: [/wp-content\/plugins\/woocommerce\//i, /[?&]wc-ajax=/i] },
  { name: 'Next.js', category: 'JavaScript Framework', patterns: [/__NEXT_DATA__/i, /\/_next\//i] },
  { name: 'Nuxt.js', category: 'JavaScript Framework', patterns: [/__NUXT__/i, /\/_nuxt\//i] },
  { name: 'Webflow', category: 'Website Builder', patterns: [/assets\.website-files\.com/i, /data-wf-page/i, /webflow\.js/i] },
  { name: 'Squarespace', category: 'Website Builder', patterns: [/static1\.squarespace\.com/i, /Squarespace\.Constants/i] },
  { name: 'Wix', category: 'Website Builder', patterns: [/static\.wixstatic\.com/i, /static\.parastorage\.com/i] },
  { name: 'Ghost', category: 'CMS', patterns: [/<meta[^>]+content=["']Ghost/i, /ghost-frontend/i] },
  { name: 'Magento', category: 'E-Commerce', patterns: [/mage\/cookies\.js/i, /text\/x-magento-init/i] },
  { name: 'BigCommerce', category: 'E-Commerce', patterns: [/cdn\d+\.bigcommerce\.com/i] },
  { name: 'Tailwind CSS', category: 'UI Framework', patterns: [/cdn\.tailwindcss\.com/i, /tailwindcss(?:\.min)?\.css/i, /--tw-[a-z-]+\s*:/i] },
  { name: 'React', category: 'JavaScript Framework', patterns: [/react-dom/i, /data-reactroot/i, /_reactListening/i] },
  { name: 'Vue.js', category: 'JavaScript Framework', patterns: [/data-v-[a-f0-9]/i, /vue\.runtime/i] },

  // Analytics & Tracking
  { name: 'Google Analytics (GA4)', category: 'Analytics', patterns: [/googletagmanager\.com\/gtag\/js\?id=G-/i, /gtag\(\s*['"]config['"]\s*,\s*['"]G-[A-Z0-9]+/i] },
  { name: 'Google Tag Manager', category: 'Tag Management', patterns: [/googletagmanager\.com\/gtm\.js/i] },
  { name: 'Meta Pixel', category: 'Advertising', patterns: [/connect\.facebook\.net\/[^"']+\/fbevents\.js/i, /fbq\(['"]init/i] },
  { name: 'TikTok Pixel', category: 'Advertising', patterns: [/analytics\.tiktok\.com\/i18n\/pixel/i, /ttq\.load/i] },
  { name: 'Hotjar', category: 'Session Recording', patterns: [/static\.hotjar\.com/i] },
  { name: 'Segment', category: 'Customer Data', patterns: [/cdn\.segment\.com\/analytics\.js/i] },
  { name: 'PostHog', category: 'Product Analytics', patterns: [/posthog\.init\(/i, /\.i\.posthog\.com/i] },
  { name: 'Mixpanel', category: 'Analytics', patterns: [/cdn\.mxpnl\.com/i, /mixpanel\.init/i] },

  // Marketing & Support
  { name: 'Intercom', category: 'Live Chat / Support', patterns: [/widget\.intercom\.io/i] },
  { name: 'HubSpot', category: 'CRM & Marketing', patterns: [/js\.hs-scripts\.com/i, /hbspt\.forms/i] },
  { name: 'Klaviyo', category: 'Email Marketing', patterns: [/static\.klaviyo\.com/i, /klaviyo\.com\/onsite\//i] },
  { name: 'Zendesk', category: 'Live Chat / Support', patterns: [/static\.zdassets\.com/i] },
  { name: 'Crisp', category: 'Live Chat / Support', patterns: [/client\.crisp\.chat/i] },

  // Payments
  { name: 'Stripe', category: 'Payment Processor', patterns: [/js\.stripe\.com/i] },
  { name: 'PayPal', category: 'Payment Processor', patterns: [/paypal\.com\/sdk\/js/i] },
  { name: 'Klarna', category: 'Payment Processor', patterns: [/js\.klarna\.com/i, /klarnacdn\.net/i] },
];

/**
 * Detects technologies from HTML and response headers
 */
export function detectTechnologiesFromContent(html = '', headers = {}) {
  const detected = [];
  const lowerHtml = html;

  for (const sig of TECH_SIGNATURES) {
    for (const pattern of sig.patterns) {
      if (pattern.test(lowerHtml)) {
        detected.push({ name: sig.name, category: sig.category });
        break;
      }
    }
  }

  // Header inspection
  const server = String(headers.server || '').toLowerCase();
  const cfRay = headers['cf-ray'];
  const vercelId = headers['x-vercel-id'];
  const netlifyId = headers['x-nf-request-id'];
  const cloudfront = String(headers.via || '').toLowerCase().includes('cloudfront') || headers['x-amz-cf-id'];

  if (server.includes('cloudflare') || cfRay) {
    detected.push({ name: 'Cloudflare', category: 'CDN / Security' });
  }
  if (vercelId) {
    detected.push({ name: 'Vercel', category: 'Hosting / Cloud' });
  }
  if (netlifyId) {
    detected.push({ name: 'Netlify', category: 'Hosting / Cloud' });
  }
  if (cloudfront) {
    detected.push({ name: 'AWS CloudFront', category: 'CDN' });
  }

  // Deduplicate
  const map = new Map();
  for (const item of detected) {
    map.set(item.name, item);
  }

  return Array.from(map.values());
}

/**
 * Analyzes a target website and returns tech stack profile
 */
export async function detectWebsiteTechStack(urlOrDomain) {
  let targetUrl = urlOrDomain.trim();
  if (!/^https?:\/\//i.test(targetUrl)) targetUrl = `https://${targetUrl}`;

  if (!isSafeUrl(targetUrl)) {
    return {
      success: false,
      error: 'Blocked by SSRF security policy',
      websiteUrl: targetUrl,
      domain: new URL(targetUrl).hostname || targetUrl,
    };
  }

  const parsedUrl = new URL(targetUrl);
  const domain = parsedUrl.hostname;
  const origin = parsedUrl.origin;

  let technologies = [];
  let responseHeaders = {};
  let pageProblem = null;

  try {
    const resp = await safeFetch(origin, {
      headers: {
        'User-Agent': 'Mozilla/5.0 (compatible; OpenWebCheck/2.0)',
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
      },
      timeoutMs: 25000,
    });

    responseHeaders = Object.fromEntries(resp.headers.entries());
    if (resp.ok) {
      const html = await resp.text();
      technologies = detectTechnologiesFromContent(html, responseHeaders);
    }
    else pageProblem = `The site answered HTTP ${resp.status}.`;
  } catch (err) {
    pageProblem = `Could not load the site: ${err.message}`;
  }

  if (technologies.length === 0) {
    return {
      success: false,
      domain,
      websiteUrl: origin,
      technologies: [],
      error: pageProblem || 'No known technology was recognised on this page.',
    };
  }

  // Summarize key areas
  const cms = technologies.find((t) => ['CMS', 'Website Builder', 'E-Commerce / CMS'].includes(t.category))?.name || null;
  const ecommerce = technologies.find((t) => t.category.includes('E-Commerce'))?.name || null;
  const analytics = technologies.filter((t) => t.category.includes('Analytics') || t.category.includes('Tag Management')).map((t) => t.name);
  const marketing = technologies.filter((t) => t.category.includes('Marketing') || t.category.includes('Advertising') || t.category.includes('Chat')).map((t) => t.name);
  const cdn = technologies.find((t) => t.category.includes('CDN'))?.name || null;

  return {
    success: true,
    domain,
    websiteUrl: origin,
    totalTechnologiesFound: technologies.length,
    technologies,
    summary: {
      cms,
      ecommercePlatform: ecommerce,
      analytics,
      marketing,
      cdn,
    },
    extractedAt: new Date().toISOString(),
  };
}
