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

export const TECH_SIGNATURES = [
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
      timeoutMs: 8000,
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
