/**
 * Website Tech Stack Detector
 * Apify Actor Main Entrypoint
 */
import { Actor } from 'apify';
import { detectWebsiteTechStack } from './detector.js';

await Actor.init();

try {
  const input = (await Actor.getInput()) || {};
  const {
    websiteUrls = ['https://allbirds.com'],
    maxWebsites = 50,
  } = input;

  const rawTargets = Array.isArray(websiteUrls) ? websiteUrls : [websiteUrls].filter(Boolean);
  const targets = [...new Set(rawTargets)].map((t) => String(t).trim()).filter(Boolean);

  if (targets.length === 0) {
    console.log('No valid website URLs provided in input.');
    await Actor.exit();
  }

  console.log(`Starting Website Tech Stack Detector for ${targets.length} target(s)...`);
  console.log(`Max Websites: ${maxWebsites}`);

  // Restart safety
  const kvStore = await Actor.openKeyValueStore();
  const stateKey = 'STATE_PROCESSED_TECH_DOMAINS';
  const processedDomains = new Set((await kvStore.getValue(stateKey)) || []);

  // After a restart, sites finished earlier still count towards "maxWebsites".
  let totalAnalyzedPushed = processedDomains.size;

  const failures = [];

  for (let i = 0; i < targets.length; i++) {
    const target = targets[i];
    if (totalAnalyzedPushed >= maxWebsites) break;
    if (processedDomains.has(target)) {
      console.log(`[${i + 1}/${targets.length}] Skipping previously completed domain: "${target}"`);
      continue;
    }

    console.log(`\n[${i + 1}/${targets.length}] Analyzing tech stack for: "${target}"...`);
    const result = await detectWebsiteTechStack(target);

    if (!result.success) {
      console.warn(`Failed: ${target}: ${result.error}`);
      failures.push(`${target}: ${result.error}`);
      continue; // not marked as done, so a later run can try again
    }

    if (result.success) {
      console.log(`✓ Detected ${result.totalTechnologiesFound} technologies on ${result.domain} (CMS: ${result.summary.cms || 'Custom'}).`);

      // Spending limit guard
      try {
        const chargingManager = Actor.getChargingManager();
        if (chargingManager && typeof chargingManager.calculateMaxEventChargeCountWithinLimit === 'function') {
          const canCharge = chargingManager.calculateMaxEventChargeCountWithinLimit('analyzed-website');
          if (canCharge < 1) {
            console.warn('Reached maximum spending limit. Stopping further processing.');
            break;
          }
        }
      } catch {
        // Local runs
      }

      await Actor.pushData(result, 'analyzed-website');
      totalAnalyzedPushed++;
    } else {
      console.log(`Skipped ${target}: ${result.error}`);
    }

    processedDomains.add(target);
    await kvStore.setValue(stateKey, Array.from(processedDomains));
  }

  // Nothing real was retrieved: end as failed so nobody mistakes it for success.
  if (totalAnalyzedPushed === 0 && failures.length > 0) {
    await Actor.fail(`Nothing could be extracted. ${failures[0]}`);
  }

  console.log(`\n======================================================`);
  console.log(`Website Tech Stack detection completed successfully!`);
  console.log(`Total Websites Analyzed: ${totalAnalyzedPushed}`);
  console.log(`======================================================`);
} catch (err) {
  console.error('Fatal error during execution:', err);
  await Actor.fail(`Run failed: ${err.message}`);
} finally {
  await Actor.exit();
}
