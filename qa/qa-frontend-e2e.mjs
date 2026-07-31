import { chromium } from 'playwright-core';

const BASE = 'http://127.0.0.1:3000';
let pass = 0, fail = 0;
function check(name, cond, detail = '') {
  if (cond) { pass++; console.log(`  PASS  ${name}`); }
  else { fail++; console.log(`  FAIL  ${name} :: ${detail}`); }
}
function section(title) { console.log(`\n=== ${title} ===`); }

const browser = await chromium.launch({
  channel: 'msedge',
  headless: true,
});

const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
const page = await context.newPage();

const consoleErrors = [];
page.on('console', (msg) => {
  if (msg.type() === 'error') consoleErrors.push(msg.text());
});
page.on('pageerror', (err) => consoleErrors.push(String(err)));

let responseErrors = 0;
page.on('response', (res) => {
  if (res.status() >= 400) responseErrors++;
});

async function goto() {
  await page.goto(BASE, { waitUntil: 'networkidle' });
}

await section('PAGE LOAD');
await goto();
check('title matches', (await page.title()).includes('SentinelWatch'), await page.title());
check('DETECTION ENGINE banner', await page.getByText('DETECTION ENGINE: ACTIVE').isVisible());
check('brand heading', await page.getByRole('heading', { name: 'SentinelWatch' }).isVisible());
check('version badge v2.4.0-stable', await page.getByText('v2.4.0-stable').isVisible());
check('Simulate Attack button', await page.getByRole('button', { name: 'Simulate Attack' }).isVisible());
check('UPLOAD LOGS button', await page.getByRole('button', { name: 'UPLOAD LOGS' }).isVisible());
check('JWT Auth button', await page.getByRole('button', { name: /JWT Auth/ }).isVisible());
check('dashboard charts render', await page.getByLabel(/Attack timeline chart/).count() > 0 || (await page.locator('text=Attack Timeline').count() > 0));
const metricCards = await page.locator('text=/Mitigation|Blocked|Alerts|Top Attack/').count();
check('dashboard metric/stat content present', metricCards > 0, `matched ${metricCards}`);

await section('TAB NAVIGATION');
for (const [tab, heading] of [
  ['WAF Log Stream', 'WAF Log Stream'],
  ['IP Threat Intelligence', 'IP Threat'],
  ['Attack Replay Sandbox', 'WAF Attack Replay'],
  ['Alert Rules & Triage', 'Alert Rules'],
  ['Java 21 & SQL Architecture', 'Java 21'],
  ['Attack Timeline & Analytics', 'Attack Timeline'],
]) {
  await page.getByRole('button', { name: new RegExp(tab) }).click();
  await page.waitForTimeout(600);
  const ok = await page.locator(`text=${heading}`).first().isVisible();
  check(`navigate to ${tab}`, ok);
}

await section('WAF LOG STREAM');
await page.getByRole('button', { name: /WAF Log Stream/ }).click();
await page.waitForTimeout(800);
const logRows = await page.getByLabel(/Inspect payload for event/).count();
check('log rows rendered', logRows > 0, `${logRows} rows`);
const firstIp = await page.locator('text=185.220.101.5').count();
check('sample SQLi IP visible', firstIp > 0);

// search
const searchBox = page.getByPlaceholder('Search IP, URI, payload, user agent, rule...');
await searchBox.fill('union select');
await page.waitForTimeout(600);
const rowsAfterSearch = await page.getByLabel(/Inspect payload for event/).count();
check('search narrows results', rowsAfterSearch <= logRows, `${rowsAfterSearch} <= ${logRows}`);
const unionVisible = await page.locator('text=UNION SELECT').count();
check('search finds SQLi rows', unionVisible > 0);
await searchBox.fill('');
await page.waitForTimeout(600);

// ask AI analyst on a row (no modal open yet)
const aiBtn = page.getByLabel(/Ask AI analyst/).first();
await aiBtn.click();
await page.waitForTimeout(1500);
check('AI drawer opens', await page.getByLabel('AI Security Analyst Triage').isVisible());
const aiText = await page.locator('text=/Attacker Intent|Recommended Immediate Action|Incident Target/').count();
check('AI analysis generated (fallback)', aiText > 0, `matched ${aiText}`);
await page.getByLabel('Close AI analyst drawer').click();
await page.waitForTimeout(400);

// payload inspector
const firstInspect = page.getByLabel(/Inspect payload for event/).first();
await firstInspect.click();
await page.waitForTimeout(500);
check('payload inspector opens', await page.locator('text=Payload').first().isVisible() || (await page.locator('text=/Inspect|Payload/').count() > 0));
await page.keyboard.press('Escape');
await page.waitForTimeout(400);
check('payload inspector closes on Escape', await page.getByLabel('Close payload inspector').count() === 0);

await section('SIMULATE ATTACK');
const countBefore = await page.getByRole('button', { name: /WAF Log Stream/ }).innerText();
const nBefore = parseInt((countBefore.match(/(\d+)/) || [])[1], 10) || 0;
await page.getByRole('button', { name: 'Simulate Attack' }).click();
await page.waitForTimeout(1200);
check('simulate toast appears', await page.getByText(/LIVE ATTACK SIMULATED/).isVisible());
const countAfter = await page.getByRole('button', { name: /WAF Log Stream/ }).innerText();
const nAfter = parseInt((countAfter.match(/(\d+)/) || [])[1], 10) || 0;
check('log count incremented by 1', nAfter === nBefore + 1, `${nBefore} -> ${nAfter}`);

await section('IP INTELLIGENCE');
await page.getByRole('button', { name: 'IP Threat Intelligence' }).click();
await page.waitForTimeout(800);
const ipCards = await page.locator('text=/View Logs/').count();
check('IP profile cards rendered', ipCards > 0, `${ipCards} cards`);
const blockBtn = page.getByRole('button', { name: 'BLOCK IP' }).first();
if (await blockBtn.count() > 0) {
  await blockBtn.click();
  await page.waitForTimeout(800);
  check('block IP toast', await page.getByText(/Updated status for IP/).isVisible());
  const statuses = await page.locator('text=BLOCKED').count();
  check('BLOCKED badge present after action', statuses > 0, `${statuses}`);
} else {
  check('BLOCK IP button available', false);
}

await section('ALERT RULES');
await page.getByRole('button', { name: 'Alert Rules & Triage' }).click();
await page.waitForTimeout(800);
await page.getByRole('button', { name: 'New Rule' }).click();
await page.waitForTimeout(400);
await page.locator('#rule-name').fill('QA E2E Threshold Rule');
await page.locator('#rule-description').fill('Created by automated E2E test');
await page.locator('#rule-threshold').fill('5');
await page.locator('#rule-window').fill('10');
await page.getByRole('button', { name: 'Create Rule' }).click();
await page.waitForTimeout(1000);
check('new rule appears in list', await page.getByText('QA E2E Threshold Rule').isVisible());
check('rule create toast', await page.getByText(/Created new alert rule/).isVisible());

await section('ATTACK REPLAY SANDBOX');
await page.getByRole('button', { name: 'Attack Replay Sandbox' }).click();
await page.waitForTimeout(800);
await page.getByRole('button', { name: 'Load SQLi Preset' }).click();
await page.waitForTimeout(300);
const uriField = page.getByLabel('Request URI path');
const uriVal = await uriField.inputValue();
check('sqli preset populated', uriVal.length > 0, uriVal);
await page.getByRole('button', { name: 'Execute Request in WAF Sandbox' }).click();
await page.waitForTimeout(1000);
check('sqli replay verdict BLOCKED', (await page.locator('text=/BLOCKED|403 Forbidden/').count()) > 0);
check('sqli verdict header rule match', (await page.locator('text=/942100/').count()) > 0, 'no 942100');
await page.getByRole('button', { name: 'Load Benign Preset' }).click();
await page.waitForTimeout(300);
await page.getByRole('button', { name: 'Execute Request in WAF Sandbox' }).click();
await page.waitForTimeout(1000);
check('benign replay verdict 200/ALLOWED', (await page.locator('text=/200|ALLOWED/').count()) > 0);

await section('UPLOAD LOGS (file ingest)');
await page.getByRole('button', { name: 'UPLOAD LOGS' }).click();
await page.waitForTimeout(500);
const fileInput = page.locator('input[type="file"]');
check('file input present in modal', await fileInput.count() === 1);
const sampleLog = [
  '203.0.113.77 - - [26/Jul/2026:05:00:00 +0000] "POST /api/v1/login HTTP/1.1" 403 900 "-" "E2E-User-Agent"'
].join('\n');
await fileInput.setInputFiles({
  name: 'e2e-access.log',
  mimeType: 'text/plain',
  buffer: Buffer.from(sampleLog),
});
await page.waitForTimeout(1200);
check('ingest success message', await page.getByText(/Successfully ingested 1 log event/).isVisible());
await page.keyboard.press('Escape');
await page.waitForTimeout(400);
await page.getByRole('button', { name: /WAF Log Stream/ }).click();
await page.waitForTimeout(800);
check('ingested IP searchable', (await page.locator('text=203.0.113.77').count()) > 0);

await section('EXPORT');
await page.keyboard.press('Escape');
await page.waitForTimeout(300);
await page.getByRole('button', { name: 'Export Reports' }).click();
await page.waitForTimeout(400);
const downloadPromise = page.waitForEvent('download', { timeout: 8000 });
await page.getByRole('menuitem', { name: 'Markdown Brief (.md)' }).click();
try {
  const download = await downloadPromise;
  const path = await download.path();
  check('markdown export downloads', path !== null && path.length > 0, String(path));
} catch {
  check('markdown export downloads', false, 'download event timeout');
}

await section('RELOAD PERSISTENCE');
await page.reload({ waitUntil: 'networkidle' });
await page.waitForTimeout(800);
const countReload = await page.getByRole('button', { name: /WAF Log Stream/ }).innerText();
const nReload = parseInt((countReload.match(/(\d+)/) || [])[1], 10) || 0;
check('state persisted after reload', nReload === nAfter + 1, `${nAfter}+1 vs ${nReload}`);
await page.getByRole('button', { name: 'WAF Log Stream' }).click();
await page.waitForTimeout(800);
check('ingested IP persisted after reload', (await page.locator('text=203.0.113.77').count()) > 0);

await section('CONSOLE & NETWORK');
const realErrors = consoleErrors.filter((e) => !/Failed to load resource/.test(e));
check('no console errors', realErrors.length === 0, realErrors.slice(0, 3).join(' | '));
check('no failed HTTP responses (>=400)', responseErrors === 0, `${responseErrors} failed`);

await browser.close();
console.log(`\n===== RESULTS: ${pass} passed, ${fail} failed =====`);
process.exit(fail === 0 ? 0 : 1);
