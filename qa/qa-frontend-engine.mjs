import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const bundlePath = pathToFileURL(path.join(__dirname, 'engine-bundle.mjs')).href;

let pass = 0, fail = 0;
function check(name, cond, detail = '') {
  if (cond) { pass++; console.log(`  PASS  ${name}`); }
  else { fail++; console.log(`  FAIL  ${name} :: ${detail}`); }
}
async function section(title) { console.log(`\n=== ${title} ===`); }

function freshStorage() {
  const store = new Map();
  return {
    getItem: (k) => (store.has(k) ? store.get(k) : null),
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: (k) => store.delete(k),
    _store: store,
  };
}

globalThis.localStorage = freshStorage();
const { api, ApiError } = await import(bundlePath);

await section('INITIAL STATE');
const logs = await api.getLogs();
const ips = await api.getIpProfiles();
const rules = await api.getAlertRules();
const alerts = await api.getTriggeredAlerts();
check('sample logs loaded', logs.length > 0, `got ${logs.length}`);
check('sample IP profiles loaded', ips.length > 0, `got ${ips.length}`);
check('alert rules loaded', rules.length > 0, `got ${rules.length}`);
check('triggered alerts loaded', alerts.length > 0, `got ${alerts.length}`);
check('IPs sorted by riskScore desc', ips.every((p, i, a) => i === 0 || a[i - 1].riskScore >= p.riskScore));
check('logs sorted newest first', logs.every((e, i, a) => i === 0 || new Date(a[i - 1].timestamp) >= new Date(e.timestamp)));

await section('FILTERS');
const sq = await api.getLogs({ searchQuery: 'union select' });
check('search matches SQLi payload', sq.length > 0 && sq.every((e) => JSON.stringify(e).toLowerCase().includes('union select')));
const cat = await api.getLogs({ category: 'XSS' });
check('category filter XSS', cat.length > 0 && cat.every((e) => e.attackCategory === 'XSS'));
const sev = await api.getLogs({ severity: 'CRITICAL' });
check('severity filter CRITICAL', sev.every((e) => e.severity === 'CRITICAL'));
const act = await api.getLogs({ action: 'BLOCKED' });
check('action filter BLOCKED', act.every((e) => e.action === 'BLOCKED'));
const ipf = await api.getLogs({ ipFilter: '185.220.101.5' });
check('ip filter', ipf.length > 0 && ipf.every((e) => e.clientIp === '185.220.101.5'));
const h1 = await api.getLogs({ dateRange: '1H' });
check('1H range all within hour', h1.every((e) => Date.now() - new Date(e.timestamp).getTime() <= 3600000));
const d7 = await api.getLogs({ dateRange: '7D' });
check('7D range all within 7 days', d7.every((e) => Date.now() - new Date(e.timestamp).getTime() <= 3600000 * 24 * 7));
check('7D >= 1H count', d7.length >= h1.length, `${d7.length} vs ${h1.length}`);

await section('INGEST LOG FILE');
const before = (await api.getLogs()).length;
const combined = '192.168.1.50 - - [26/Jul/2026:04:30:00 +0000] "GET /search?q=%27+OR+1%3D1-- HTTP/1.1" 403 1240 "http://example.com" "Mozilla/5.0"\n203.0.113.9 - - [26/Jul/2026:04:31:00 +0000] "GET /health HTTP/1.1" 200 512 "-" "curl/8.0"';
const parsed = await api.ingestLogFile(combined, 'access.log');
check('parsed 2 lines from combined log', parsed.length === 2, `got ${parsed.length}`);
check('ingest prepends events', (await api.getLogs()).length === before + 2, `${before}+2`);
const att = parsed.find((e) => e.uri === '/search');
check('combined log classified SQLi', att && att.attackCategory === 'SQLi', att && att.attackCategory);
check('combined log BLOCKED on 403', att && att.action === 'BLOCKED');
check('combined log parsed via NGINX_Combined parser', att && att.logFormat === 'NGINX_Combined', att && att.logFormat);
check('combined log method captured', att && att.method === 'GET', att && att.method);
const ben = parsed.find((e) => e.uri === '/health');
check('benign line ALLOWED', ben && ben.action === 'ALLOWED', ben && ben.action);
check('benign line keeps real status 200', ben && ben.statusCode === 200, ben && ben.statusCode);

const jsonArr = JSON.stringify([
  { clientIp: '5.5.5.5', method: 'GET', uri: '/admin', queryString: "id=1' OR '1'='1", statusCode: 403 },
  { clientIp: '6.6.6.6', method: 'GET', uri: '/', statusCode: 200 },
]);
const parsedJson = await api.ingestLogFile(jsonArr, 'batch.json');
check('JSON array parsed (2)', parsedJson.length === 2, `got ${parsedJson.length}`);
check('JSON arr SQLi classified', parsedJson.find((e) => e.uri === '/admin').attackCategory === 'SQLi');

const ipProfile = (await api.getIpProfiles()).find((p) => p.ip === '5.5.5.5');
check('IP profile recalculated after ingest', ipProfile && ipProfile.attackCount >= 1, JSON.stringify(ipProfile));

let threw = null;
try { await api.ingestLogFile('garbage line without ip or json', 'x.log'); } catch (e) { threw = e; }
check('empty/garbage ingest throws validation ApiError', threw instanceof ApiError && threw.kind === 'validation', String(threw));

await section('RESET');
const reset = await api.resetToSampleLogs();
check('reset returns sample logs', reset.length === logs.length, `${reset.length} vs ${logs.length}`);
check('reset cleared ingested rows', (await api.getLogs()).length === logs.length);
check('reset restored IP profiles', (await api.getIpProfiles()).length === ips.length);
check('reset restored alert rules', (await api.getAlertRules()).length === rules.length);
check('reset restored triggered alerts', (await api.getTriggeredAlerts()).length === alerts.length);

await section('IP STATUS UPDATES');
const p0 = (await api.getIpProfiles())[0];
const updated = await api.updateIpStatus(p0.ip, 'BLOCKED');
check('existing IP status updated', updated.status === 'BLOCKED');
check('persisted to localStorage', JSON.parse(globalThis.localStorage.getItem('sentinelwatch_ips_v1')).find((p) => p.ip === p0.ip).status === 'BLOCKED');
const created = await api.updateIpStatus('9.9.9.9', 'WHITELISTED');
check('new IP created on update', created.ip === '9.9.9.9' && created.status === 'WHITELISTED');

await section('ALERT RULES');
const nr = await api.createAlertRule({ name: 'QA test rule', severity: 'HIGH', category: 'SQLi', condition: 'count>3', enabled: true });
check('rule created with id', typeof nr.id === 'string' && nr.id.startsWith('rule-'));
check('rule triggerCount starts 0', nr.triggerCount === 0);
check('rule createdDate today', nr.createdDate === new Date().toISOString().split('T')[0]);
const toggled = await api.toggleAlertRule(nr.id);
check('toggle flips enabled', toggled.find((r) => r.id === nr.id).enabled === false);

await section('TRIGGERED ALERTS');
const ta = await api.getTriggeredAlerts();
check('alerts sorted desc', ta.every((a, i, arr) => i === 0 || new Date(arr[i - 1].triggeredAt) >= new Date(a.triggeredAt)));
const t0 = ta[0];
const afterUpd = await api.updateAlertStatus(t0.id, 'RESOLVED', 'qa note');
check('alert status updated', afterUpd.find((a) => a.id === t0.id).status === 'RESOLVED');
check('alert notes set', afterUpd.find((a) => a.id === t0.id).notes === 'qa note');

await section('REPLAY ATTACK');
const rpSqli = await api.replayAttack({ method: 'POST', uri: '/api/v1/auth/login', headers: { 'Content-Type': 'application/json' }, body: "username=' OR 1=1--", clientIp: '1.2.3.4' });
check('sqli replay blocked', rpSqli.blocked === true && rpSqli.statusCode === 403);
check('sqli replay categorized SQLi', rpSqli.attackCategory === 'SQLi');
check('sqli replay risk >= 50', rpSqli.riskScore >= 50, `got ${rpSqli.riskScore}`);
check('replay WAF header present', rpSqli.simulatedResponseHeaders['X-WAF-Rule-Match'] !== 'NONE', rpSqli.simulatedResponseHeaders['X-WAF-Rule-Match']);
const rpBenign = await api.replayAttack({ method: 'GET', uri: '/health', headers: {}, body: '', clientIp: '1.2.3.4' });
check('benign replay allowed 200', rpBenign.blocked === false && rpBenign.statusCode === 200);

await section('LIVE SIMULATED EVENT');
const evt = await api.generateLiveSimulatedEvent();
check('live event created', !!evt.id && evt.attackCategory !== 'Benign');
check('live event in log state', (await api.getLogs()).some((e) => e.id === evt.id));
check('live event BLOCKED 403', evt.action === 'BLOCKED' && evt.statusCode === 403);
await api.resetToSampleLogs();
const many = [];
for (let i = 0; i < 250; i++) many.push(await api.generateLiveSimulatedEvent());
check('live engine caps logs at 200', (await api.getLogs()).length === 200, `got ${(await api.getLogs()).length}`);

await section('AI ANALYSIS');
const realFetch = globalThis.fetch;
globalThis.fetch = async () => ({ ok: false, json: async () => ({}) });
const fallback = await api.getAiAnalysis({ uri: '/api/files/download', method: 'GET', clientIp: '1.1.1.1', attackCategory: 'SQLi', severity: 'HIGH', requestBody: '', queryString: '', matchedRules: [{ ruleId: '942100', ruleMessage: 'x', category: 'SQLi', severity: 'HIGH', patternMatched: '', matchedParameter: '' }], country: 'US', id: 'x', timestamp: new Date().toISOString(), headers: {}, statusCode: 403, action: 'BLOCKED', responseSize: 1, userAgent: 'x', attackType: 'x', riskScore: 90, countryCode: 'US', logFormat: 'x' });
check('AI fallback mentions target endpoint', fallback.includes('/api/files/download'));
globalThis.fetch = async () => ({ ok: true, json: async () => ({ analysis: 'REAL_ANALYSIS_MARKER' }) });
const real = await api.getAiAnalysis({ uri: '/x', method: 'GET', clientIp: '1.1.1.1', attackCategory: 'SQLi', severity: 'HIGH', requestBody: '', queryString: '', matchedRules: [{ ruleId: '1', ruleMessage: '', category: 'SQLi', severity: 'HIGH', patternMatched: '', matchedParameter: '' }], country: 'US', id: 'x', timestamp: new Date().toISOString(), headers: {}, statusCode: 403, action: 'BLOCKED', responseSize: 1, userAgent: 'x', attackType: 'x', riskScore: 90, countryCode: 'US', logFormat: 'x' });
check('AI server response used when ok', real === 'REAL_ANALYSIS_MARKER');
globalThis.fetch = realFetch;

await section('PERSISTENCE');
const storeKeys = [...globalThis.localStorage._store.keys()].sort();
check('all 4 storage keys written', ['sentinelwatch_logs_v1', 'sentinelwatch_ips_v1', 'sentinelwatch_rules_v1', 'sentinelwatch_alerts_v1'].every((k) => storeKeys.includes(k)), storeKeys.join(','));
const storedLogs = JSON.parse(globalThis.localStorage.getItem('sentinelwatch_logs_v1'));
check('stored logs serializable + non-empty', Array.isArray(storedLogs) && storedLogs.length > 0);
const storedRules = JSON.parse(globalThis.localStorage.getItem('sentinelwatch_rules_v1'));
await api.createAlertRule({ name: 'PERSIST_RULE', severity: 'LOW', category: 'Scanner / Bot', condition: 'x', enabled: true });
const storedRules2 = JSON.parse(globalThis.localStorage.getItem('sentinelwatch_rules_v1'));
check('stored rules include newly created rule', storedRules2.some((r) => r.name === 'PERSIST_RULE'));

console.log(`\n===== RESULTS: ${pass} passed, ${fail} failed =====`);
process.exit(fail === 0 ? 0 : 1);
