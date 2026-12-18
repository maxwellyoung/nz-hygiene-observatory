import fs from 'node:fs/promises';
import path from 'node:path';
import dns from 'node:dns/promises';
import { fileURLToPath } from 'node:url';
import {
  parseSpf,
  parseDmarc,
  parseCaa,
  parseMtaSts,
  parseMx,
  parseSecurityTxt,
  parseWebHeaders,
  scoreOrganisation,
} from './parsers.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const ROSTER_PATH = path.join(ROOT, 'data', 'roster.json');
const OUTPUT_PATH = path.join(ROOT, 'data', 'latest-scan.json');
const HISTORY_DIR = path.join(ROOT, 'data', 'history');
const TREND_PATH = path.join(HISTORY_DIR, 'trend.json');

const USER_AGENT = 'NZ-Hygiene-Observatory/1.1 (+passive-public-dns-and-rfc9116-check)';
const REQUEST_TIMEOUT_MS = 10000;
const CONCURRENCY = 8;

async function safeDns(fn) {
  try {
    return await fn();
  } catch (err) {
    if (err && ['ENODATA', 'ENOTFOUND', 'NXDOMAIN', 'SERVFAIL', 'EREFUSED', 'ETIMEOUT'].includes(err.code)) {
      return [];
    }
    return [];
  }
}

async function fetchWithTimeout(url, options = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  try {
    const res = await fetch(url, {
      redirect: 'follow',
      signal: controller.signal,
      headers: {
        'user-agent': USER_AGENT,
        accept: options.accept || '*/*',
        ...options.headers,
      },
    });
    const text = await res.text();
    return {
      status: res.status,
      headers: res.headers,
      finalUrl: res.url,
      body: text,
      error: null,
    };
  } catch (err) {
    return {
      status: null,
      headers: {},
      finalUrl: url,
      body: '',
      error: err?.name === 'AbortError' ? 'timeout' : (err?.cause?.code || err?.code || err?.message || 'fetch_error'),
    };
  } finally {
    clearTimeout(timer);
  }
}

async function checkSecurityTxt(domain, nowDate) {
  const candidates = [
    `https://${domain}/.well-known/security.txt`,
    `https://www.${domain}/.well-known/security.txt`,
    `https://${domain}/security.txt`,
    `https://www.${domain}/security.txt`,
  ];

  let bestFallback = null;
  for (const url of candidates) {
    const res = await fetchWithTimeout(url, { accept: 'text/plain, */*;q=0.1' });
    const parsed = parseSecurityTxt({
      status: res.status,
      headers: res.headers,
      body: res.body.slice(0, 16000),
      url: res.finalUrl || url,
    }, nowDate);

    if (['valid', 'valid_no_expiry', 'expired', 'malformed'].includes(parsed.status)) {
      return parsed;
    }

    if (!bestFallback) {
      bestFallback = parsed;
    } else if (parsed.status === 'waf_blocked') {
      bestFallback = parsed;
    } else if (bestFallback.status === 'unreachable' && parsed.status === 'missing') {
      bestFallback = parsed;
    }
  }

  return bestFallback || { status: 'missing', url: candidates[0], contacts: [], policy: null, expires: null, isExpired: false };
}

async function checkWeb(domain) {
  const candidates = [`https://${domain}/`, `https://www.${domain}/`];
  let fallback = null;

  for (const url of candidates) {
    const res = await fetchWithTimeout(url, { accept: 'text/html,application/xhtml+xml,*/*;q=0.8' });
    const parsed = parseWebHeaders({
      status: res.status,
      headers: res.headers,
      finalUrl: res.finalUrl || url,
      bodySnippet: res.body.slice(0, 2500),
      error: res.error,
    });

    if (parsed.status === 'ok') return parsed;
    if (!fallback || (fallback.status === 'unreachable' && parsed.status === 'waf_blocked')) {
      fallback = parsed;
    }
  }

  return fallback;
}

export async function scanOrg(org, nowDate = new Date()) {
  const { domain } = org;
  const [apexTxt, dmarcTxt, caaRaw, mtaStsTxt, mxRaw, securityTxt, web] = await Promise.all([
    safeDns(() => dns.resolveTxt(domain)),
    safeDns(() => dns.resolveTxt(`_dmarc.${domain}`)),
    safeDns(() => dns.resolveCaa(domain)),
    safeDns(() => dns.resolveTxt(`_mta-sts.${domain}`)),
    safeDns(() => dns.resolveMx(domain)),
    checkSecurityTxt(domain, nowDate),
    checkWeb(domain),
  ]);

  const spf = parseSpf(apexTxt);
  const dmarc = parseDmarc(dmarcTxt);
  const caa = parseCaa(caaRaw);
  const mtaSts = parseMtaSts(mtaStsTxt);
  const mx = parseMx(mxRaw);
  const score = scoreOrganisation({ spf, dmarc, caa, mtaSts, securityTxt, web });

  return {
    ...org,
    scannedAt: nowDate.toISOString(),
    spf,
    dmarc,
    caa,
    mtaSts,
    mx,
    securityTxt,
    web,
    score,
  };
}

async function runPool(items, concurrency, worker) {
  const results = new Array(items.length);
  let nextIdx = 0;

  async function next() {
    while (nextIdx < items.length) {
      const i = nextIdx++;
      results[i] = await worker(items[i], i);
    }
  }

  const workers = Array.from({ length: Math.min(concurrency, items.length) }, () => next());
  await Promise.all(workers);
  return results;
}

export function buildSummary(results) {
  const total = results.length;
  const dmarcEnforced = results.filter((r) => r.dmarc.status === 'reject' || r.dmarc.status === 'quarantine').length;
  const dmarcReject = results.filter((r) => r.dmarc.status === 'reject').length;
  const dmarcNone = results.filter((r) => r.dmarc.status === 'none').length;
  const dmarcMissing = results.filter((r) => r.dmarc.status === 'missing').length;
  const spfValid = results.filter((r) => ['strict_fail', 'soft_fail', 'redirect'].includes(r.spf.status)).length;
  const caaPresent = results.filter((r) => r.caa.status === 'present').length;
  const mtaStsPresent = results.filter((r) => r.mtaSts.status === 'present').length;

  const secObservable = results.filter((r) => !['waf_blocked', 'unreachable'].includes(r.securityTxt.status));
  const secValid = results.filter((r) => ['valid', 'valid_no_expiry'].includes(r.securityTxt.status)).length;
  const secExpired = results.filter((r) => r.securityTxt.status === 'expired').length;
  const secMalformed = results.filter((r) => r.securityTxt.status === 'malformed').length;
  const secWafBlocked = results.filter((r) => r.securityTxt.status === 'waf_blocked').length;

  const webObservable = results.filter((r) => r.web.status === 'ok');
  const hstsStrong = webObservable.filter((r) => r.web.hsts.strong).length;
  const cspPresent = webObservable.filter((r) => r.web.csp).length;
  const webWafBlocked = results.filter((r) => r.web.status === 'waf_blocked').length;

  const avgDnsScore = Math.round((results.reduce((a, r) => a + r.score.dnsScore, 0) / total) * 10) / 10;
  const avgNormalizedScore = Math.round((results.reduce((a, r) => a + r.score.normalizedScore, 0) / total) * 10) / 10;

  // MX provider concentration
  const mxCounts = new Map();
  for (const r of results) {
    const p = r.mx?.provider || 'None';
    mxCounts.set(p, (mxCounts.get(p) || 0) + 1);
  }
  const mxProviders = Array.from(mxCounts.entries())
    .map(([provider, count]) => ({ provider, count, pct: Math.round((count / total) * 100) }))
    .sort((a, b) => b.count - a.count);

  const sectorMap = new Map();
  for (const r of results) {
    if (!sectorMap.has(r.sector)) sectorMap.set(r.sector, []);
    sectorMap.get(r.sector).push(r);
  }

  const sectors = Array.from(sectorMap.entries()).map(([sector, rows]) => {
    const n = rows.length;
    const obsSec = rows.filter((r) => !['waf_blocked', 'unreachable'].includes(r.securityTxt.status));
    const obsWeb = rows.filter((r) => r.web.status === 'ok');
    return {
      sector,
      count: n,
      avgScore: Math.round((rows.reduce((a, r) => a + r.score.normalizedScore, 0) / n) * 10) / 10,
      avgDnsPct: Math.round((rows.reduce((a, r) => a + (r.score.dnsScore / r.score.dnsMax) * 100, 0) / n)),
      dmarcEnforced: rows.filter((r) => r.dmarc.status === 'reject' || r.dmarc.status === 'quarantine').length,
      secTxtValid: rows.filter((r) => ['valid', 'valid_no_expiry'].includes(r.securityTxt.status)).length,
      secTxtExpired: rows.filter((r) => r.securityTxt.status === 'expired').length,
      secTxtMalformed: rows.filter((r) => r.securityTxt.status === 'malformed').length,
      secTxtObservable: obsSec.length,
      hstsStrong: obsWeb.filter((r) => r.web.hsts.strong).length,
      webObservable: obsWeb.length,
      caaPresent: rows.filter((r) => r.caa.status === 'present').length,
      mtaStsPresent: rows.filter((r) => r.mtaSts.status === 'present').length,
    };
  }).sort((a, b) => b.avgScore - a.avgScore);

  return {
    total,
    dmarcEnforced,
    dmarcReject,
    dmarcNone,
    dmarcMissing,
    spfValid,
    caaPresent,
    mtaStsPresent,
    secTxtObservable: secObservable.length,
    secTxtValid: secValid,
    secTxtExpired: secExpired,
    secTxtMalformed: secMalformed,
    secTxtWafBlocked: secWafBlocked,
    webObservable: webObservable.length,
    hstsStrong,
    cspPresent,
    webWafBlocked,
    avgDnsScore,
    avgNormalizedScore,
    mxProviders,
    sectors,
  };
}

async function archiveHistory(dateKey, summary) {
  await fs.mkdir(HISTORY_DIR, { recursive: true });
  const snapPath = path.join(HISTORY_DIR, `${dateKey}.json`);
  const point = {
    date: dateKey,
    total: summary.total,
    avgNormalizedScore: summary.avgNormalizedScore,
    dmarcEnforcedPct: Math.round((summary.dmarcEnforced / summary.total) * 100),
    secTxtValidPct: summary.secTxtObservable ? Math.round((summary.secTxtValid / summary.secTxtObservable) * 100) : 0,
    hstsStrongPct: summary.webObservable ? Math.round((summary.hstsStrong / summary.webObservable) * 100) : 0,
    caaPct: Math.round((summary.caaPresent / summary.total) * 100),
    mtaStsPct: Math.round((summary.mtaStsPresent / summary.total) * 100),
  };

  await fs.writeFile(snapPath, JSON.stringify({ date: dateKey, summary }, null, 2) + '\n', 'utf8');

  let trend = [];
  try {
    trend = JSON.parse(await fs.readFile(TREND_PATH, 'utf8'));
    if (!Array.isArray(trend)) trend = [];
  } catch {
    trend = [];
  }
  const idx = trend.findIndex((p) => p.date === dateKey);
  if (idx >= 0) trend[idx] = point;
  else trend.push(point);
  trend.sort((a, b) => a.date.localeCompare(b.date));
  await fs.writeFile(TREND_PATH, JSON.stringify(trend, null, 2) + '\n', 'utf8');
}

function parseArgs(argv) {
  const idx = argv.indexOf('--domain');
  if (idx !== -1 && argv[idx + 1]) {
    const clean = argv[idx + 1].trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '');
    return { singleDomain: clean };
  }
  return { singleDomain: null };
}

async function main() {
  const nowDate = new Date();
  const { singleDomain } = parseArgs(process.argv.slice(2));

  if (singleDomain) {
    console.log(`Running strictly passive check for ${singleDomain}...`);
    const res = await scanOrg({ name: singleDomain, domain: singleDomain, sector: 'Single Check' }, nowDate);
    console.log('\n=== NZ Hygiene Passive Check ===');
    console.log(`Domain:       ${res.domain}`);
    console.log(`Score:        ${res.score.normalizedScore}/100${res.score.partialObservation ? ' (partial HTTP observation)' : ''} [Grade ${res.score.grade}]`);
    console.log(`DMARC:        ${res.dmarc.status}${res.dmarc.record ? ' -> ' + res.dmarc.record : ''}`);
    console.log(`SPF:          ${res.spf.status}${res.spf.duplicate ? ' (DUPLICATE SPF!)' : ''}${res.spf.mechanism ? ' (' + res.spf.mechanism + ')' : ''}`);
    console.log(`CAA:          ${res.caa.status}${res.caa.issuers.length ? ' -> ' + res.caa.issuers.join(', ') : ''}`);
    console.log(`MTA-STS:      ${res.mtaSts.status}`);
    console.log(`Email MX:     ${res.mx.provider}${res.mx.hosts.length ? ' (' + res.mx.hosts[0] + ')' : ''}`);
    console.log(`security.txt: ${res.securityTxt.status}${res.securityTxt.url ? ' -> ' + res.securityTxt.url : ''}`);
    if (res.securityTxt.contacts?.length) console.log(`  Contacts:   ${res.securityTxt.contacts.join(', ')}`);
    if (res.securityTxt.expires) console.log(`  Expires:    ${res.securityTxt.expires}`);
    console.log(`Web headers:  ${res.web.status} (HSTS strong=${res.web.hsts.strong}, CSP=${res.web.csp}, nosniff=${res.web.xContentTypeOptions}, framing=${res.web.frameProtection}, referrer=${res.web.referrerPolicy})`);
    return;
  }

  const roster = JSON.parse(await fs.readFile(ROSTER_PATH, 'utf8'));
  console.log(`Starting strictly passive scan of ${roster.length} NZ organisations (concurrency=${CONCURRENCY})...`);

  let done = 0;
  const results = await runPool(roster, CONCURRENCY, async (org) => {
    const res = await scanOrg(org, nowDate);
    done += 1;
    console.log(
      `[${String(done).padStart(3, ' ')}/${roster.length}] ${org.domain.padEnd(26)} | DMARC:${res.dmarc.status.padEnd(10)} | MX:${res.mx.provider.slice(0, 14).padEnd(14)} | sec.txt:${res.securityTxt.status.padEnd(15)} | web:${res.web.status.padEnd(11)} | ${String(res.score.normalizedScore).padStart(3, ' ')}${res.score.partialObservation ? '*' : ' '}`
    );
    return res;
  });

  const summary = buildSummary(results);
  const dateKey = nowDate.toISOString().slice(0, 10);
  await archiveHistory(dateKey, summary);

  const payload = {
    meta: {
      generatedAt: nowDate.toISOString(),
      dateKey,
      methodology: 'Strictly passive public DNS (TXT SPF, TXT _dmarc, TXT _mta-sts, CAA, MX) and standard HTTPS GET checks for homepage headers and RFC 9116 security.txt. No port scanning, fuzzing, authentication probing, or non-standard paths.',
      totalOrganisations: results.length,
    },
    summary,
    organisations: results,
  };

  await fs.writeFile(OUTPUT_PATH, JSON.stringify(payload, null, 2) + '\n', 'utf8');
  console.log(`\nSaved live scan to ${OUTPUT_PATH} and archived history for ${dateKey}`);
  console.log(JSON.stringify(summary, null, 2));
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
