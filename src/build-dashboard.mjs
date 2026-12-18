import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const SCAN_PATH = path.join(ROOT, 'data', 'latest-scan.json');
const INCIDENTS_PATH = path.join(ROOT, 'data', 'incidents.json');
const OUT_HTML = path.join(ROOT, 'index.html');

function esc(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function pct(num, den) {
  if (!den) return 0;
  return Math.round((num / den) * 100);
}

function renderSectorBars(sectors) {
  return sectors
    .map((s) => {
      const dmarcPct = pct(s.dmarcEnforced, s.count);
      const secPct = s.secTxtObservable ? pct(s.secTxtValid, s.secTxtObservable) : 0;
      const hstsPct = s.webObservable ? pct(s.hstsStrong, s.webObservable) : 0;
      return `
      <div class="sector-row">
        <div class="sector-meta">
          <div class="sector-name">${esc(s.sector)}</div>
          <div class="sector-sub">${s.count} orgs · avg <strong>${s.avgScore}</strong>/100</div>
        </div>
        <div class="sector-bars">
          <div class="bar-line">
            <span class="bar-label">DMARC enforced</span>
            <div class="bar-track"><div class="bar-fill fill-dmarc" style="width:${dmarcPct}%"></div></div>
            <span class="bar-val">${s.dmarcEnforced}/${s.count} (${dmarcPct}%)</span>
          </div>
          <div class="bar-line">
            <span class="bar-label">security.txt valid</span>
            <div class="bar-track"><div class="bar-fill fill-sec" style="width:${secPct}%"></div></div>
            <span class="bar-val">${s.secTxtValid}/${s.secTxtObservable} (${secPct}%)</span>
          </div>
          <div class="bar-line">
            <span class="bar-label">HSTS strong</span>
            <div class="bar-track"><div class="bar-fill fill-hsts" style="width:${hstsPct}%"></div></div>
            <span class="bar-val">${s.hstsStrong}/${s.webObservable} (${hstsPct}%)</span>
          </div>
        </div>
      </div>`;
    })
    .join('\n');
}

function renderMxBars(mxProviders, total) {
  return mxProviders
    .slice(0, 8)
    .map((m) => {
      return `
      <div class="bar-line" style="margin-bottom:7px;">
        <span class="bar-label" style="color:var(--ink);font-weight:500;">${esc(m.provider)}</span>
        <div class="bar-track"><div class="bar-fill fill-mx" style="width:${m.pct}%"></div></div>
        <span class="bar-val">${m.count}/${total} (${m.pct}%)</span>
      </div>`;
    })
    .join('\n');
}

function renderDirectory(organisations) {
  const withSec = organisations
    .filter((o) => ['valid', 'valid_no_expiry', 'expired', 'malformed'].includes(o.securityTxt.status))
    .sort((a, b) => a.name.localeCompare(b.name));

  if (withSec.length === 0) {
    return '<p class="muted">No live RFC 9116 security.txt files observed in this scan.</p>';
  }

  return withSec
    .map((o) => {
      const st = o.securityTxt;
      const badgeClass = st.status === 'expired' || st.status === 'malformed' ? 'badge-warn' : 'badge-ok';
      const badgeText =
        st.status === 'expired'
          ? 'Expired'
          : st.status === 'malformed'
            ? 'Malformed (missing Contact)'
            : st.status === 'valid_no_expiry'
              ? 'Valid (no expiry)'
              : 'Valid';
      const contacts = (st.contacts || []).length
        ? st.contacts.slice(0, 3).map((c) => `<code>${esc(c)}</code>`).join(' ')
        : '<span class="muted">No active Contact: field (commented out or omitted)</span>';
      const policyHtml = st.policy
        ? `<div class="dir-line"><span class="dir-k">Policy:</span> <a href="${esc(st.policy)}" target="_blank" rel="noopener">${esc(st.policy)}</a></div>`
        : '';
      const expHtml = st.expires
        ? `<div class="dir-line"><span class="dir-k">Expires:</span> <code>${esc(st.expires)}</code></div>`
        : '';
      return `
      <div class="dir-card">
        <div class="dir-top">
          <div>
            <strong>${esc(o.name)}</strong>
            <span class="muted">· ${esc(o.sector)}</span>
          </div>
          <span class="badge ${badgeClass}">${badgeText}</span>
        </div>
        <div class="dir-line"><span class="dir-k">File:</span> <a href="${esc(st.url)}" target="_blank" rel="noopener">${esc(st.url)}</a></div>
        <div class="dir-line"><span class="dir-k">Contact:</span> ${contacts}</div>
        ${policyHtml}
        ${expHtml}
      </div>`;
    })
    .join('\n');
}

function renderIncidents(incidentsData) {
  const statsHtml = incidentsData.ncscStats
    .map(
      (s) => `
      <div class="ncsc-stat">
        <div class="ncsc-val">${esc(s.value)}</div>
        <div class="ncsc-label">${esc(s.label)}</div>
        <div class="ncsc-detail">${esc(s.detail)}</div>
      </div>`
    )
    .join('\n');

  const rowsHtml = incidentsData.incidents
    .map(
      (inc) => `
      <article class="incident-card">
        <div class="incident-head">
          <span class="incident-date">${esc(inc.date)}</span>
          <strong>${esc(inc.org)}</strong>
          <span class="chip">${esc(inc.sector)}</span>
        </div>
        <div class="incident-vector">${esc(inc.vector)}</div>
        <p class="incident-impact">${esc(inc.impact)}</p>
        <p class="incident-lesson"><strong>Takeaway:</strong> ${esc(inc.lesson)} <span class="muted">(${esc(inc.source)})</span></p>
      </article>`
    )
    .join('\n');

  return { statsHtml, rowsHtml };
}

function renderGapCallouts(organisations) {
  const dmarcGaps = organisations
    .filter((o) => o.dmarc.status === 'missing' || o.dmarc.status === 'none')
    .sort((a, b) => (a.dmarc.status === 'missing' ? -1 : 1) - (b.dmarc.status === 'missing' ? -1 : 1));

  const brokenSec = organisations.filter((o) => o.securityTxt.status === 'expired' || o.securityTxt.status === 'malformed');

  const dmarcList = dmarcGaps
    .slice(0, 12)
    .map((o) => `<li><strong>${esc(o.name)}</strong> (<code>${esc(o.domain)}</code>, ${esc(o.sector)}): DMARC <code>${esc(o.dmarc.status)}</code></li>`)
    .join('');

  const brokenSecList = brokenSec.length
    ? brokenSec
        .map((o) =>
          o.securityTxt.status === 'expired'
            ? `<li><strong>${esc(o.name)}</strong> (<code>${esc(o.domain)}</code>): expired <code>${esc(o.securityTxt.expires)}</code></li>`
            : `<li><strong>${esc(o.name)}</strong> (<code>${esc(o.domain)}</code>): published file missing active <code>Contact:</code> field</li>`
        )
        .join('')
    : '<li class="muted">None observed in this scan.</li>';

  return `
  <div class="callout-grid">
    <div class="callout-box">
      <h3>Immediate Email-Spoofing Exposure (${dmarcGaps.length} of ${organisations.length})</h3>
      <p class="muted">Domains with no DMARC record or monitor-only (<code>p=none</code>) allow attackers to spoof their exact domain in phishing campaigns.</p>
      <ul class="tight-list">${dmarcList}${dmarcGaps.length > 12 ? `<li class="muted">...and ${dmarcGaps.length - 12} more in the explorer below (filter by DMARC: none / missing).</li>` : ''}</ul>
    </div>
    <div class="callout-box">
      <h3>Broken or Expired RFC 9116 security.txt (${brokenSec.length} observed)</h3>
      <p class="muted">An expired <code>Expires:</code> timestamp or commented-out <code>Contact:</code> breaks automated parsers and signals an unmonitored disclosure channel.</p>
      <ul class="tight-list">${brokenSecList}</ul>
    </div>
  </div>`;
}

async function main() {
  const scan = JSON.parse(await fs.readFile(SCAN_PATH, 'utf8'));
  const incidentsData = JSON.parse(await fs.readFile(INCIDENTS_PATH, 'utf8'));
  const { summary, organisations, meta } = scan;

  const dmarcPct = pct(summary.dmarcEnforced, summary.total);
  const secPct = pct(summary.secTxtValid, summary.secTxtObservable);
  const hstsPct = pct(summary.hstsStrong, summary.webObservable);
  const caaPct = pct(summary.caaPresent, summary.total);
  const mtaPct = pct(summary.mtaStsPresent, summary.total);

  const sectorsList = Array.from(new Set(organisations.map((o) => o.sector)));
  const mxList = summary.mxProviders.map((m) => m.provider);
  const { statsHtml, rowsHtml } = renderIncidents(incidentsData);

  const safeJson = JSON.stringify(organisations).replace(/</g, '\\u003c');
  const scanDateDisplay = new Date(meta.generatedAt).toLocaleString('en-NZ', {
    dateStyle: 'medium',
    timeStyle: 'short',
    timeZone: 'Pacific/Auckland',
  });

  const html = `<!doctype html>
<html lang="en-NZ">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Aotearoa Cyber Hygiene Observatory</title>
  <style>
    :root {
      --bg: #f6f6f3;
      --surface: #ffffff;
      --surface-alt: #f0f0eb;
      --ink: #161614;
      --muted: #5c5c55;
      --border: #dfdfd8;
      --border-strong: #c8c8be;
      --ok: #146c43;
      --ok-bg: #e8f5ee;
      --warn: #9a5b04;
      --warn-bg: #fef4e2;
      --bad: #b42318;
      --bad-bg: #fdeceb;
      --neutral: #475467;
      --neutral-bg: #eef2f6;
      --accent: #0f4c5c;
      --accent-soft: #e6f0f3;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --sans: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    }

    * { box-sizing: border-box; }
    body {
      margin: 0;
      background: var(--bg);
      color: var(--ink);
      font-family: var(--sans);
      font-size: 14px;
      line-height: 1.5;
      -webkit-font-smoothing: antialiased;
    }

    a { color: var(--accent); text-decoration: none; }
    a:hover { text-decoration: underline; }
    code {
      font-family: var(--mono);
      font-size: 12px;
      background: var(--surface-alt);
      padding: 1px 5px;
      border-radius: 4px;
      overflow-wrap: anywhere;
    }

    .wrap {
      max-width: 1220px;
      margin: 0 auto;
      padding: 28px 20px 64px;
    }

    header.hero {
      border-bottom: 1px solid var(--border-strong);
      padding-bottom: 20px;
      margin-bottom: 24px;
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      gap: 16px;
      align-items: flex-end;
    }

    .eyebrow {
      font-family: var(--mono);
      font-size: 11px;
      letter-spacing: 0.08em;
      text-transform: uppercase;
      color: var(--accent);
      font-weight: 600;
      margin-bottom: 6px;
    }

    h1 {
      margin: 0;
      font-size: 28px;
      line-height: 1.15;
      letter-spacing: -0.02em;
    }

    .subtitle {
      margin: 8px 0 0;
      color: var(--muted);
      max-width: 720px;
      font-size: 14px;
    }

    .meta-pill {
      font-family: var(--mono);
      font-size: 11.5px;
      background: var(--surface);
      border: 1px solid var(--border);
      padding: 8px 12px;
      border-radius: 6px;
      color: var(--muted);
      text-align: right;
    }
    .meta-pill strong { color: var(--ink); display: block; font-size: 12px; }

    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(5, minmax(0, 1fr));
      gap: 12px;
      margin-bottom: 26px;
    }
    @media (max-width: 980px) {
      .kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    }
    @media (max-width: 520px) {
      .kpi-grid { grid-template-columns: 1fr; }
    }

    .kpi {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 15px;
    }
    .kpi-label {
      font-size: 11.5px;
      color: var(--muted);
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.03em;
    }
    .kpi-num {
      font-size: 28px;
      font-weight: 700;
      letter-spacing: -0.03em;
      margin: 4px 0 2px;
      font-variant-numeric: tabular-nums;
    }
    .kpi-foot {
      font-size: 11.5px;
      color: var(--muted);
    }

    section { margin-bottom: 32px; }
    h2 {
      font-size: 17px;
      letter-spacing: -0.01em;
      margin: 0 0 12px;
      display: flex;
      align-items: center;
      flex-wrap: wrap;
      gap: 10px;
    }
    h2 .sec-tag {
      font-family: var(--mono);
      font-size: 11px;
      font-weight: 500;
      color: var(--muted);
      background: var(--surface-alt);
      border: 1px solid var(--border);
      padding: 2px 7px;
      border-radius: 99px;
    }

    .two-col {
      display: grid;
      grid-template-columns: 1.65fr 1fr;
      gap: 16px;
      align-items: start;
    }
    @media (max-width: 920px) {
      .two-col { grid-template-columns: 1fr; }
    }

    .panel {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 18px;
    }
    .panel h3 {
      margin: 0 0 10px;
      font-size: 14px;
    }

    .sector-row {
      display: grid;
      grid-template-columns: 195px 1fr;
      gap: 14px;
      padding: 11px 0;
      border-bottom: 1px solid var(--border);
      align-items: center;
    }
    .sector-row:first-child { padding-top: 2px; }
    .sector-row:last-child { border-bottom: 0; padding-bottom: 2px; }
    @media (max-width: 720px) {
      .sector-row { grid-template-columns: 1fr; gap: 8px; }
    }
    .sector-name { font-weight: 600; font-size: 13.5px; }
    .sector-sub { font-size: 12px; color: var(--muted); font-variant-numeric: tabular-nums; }
    .sector-bars { display: flex; flex-direction: column; gap: 5px; }
    .bar-line {
      display: grid;
      grid-template-columns: 122px 1fr 94px;
      gap: 10px;
      align-items: center;
      font-size: 12px;
    }
    .bar-label { color: var(--muted); }
    .bar-track {
      height: 8px;
      background: var(--surface-alt);
      border-radius: 99px;
      overflow: hidden;
    }
    .bar-fill { height: 100%; border-radius: 99px; }
    .fill-dmarc { background: #0f4c5c; }
    .fill-sec { background: #146c43; }
    .fill-hsts { background: #4f46e5; }
    .fill-mx { background: #334155; }
    .bar-val {
      font-family: var(--mono);
      font-size: 11.5px;
      text-align: right;
      color: var(--ink);
      font-variant-numeric: tabular-nums;
    }

    .callout-grid {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 14px;
    }
    @media (max-width: 780px) {
      .callout-grid { grid-template-columns: 1fr; }
    }
    .callout-box {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 16px;
    }
    .callout-box h3 { margin: 0 0 6px; font-size: 14.5px; }
    .tight-list { margin: 10px 0 0; padding-left: 18px; font-size: 12.5px; }
    .tight-list li { margin-bottom: 4px; }

    .controls {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      margin-bottom: 12px;
      align-items: center;
    }
    .controls input, .controls select, .btn {
      font-family: var(--sans);
      font-size: 13px;
      padding: 7px 10px;
      border: 1px solid var(--border-strong);
      border-radius: 6px;
      background: var(--surface);
      color: var(--ink);
    }
    .controls input { min-width: 200px; flex: 1; }
    .btn {
      cursor: pointer;
      font-weight: 600;
      background: var(--surface-alt);
    }
    .btn:hover { background: var(--border); }
    .count-note { font-size: 12px; color: var(--muted); font-family: var(--mono); margin-left: auto; }

    .table-wrap {
      overflow-x: auto;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 12.5px;
    }
    th {
      text-align: left;
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--muted);
      background: var(--surface-alt);
      padding: 10px 10px;
      border-bottom: 1px solid var(--border);
      cursor: pointer;
      user-select: none;
      white-space: nowrap;
    }
    th:hover { color: var(--ink); }
    td {
      padding: 8px 10px;
      border-bottom: 1px solid var(--border);
      vertical-align: middle;
    }
    tr.org-row { cursor: pointer; }
    tr.org-row:hover { background: #fafaf7; }
    tr.detail-row td {
      background: #fafaf7;
      padding: 12px 16px;
      font-size: 12.5px;
      border-bottom: 1px solid var(--border-strong);
    }
    .org-name { font-weight: 600; display: block; }
    .org-dom { font-family: var(--mono); font-size: 11px; color: var(--muted); }

    .badge {
      display: inline-block;
      font-family: var(--mono);
      font-size: 11px;
      font-weight: 600;
      padding: 2px 6px;
      border-radius: 4px;
      white-space: nowrap;
    }
    .badge-ok { color: var(--ok); background: var(--ok-bg); }
    .badge-warn { color: var(--warn); background: var(--warn-bg); }
    .badge-bad { color: var(--bad); background: var(--bad-bg); }
    .badge-neutral { color: var(--neutral); background: var(--neutral-bg); }

    .score-pill {
      font-family: var(--mono);
      font-weight: 700;
      font-size: 12.5px;
      font-variant-numeric: tabular-nums;
      white-space: nowrap;
    }
    .grade-A { color: var(--ok); }
    .grade-B { color: #0f4c5c; }
    .grade-C { color: var(--warn); }
    .grade-D, .grade-F { color: var(--bad); }

    .detail-grid {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 12px;
    }
    @media (max-width: 720px) { .detail-grid { grid-template-columns: 1fr; } }
    .detail-block {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 10px 12px;
    }
    .detail-block h4 {
      margin: 0 0 6px;
      font-size: 11.5px;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--muted);
    }
    .detail-kv { font-size: 12px; margin: 3px 0; }

    .dir-grid {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 12px;
    }
    @media (max-width: 780px) { .dir-grid { grid-template-columns: 1fr; } }
    .dir-card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 14px;
    }
    .dir-top {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 8px;
      margin-bottom: 8px;
    }
    .dir-line { font-size: 12.5px; margin-bottom: 4px; word-break: break-word; }
    .dir-k { color: var(--muted); font-weight: 600; }

    .legal-banner {
      background: #fffbeb;
      border: 1px solid #f5d08a;
      border-radius: 8px;
      padding: 14px 16px;
      margin-bottom: 16px;
      font-size: 13px;
    }
    .legal-banner strong { color: #7c3f00; }

    .ncsc-grid {
      display: grid;
      grid-template-columns: repeat(3, minmax(0, 1fr));
      gap: 12px;
      margin-bottom: 14px;
    }
    @media (max-width: 760px) { .ncsc-grid { grid-template-columns: 1fr; } }
    .ncsc-stat {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 14px;
    }
    .ncsc-val { font-size: 24px; font-weight: 700; font-variant-numeric: tabular-nums; }
    .ncsc-label { font-size: 12.5px; font-weight: 600; margin: 2px 0 4px; }
    .ncsc-detail { font-size: 12px; color: var(--muted); }

    .incident-card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 14px 16px;
      margin-bottom: 10px;
    }
    .incident-head { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-bottom: 4px; }
    .incident-date { font-family: var(--mono); font-size: 12px; color: var(--muted); }
    .chip {
      font-size: 11px;
      font-weight: 600;
      padding: 2px 7px;
      border-radius: 99px;
      background: var(--accent-soft);
      color: var(--accent);
    }
    .incident-vector { font-size: 13px; font-weight: 600; color: var(--bad); margin-bottom: 4px; }
    .incident-impact { margin: 0 0 6px; font-size: 13px; }
    .incident-lesson { margin: 0; font-size: 12.5px; color: var(--ink); }

    .cli-box {
      background: #161614;
      color: #f4f4f0;
      border-radius: 8px;
      padding: 14px 16px;
      font-family: var(--mono);
      font-size: 12.5px;
      overflow-x: auto;
    }
    .cli-box .dim { color: #9a9a90; }

    .muted { color: var(--muted); }
    footer {
      margin-top: 40px;
      padding-top: 18px;
      border-top: 1px solid var(--border);
      font-size: 12px;
      color: var(--muted);
    }
  </style>
</head>
<body>
  <div class="wrap">
    <header class="hero">
      <div>
        <div class="eyebrow">Aotearoa New Zealand · Strictly Passive Public Telemetry</div>
        <h1>NZ Cyber Hygiene Observatory</h1>
        <p class="subtitle">
          Live, reproducible baseline audit of email anti-spoofing (DMARC, SPF, MTA-STS), certificate locks (CAA),
          mail gateway concentration (MX), web security headers, and RFC 9116 <code>security.txt</code> pathways across ${summary.total} New Zealand organisations.
        </p>
      </div>
      <div class="meta-pill">
        <strong>Last passive scan (NZT)</strong>
        ${esc(scanDateDisplay)}
      </div>
    </header>

    <div class="kpi-grid">
      <div class="kpi">
        <div class="kpi-label">DMARC Enforced</div>
        <div class="kpi-num">${dmarcPct}%</div>
        <div class="kpi-foot">${summary.dmarcEnforced}/${summary.total} (${summary.dmarcReject} reject, ${summary.dmarcEnforced - summary.dmarcReject} quarantine; ${summary.dmarcNone} p=none, ${summary.dmarcMissing} missing)</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Valid security.txt</div>
        <div class="kpi-num">${secPct}%</div>
        <div class="kpi-foot">${summary.secTxtValid}/${summary.secTxtObservable} observable (${summary.secTxtExpired} expired, ${summary.secTxtMalformed || 0} malformed; ${summary.secTxtWafBlocked} WAF excluded)</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Strong HSTS (6m+)</div>
        <div class="kpi-num">${hstsPct}%</div>
        <div class="kpi-foot">${summary.hstsStrong}/${summary.webObservable} HTTP-observable (${summary.webWafBlocked} WAF excluded)</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">CAA Cert Locks</div>
        <div class="kpi-num">${caaPct}%</div>
        <div class="kpi-foot">${summary.caaPresent}/${summary.total} restrict TLS cert issuers</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">MTA-STS (Email TLS)</div>
        <div class="kpi-num">${mtaPct}%</div>
        <div class="kpi-foot">${summary.mtaStsPresent}/${summary.total} publish <code>_mta-sts</code></div>
      </div>
    </div>

    <section>
      <h2>Sector Breakdown &amp; Email Gateway Concentration <span class="sec-tag">${summary.sectors.length} sectors · ${summary.total} orgs</span></h2>
      <div class="two-col">
        <div class="panel">
          ${renderSectorBars(summary.sectors)}
        </div>
        <div class="panel">
          <h3>Inbound Mail Concentration (MX Records)</h3>
          <p class="muted" style="font-size:12.5px;margin-top:0;">
            Shared email gateways mean a single upstream outage or misconfiguration ripples across NZ sectors simultaneously.
          </p>
          ${renderMxBars(summary.mxProviders, summary.total)}
        </div>
      </div>
    </section>

    <section>
      <h2>Highest-Leverage Fixes Spotted Today <span class="sec-tag">Actionable basics</span></h2>
      ${renderGapCallouts(organisations)}
    </section>

    <section>
      <h2>Organisation Explorer <span class="sec-tag">Click any row for raw DNS &amp; header evidence</span></h2>
      <div class="controls">
        <input id="search" type="search" placeholder="Search organisation, domain, or MX provider..." />
        <select id="sectorFilter">
          <option value="">All sectors</option>
          ${sectorsList.map((s) => `<option value="${esc(s)}">${esc(s)}</option>`).join('')}
        </select>
        <select id="dmarcFilter">
          <option value="">All DMARC states</option>
          <option value="reject">DMARC: reject</option>
          <option value="quarantine">DMARC: quarantine</option>
          <option value="none">DMARC: none (monitor-only)</option>
          <option value="missing">DMARC: missing</option>
        </select>
        <select id="secFilter">
          <option value="">All security.txt</option>
          <option value="valid_any">security.txt: valid</option>
          <option value="expired">security.txt: expired</option>
          <option value="malformed">security.txt: malformed</option>
          <option value="missing">security.txt: missing</option>
          <option value="waf_blocked">security.txt: WAF-blocked</option>
        </select>
        <select id="mxFilter">
          <option value="">All MX gateways</option>
          ${mxList.map((m) => `<option value="${esc(m)}">${esc(m)}</option>`).join('')}
        </select>
        <button class="btn" id="exportCsvBtn" type="button">Export CSV</button>
        <span class="count-note" id="rowCount"></span>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th data-sort="name">Organisation</th>
              <th data-sort="sector">Sector</th>
              <th data-sort="dmarc">DMARC</th>
              <th data-sort="spf">SPF</th>
              <th data-sort="caa">CAA / STS</th>
              <th data-sort="mx">Mail Gateway</th>
              <th data-sort="sec">security.txt</th>
              <th data-sort="hsts">HSTS / CSP</th>
              <th data-sort="score">Score</th>
            </tr>
          </thead>
          <tbody id="orgTableBody"></tbody>
        </table>
      </div>
      <p class="muted" style="font-size:12px;margin-top:8px;">
        * Asterisk indicates partial HTTP observation (a WAF/bot-challenge blocked automated GETs). Those domains are scored only on observable layers (always including authoritative DNS) so bot protection is never penalized.
      </p>
    </section>

    <section>
      <h2>Live NZ Responsible Disclosure Directory <span class="sec-tag">Auto-discovered from RFC 9116</span></h2>
      <div class="legal-banner">
        <strong>NZ Legal Boundary (Crimes Act 1961, s252):</strong> New Zealand does not have a statutory safe harbour for unauthorized security testing.
        Always verify written scope in a Vulnerability Disclosure Policy (VDP) before active testing. For unresponsive vendors or accidental discoveries, coordinate via
        <strong>NCSC NZ</strong> (<code>disclosures@ncsc.govt.nz</code>) or <strong>NZITF</strong> (<code>disclosure@nzitf.org.nz</code>).
      </div>
      <div class="dir-grid">
        ${renderDirectory(organisations)}
      </div>
    </section>

    <section>
      <h2>2025-2026 NZ Breach &amp; Supply-Chain Ledger <span class="sec-tag">Publicly reported context</span></h2>
      <div class="ncsc-grid">${statsHtml}</div>
      ${rowsHtml}
    </section>

    <section>
      <h2>Check Your Own NZ Domain <span class="sec-tag">Zero-dependency CLI</span></h2>
      <div class="cli-box">
        <span class="dim"># Strictly passive DNS + RFC 9116 security.txt + HTTPS header check for any NZ org or clinic:</span><br />
        npm run check -- yourdomain.co.nz
      </div>
    </section>

    <footer>
      <strong>Methodology &amp; Ethics:</strong> ${esc(meta.methodology)}
      Scoring rubric: DNS &amp; Email Auth (45 pts: DMARC 23, SPF 11, CAA 7, MTA-STS 4) + Responsible Disclosure (25 pts: valid RFC 9116 <code>security.txt</code>) + Transport &amp; Web Headers (30 pts: HTTPS 10, Strong HSTS 8, CSP 5, X-Content-Type-Options 3, Framing Protection 2, Referrer-Policy 2).
      Re-run anytime via <code>npm run all</code>.
    </footer>
  </div>

  <script>
    const DATA = ${safeJson};
    let sortKey = 'score';
    let sortDir = 'desc';
    const expanded = new Set();

    const tbody = document.getElementById('orgTableBody');
    const searchEl = document.getElementById('search');
    const sectorEl = document.getElementById('sectorFilter');
    const dmarcEl = document.getElementById('dmarcFilter');
    const secEl = document.getElementById('secFilter');
    const mxEl = document.getElementById('mxFilter');
    const countEl = document.getElementById('rowCount');
    const exportBtn = document.getElementById('exportCsvBtn');

    function escHtml(s) {
      return String(s ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;');
    }

    function dmarcBadge(d) {
      if (d.status === 'reject') return '<span class="badge badge-ok">reject' + (d.pct < 100 ? ' (' + d.pct + '%)' : '') + '</span>';
      if (d.status === 'quarantine') return '<span class="badge badge-ok">quarantine' + (d.pct < 100 ? ' (' + d.pct + '%)' : '') + '</span>';
      if (d.status === 'none') return '<span class="badge badge-warn">p=none</span>';
      return '<span class="badge badge-bad">missing</span>';
    }

    function spfBadge(s) {
      if (s.duplicate) return '<span class="badge badge-bad">duplicate</span>';
      if (s.status === 'strict_fail') return '<span class="badge badge-ok">-all</span>';
      if (s.status === 'soft_fail') return '<span class="badge badge-ok">~all</span>';
      if (s.status === 'redirect') return '<span class="badge badge-ok">redirect</span>';
      if (s.status === 'weak' || s.status === 'open') return '<span class="badge badge-warn">' + escHtml(s.mechanism || 'weak') + '</span>';
      return '<span class="badge badge-bad">missing</span>';
    }

    function caaStsBadge(c, m) {
      const parts = [];
      parts.push(c.status === 'present' ? '<span class="badge badge-ok">CAA</span>' : '<span class="badge badge-neutral">no CAA</span>');
      if (m && m.status === 'present') parts.push('<span class="badge badge-ok">STS</span>');
      return parts.join(' ');
    }

    function secBadge(st) {
      if (st.status === 'valid') return '<span class="badge badge-ok">valid</span>';
      if (st.status === 'valid_no_expiry') return '<span class="badge badge-ok">valid (no exp)</span>';
      if (st.status === 'expired') return '<span class="badge badge-warn">expired</span>';
      if (st.status === 'malformed') return '<span class="badge badge-warn">malformed</span>';
      if (st.status === 'waf_blocked') return '<span class="badge badge-neutral">WAF blocked</span>';
      if (st.status === 'unreachable') return '<span class="badge badge-neutral">unreachable</span>';
      return '<span class="badge badge-bad">missing</span>';
    }

    function webBadge(w) {
      if (w.status === 'waf_blocked') return '<span class="badge badge-neutral">WAF blocked</span>';
      if (w.status === 'unreachable') return '<span class="badge badge-neutral">unreachable</span>';
      const parts = [];
      if (w.hsts.strong) parts.push('<span class="badge badge-ok">HSTS</span>');
      else if (w.hsts.present) parts.push('<span class="badge badge-warn">HSTS short</span>');
      else parts.push('<span class="badge badge-bad">no HSTS</span>');
      if (w.csp) parts.push('<span class="badge badge-ok">CSP</span>');
      return parts.join(' ');
    }

    function sortVal(o, key) {
      if (key === 'name') return o.name.toLowerCase();
      if (key === 'sector') return o.sector.toLowerCase();
      if (key === 'mx') return (o.mx?.provider || '').toLowerCase();
      if (key === 'dmarc') return { reject: 4, quarantine: 3, none: 2, invalid: 1, missing: 0 }[o.dmarc.status] ?? 0;
      if (key === 'spf') return { strict_fail: 4, soft_fail: 3, redirect: 2, weak: 1, open: 0, missing: 0 }[o.spf.status] ?? 0;
      if (key === 'caa') return (o.caa.status === 'present' ? 2 : 0) + (o.mtaSts?.status === 'present' ? 1 : 0);
      if (key === 'sec') return { valid: 5, valid_no_expiry: 4, expired: 3, malformed: 2, waf_blocked: 1, unreachable: 1, missing: 0 }[o.securityTxt.status] ?? 0;
      if (key === 'hsts') return o.web.status !== 'ok' ? 1 : (o.web.hsts.strong ? 3 : o.web.hsts.present ? 2 : 0);
      return o.score.normalizedScore;
    }

    function getFiltered() {
      const q = searchEl.value.trim().toLowerCase();
      const sector = sectorEl.value;
      const dmarc = dmarcEl.value;
      const sec = secEl.value;
      const mx = mxEl.value;

      return DATA.filter((o) => {
        if (q && !(
          o.name.toLowerCase().includes(q) ||
          o.domain.toLowerCase().includes(q) ||
          o.sector.toLowerCase().includes(q) ||
          (o.mx?.provider || '').toLowerCase().includes(q)
        )) return false;
        if (sector && o.sector !== sector) return false;
        if (dmarc && o.dmarc.status !== dmarc) return false;
        if (mx && (o.mx?.provider || 'None') !== mx) return false;
        if (sec === 'valid_any' && !['valid', 'valid_no_expiry'].includes(o.securityTxt.status)) return false;
        if (sec && sec !== 'valid_any' && o.securityTxt.status !== sec) return false;
        return true;
      }).sort((a, b) => {
        const av = sortVal(a, sortKey);
        const bv = sortVal(b, sortKey);
        if (av < bv) return sortDir === 'asc' ? -1 : 1;
        if (av > bv) return sortDir === 'asc' ? 1 : -1;
        return a.name.localeCompare(b.name);
      });
    }

    function render() {
      const filtered = getFiltered();
      countEl.textContent = filtered.length + ' of ' + DATA.length + ' shown';

      const rows = [];
      for (const o of filtered) {
        const isOpen = expanded.has(o.domain);
        rows.push(
          '<tr class="org-row" data-domain="' + escHtml(o.domain) + '">' +
            '<td><span class="org-name">' + escHtml(o.name) + '</span><span class="org-dom">' + escHtml(o.domain) + '</span></td>' +
            '<td>' + escHtml(o.sector) + '</td>' +
            '<td>' + dmarcBadge(o.dmarc) + '</td>' +
            '<td>' + spfBadge(o.spf) + '</td>' +
            '<td>' + caaStsBadge(o.caa, o.mtaSts) + '</td>' +
            '<td>' + escHtml(o.mx?.provider || 'None') + '</td>' +
            '<td>' + secBadge(o.securityTxt) + '</td>' +
            '<td>' + webBadge(o.web) + '</td>' +
            '<td><span class="score-pill grade-' + o.score.grade + '">' + o.score.normalizedScore + (o.score.partialObservation ? '*' : '') + ' (' + o.score.grade + ')</span></td>' +
          '</tr>'
        );

        if (isOpen) {
          rows.push(
            '<tr class="detail-row"><td colspan="9">' +
              '<div class="detail-grid">' +
                '<div class="detail-block">' +
                  '<h4>DNS &amp; Email Auth (' + o.score.dnsScore + '/' + o.score.dnsMax + ')</h4>' +
                  '<div class="detail-kv"><strong>DMARC:</strong> ' + (o.dmarc.record ? '<code>' + escHtml(o.dmarc.record) + '</code>' : '<span class="muted">No _dmarc TXT record</span>') + '</div>' +
                  '<div class="detail-kv"><strong>SPF:</strong> ' + (o.spf.record ? '<code>' + escHtml(o.spf.record) + '</code>' : '<span class="muted">No SPF TXT record</span>') + '</div>' +
                  '<div class="detail-kv"><strong>CAA:</strong> ' + (o.caa.issuers.length ? o.caa.issuers.map((i) => '<code>' + escHtml(i) + '</code>').join(' ') : '<span class="muted">No CAA restrictions</span>') + '</div>' +
                  '<div class="detail-kv"><strong>MTA-STS:</strong> ' + (o.mtaSts?.record ? '<code>' + escHtml(o.mtaSts.record) + '</code>' : '<span class="muted">Not published</span>') + '</div>' +
                  '<div class="detail-kv"><strong>MX Hosts:</strong> ' + (o.mx?.hosts?.length ? o.mx.hosts.map((h) => '<code>' + escHtml(h) + '</code>').join(' ') : '<span class="muted">None</span>') + '</div>' +
                '</div>' +
                '<div class="detail-block">' +
                  '<h4>Disclosure &amp; Web Headers</h4>' +
                  '<div class="detail-kv"><strong>security.txt:</strong> ' + escHtml(o.securityTxt.status) + (o.securityTxt.url ? ' · <code>' + escHtml(o.securityTxt.url) + '</code>' : '') + '</div>' +
                  (o.securityTxt.contacts && o.securityTxt.contacts.length ? '<div class="detail-kv"><strong>Contacts:</strong> ' + o.securityTxt.contacts.map((c) => '<code>' + escHtml(c) + '</code>').join(' ') + '</div>' : '') +
                  (o.securityTxt.expires ? '<div class="detail-kv"><strong>Expires:</strong> <code>' + escHtml(o.securityTxt.expires) + '</code></div>' : '') +
                  '<div class="detail-kv"><strong>Web status:</strong> ' + escHtml(o.web.status) + (o.web.finalUrl ? ' · <code>' + escHtml(o.web.finalUrl) + '</code>' : '') + '</div>' +
                  '<div class="detail-kv"><strong>Headers:</strong> HSTS max-age=' + escHtml(o.web.hsts.maxAge) + ' · CSP=' + (o.web.csp ? 'yes' : 'no') + ' · nosniff=' + (o.web.xContentTypeOptions ? 'yes' : 'no') + ' · framing=' + (o.web.frameProtection ? 'yes' : 'no') + ' · referrer=' + (o.web.referrerPolicy ? 'yes' : 'no') + '</div>' +
                '</div>' +
              '</div>' +
            '</td></tr>'
          );
        }
      }

      tbody.innerHTML = rows.join('');
    }

    function exportCsv() {
      const rows = getFiltered();
      const header = ['name', 'domain', 'sector', 'dmarc', 'spf', 'caa', 'mta_sts', 'mx_provider', 'security_txt', 'web_status', 'hsts_strong', 'csp', 'score', 'partial_observation', 'grade'];
      const csvLines = [header.join(',')];
      for (const o of rows) {
        const vals = [
          o.name,
          o.domain,
          o.sector,
          o.dmarc.status,
          o.spf.status,
          o.caa.status,
          o.mtaSts?.status || 'missing',
          o.mx?.provider || 'None',
          o.securityTxt.status,
          o.web.status,
          o.web.hsts?.strong ? 'yes' : 'no',
          o.web.csp ? 'yes' : 'no',
          o.score.normalizedScore,
          o.score.partialObservation ? 'yes' : 'no',
          o.score.grade,
        ].map((v) => '"' + String(v ?? '').replace(/"/g, '""') + '"');
        csvLines.push(vals.join(','));
      }
      const blob = new Blob([csvLines.join('\\n')], { type: 'text/csv;charset=utf-8;' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'nz-hygiene-observatory.csv';
      a.click();
      URL.revokeObjectURL(url);
    }

    tbody.addEventListener('click', (e) => {
      const tr = e.target.closest('tr.org-row');
      if (!tr) return;
      const dom = tr.getAttribute('data-domain');
      if (expanded.has(dom)) expanded.delete(dom);
      else expanded.add(dom);
      render();
    });

    document.querySelectorAll('th[data-sort]').forEach((th) => {
      th.addEventListener('click', () => {
        const key = th.getAttribute('data-sort');
        if (sortKey === key) sortDir = sortDir === 'asc' ? 'desc' : 'asc';
        else {
          sortKey = key;
          sortDir = ['name', 'sector', 'mx'].includes(key) ? 'asc' : 'desc';
        }
        render();
      });
    });

    exportBtn.addEventListener('click', exportCsv);
    [searchEl, sectorEl, dmarcEl, secEl, mxEl].forEach((el) => el.addEventListener('input', render));
    render();
  </script>
</body>
</html>
`;

  await fs.writeFile(OUT_HTML, html, 'utf8');
  console.log(`Built standalone dashboard at ${OUT_HTML} (${Math.round(html.length / 1024)} KB)`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
