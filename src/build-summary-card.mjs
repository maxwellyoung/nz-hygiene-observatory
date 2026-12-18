import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const SCAN_PATH = path.join(ROOT, 'data', 'latest-scan.json');
const OUT_VISUAL = path.join(ROOT, 'summary-visual.html');

function esc(s) {
  return String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function pct(a, b) {
  return b ? Math.round((a / b) * 100) : 0;
}

async function main() {
  const scan = JSON.parse(await fs.readFile(SCAN_PATH, 'utf8'));
  const { summary } = scan;

  const dmarcPct = pct(summary.dmarcEnforced, summary.total);
  const secPct = pct(summary.secTxtValid, summary.secTxtObservable);
  const hstsPct = pct(summary.hstsStrong, summary.webObservable);
  const caaPct = pct(summary.caaPresent, summary.total);
  const mtaPct = pct(summary.mtaStsPresent, summary.total);

  const sectorRows = summary.sectors
    .map((s) => {
      const dp = pct(s.dmarcEnforced, s.count);
      const sp = pct(s.secTxtValid, s.secTxtObservable);
      const hp = pct(s.hstsStrong, s.webObservable);
      return `
      <div class="row">
        <div class="row-head">
          <span class="row-name">${esc(s.sector)} <span class="cnt">(${s.count})</span></span>
          <span class="row-score">${s.avgScore} / 100</span>
        </div>
        <div class="bars">
          <div class="bar-item">
            <span class="lbl">DMARC</span>
            <div class="track"><div class="fill c1" style="width:${dp}%"></div></div>
            <span class="val">${s.dmarcEnforced}/${s.count}</span>
          </div>
          <div class="bar-item">
            <span class="lbl">security.txt</span>
            <div class="track"><div class="fill c2" style="width:${sp}%"></div></div>
            <span class="val">${s.secTxtValid}/${s.secTxtObservable}</span>
          </div>
          <div class="bar-item">
            <span class="lbl">HSTS 6m+</span>
            <div class="track"><div class="fill c3" style="width:${hp}%"></div></div>
            <span class="val">${s.hstsStrong}/${s.webObservable}</span>
          </div>
        </div>
      </div>`;
    })
    .join('');

  const mxRows = summary.mxProviders
    .slice(0, 6)
    .map(
      (m) => `
      <div class="mx-item">
        <span class="mx-name">${esc(m.provider)}</span>
        <div class="track"><div class="fill c4" style="width:${m.pct}%"></div></div>
        <span class="mx-val">${m.count} (${m.pct}%)</span>
      </div>`
    )
    .join('');

  const html = `<!doctype html>
<html lang="en-NZ">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <style>
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: var(--font-sans, -apple-system, BlinkMacSystemFont, sans-serif);
      color: var(--foreground, #161614);
      font-size: 13px;
      line-height: 1.45;
    }
    .grid {
      display: grid;
      grid-template-columns: repeat(5, minmax(0, 1fr));
      gap: 8px;
      margin-bottom: 12px;
    }
    @media (max-width: 600px) {
      .grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    }
    .card {
      background: var(--card, #ffffff);
      border: 1px solid var(--border, #e2e2dc);
      border-radius: var(--radius, 8px);
      padding: 13px 14px;
    }
    .k-lbl {
      font-size: 10.5px;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--muted-foreground, #64645e);
      font-weight: 600;
    }
    .k-num {
      font-size: 22px;
      font-weight: 700;
      letter-spacing: -0.02em;
      margin: 2px 0;
      font-variant-numeric: tabular-nums;
    }
    .k-sub {
      font-size: 11px;
      color: var(--muted-foreground, #64645e);
    }
    .section-title {
      font-size: 11.5px;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--muted-foreground, #64645e);
      margin: 0 0 9px;
    }
    .row {
      padding: 8px 0;
      border-top: 1px solid var(--border, #e2e2dc);
    }
    .row:first-of-type { border-top: 0; padding-top: 0; }
    .row:last-of-type { padding-bottom: 0; }
    .row-head {
      display: flex;
      justify-content: space-between;
      align-items: baseline;
      margin-bottom: 4px;
    }
    .row-name { font-weight: 600; font-size: 13px; }
    .cnt { font-weight: 400; color: var(--muted-foreground, #64645e); font-size: 11.5px; }
    .row-score {
      font-family: var(--font-mono, monospace);
      font-size: 11.5px;
      color: var(--muted-foreground, #64645e);
      font-variant-numeric: tabular-nums;
    }
    .bars {
      display: grid;
      grid-template-columns: repeat(3, minmax(0, 1fr));
      gap: 10px;
    }
    @media (max-width: 560px) {
      .bars { grid-template-columns: 1fr; gap: 4px; }
    }
    .bar-item {
      display: grid;
      grid-template-columns: 72px 1fr 38px;
      gap: 6px;
      align-items: center;
      font-size: 11.5px;
    }
    .lbl { color: var(--muted-foreground, #64645e); }
    .track {
      height: 7px;
      background: var(--secondary, #ecece7);
      border-radius: 99px;
      overflow: hidden;
    }
    .fill { height: 100%; border-radius: 99px; }
    .c1 { background: var(--chart-1, #0f4c5c); }
    .c2 { background: var(--chart-2, #146c43); }
    .c3 { background: var(--chart-3, #4f46e5); }
    .c4 { background: var(--chart-4, #64748b); }
    .val {
      font-family: var(--font-mono, monospace);
      font-size: 11px;
      text-align: right;
      font-variant-numeric: tabular-nums;
    }
    .mx-card { margin-top: 12px; }
    .mx-grid {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 8px 18px;
    }
    @media (max-width: 560px) {
      .mx-grid { grid-template-columns: 1fr; }
    }
    .mx-item {
      display: grid;
      grid-template-columns: 120px 1fr 62px;
      gap: 8px;
      align-items: center;
      font-size: 12px;
    }
    .mx-name { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    .mx-val {
      font-family: var(--font-mono, monospace);
      font-size: 11px;
      text-align: right;
      color: var(--muted-foreground, #64645e);
      font-variant-numeric: tabular-nums;
    }
  </style>
</head>
<body>
  <div class="grid">
    <div class="card">
      <div class="k-lbl">DMARC Enforced</div>
      <div class="k-num">${dmarcPct}%</div>
      <div class="k-sub">${summary.dmarcEnforced}/${summary.total} (${summary.dmarcNone} p=none)</div>
    </div>
    <div class="card">
      <div class="k-lbl">Valid security.txt</div>
      <div class="k-num">${secPct}%</div>
      <div class="k-sub">${summary.secTxtValid}/${summary.secTxtObservable} obs.</div>
    </div>
    <div class="card">
      <div class="k-lbl">Strong HSTS</div>
      <div class="k-num">${hstsPct}%</div>
      <div class="k-sub">${summary.hstsStrong}/${summary.webObservable} obs.</div>
    </div>
    <div class="card">
      <div class="k-lbl">CAA Cert Locks</div>
      <div class="k-num">${caaPct}%</div>
      <div class="k-sub">${summary.caaPresent}/${summary.total} domains</div>
    </div>
    <div class="card">
      <div class="k-lbl">MTA-STS</div>
      <div class="k-num">${mtaPct}%</div>
      <div class="k-sub">${summary.mtaStsPresent}/${summary.total} domains</div>
    </div>
  </div>

  <div class="card">
    <div class="section-title">Expanded Live Baseline Across 8 NZ Sectors (${summary.total} Organisations)</div>
    ${sectorRows}
  </div>

  <div class="card mx-card">
    <div class="section-title">Inbound Mail Gateway Concentration (MX Records)</div>
    <div class="mx-grid">${mxRows}</div>
  </div>
</body>
</html>
`;

  await fs.writeFile(OUT_VISUAL, html, 'utf8');
  console.log(`Built T3 inline summary visual at ${OUT_VISUAL}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
