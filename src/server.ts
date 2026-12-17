import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { auditAddress, buildAuditReport } from './analyzer.js';
import { scanDescriptor } from './descriptor.js';
import { EsploraClient } from './esplora.js';
import { formatHtmlReport, formatMarkdownReport } from './report.js';
import { scanXpub } from './xpub.js';
import type { AuditResult } from './types.js';

export interface ServeOptions {
  port: number;
  apiUrl?: string;
  version: string;
}

interface AuditRequestBody {
  addresses?: string[];
  xpubs?: string[];
  descriptors?: string[];
  txids?: string[];
  gapLimit?: number;
  apiUrl?: string;
}

function readJsonBody(req: IncomingMessage): Promise<AuditRequestBody> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => chunks.push(chunk));
    req.on('end', () => {
      try {
        const raw = Buffer.concat(chunks).toString('utf8').trim();
        resolve(raw ? (JSON.parse(raw) as AuditRequestBody) : {});
      } catch (err) {
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function renderWebUiHtml(defaultApiUrl: string, version: string): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>btc-quantum-audit — Local Scanner</title>
  <style>
    * { box-sizing: border-box; }
    body { font-family: "Open Sans", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0b1120; color: #e2e8f0; margin: 0; padding: 0; }
    .topbar { background: #162032; border-bottom: 1px solid #2a3950; padding: 14px 32px; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; }
    .topbar h1 { margin: 0; color: #f8fafc; font-size: 20px; }
    .topbar .subtitle { color: #94a3b8; font-size: 13px; margin-top: 2px; }
    .topbar-pill { background: #0f172a; border: 1px solid #334155; color: #38bdf8; padding: 6px 12px; border-radius: 6px; font-size: 12px; font-family: ui-monospace, Consolas, monospace; }
    .container { max-width: 1600px; margin: 0 auto; padding: 24px 32px; }
    .widget { background: #162032; border: 1px solid #2a3950; border-radius: 6px; margin-bottom: 24px; overflow: hidden; }
    .widget-header { background: #1c283d; border-bottom: 1px solid #2a3950; padding: 10px 18px; font-size: 13px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; color: #cbd5e1; }
    .widget-body { padding: 18px; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 16px; }
    label { display: block; font-size: 12px; font-weight: 600; color: #cbd5e1; margin-bottom: 6px; text-transform: uppercase; letter-spacing: 0.03em; }
    textarea, input { width: 100%; background: #0b1120; color: #f8fafc; border: 1px solid #3b4b63; border-radius: 6px; padding: 10px 12px; font-family: ui-monospace, Consolas, monospace; font-size: 13px; }
    textarea:focus, input:focus { outline: none; border-color: #38bdf8; }
    textarea { min-height: 96px; resize: vertical; }
    .row { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-top: 16px; }
    button { border: none; border-radius: 6px; padding: 9px 16px; font-weight: 600; font-size: 13px; cursor: pointer; }
    .btn-primary { background: #2563eb; color: #ffffff; }
    .btn-primary:hover { background: #1d4ed8; }
    .btn-primary:disabled { opacity: 0.6; cursor: wait; }
    .btn-secondary { background: #2a3950; color: #e2e8f0; }
    .btn-secondary:hover { background: #3b4b63; }
    .status { font-size: 13px; color: #94a3b8; margin-left: auto; }
    .error-box { background: #450a0a; border: 1px solid #dc2626; color: #fecaca; padding: 12px 16px; border-radius: 6px; margin-bottom: 20px; display: none; }
    .kpis { display: grid; grid-template-columns: repeat(4, minmax(140px, 1fr)) minmax(300px, 2fr); gap: 16px; margin-bottom: 20px; }
    @media (max-width: 1024px) { .kpis { grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); } }
    .kpi { background: #162032; border: 1px solid #2a3950; border-top: 3px solid #334155; border-radius: 6px; padding: 16px 18px; min-width: 0; }
    .kpi.kpi-crit { border-top-color: #ef4444; } .kpi.kpi-high { border-top-color: #f97316; } .kpi.kpi-low { border-top-color: #22c55e; } .kpi.kpi-info { border-top-color: #38bdf8; }
    .kpi-label { font-size: 11px; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.06em; font-weight: 600; }
    .kpi-val { font-size: 24px; font-weight: 700; margin-top: 8px; font-variant-numeric: tabular-nums; white-space: nowrap; }
    .kpi-sub { font-size: 12px; color: #94a3b8; margin-top: 4px; font-family: ui-monospace, Consolas, monospace; }
    .c-crit { color: #f87171; } .c-high { color: #fb923c; } .c-low { color: #4ade80; } .c-info { color: #38bdf8; }
    .privacy-banner { background: #451a03; border: 1px solid #d97706; color: #fde68a; padding: 12px 16px; border-radius: 6px; margin-bottom: 20px; font-size: 13px; }
    table { width: 100%; border-collapse: collapse; background: #111827; border: 1px solid #2a3950; border-radius: 6px; overflow: hidden; margin-bottom: 24px; }
    th, td { padding: 12px 14px; border-bottom: 1px solid #1f2937; text-align: left; font-size: 14px; }
    th { background: #1c283d; color: #cbd5e1; font-weight: 600; font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; }
    .num { text-align: right; }
    .mono { font-family: ui-monospace, Consolas, monospace; word-break: break-all; }
    .target-link { color: #38bdf8; text-decoration: none; }
    .target-link:hover { text-decoration: underline; }
    .badge { padding: 3px 8px; border-radius: 4px; font-weight: 700; font-size: 11px; letter-spacing: 0.03em; }
    .badge-critical { background: #7f1d1d; color: #fecaca; }
    .badge-high { background: #7c2d12; color: #fed7aa; }
    .badge-low { background: #14532d; color: #bbf7d0; }
    .badge-info { background: #0c4a6e; color: #bae6fd; }
    .exposed-yes { color: #f87171; font-weight: 700; }
    .exposed-no { color: #4ade80; font-weight: 700; }
    .rec-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(460px, 1fr)); gap: 14px; }
    .rec-card { background: #162032; border: 1px solid #2a3950; border-radius: 6px; padding: 14px 16px; }
    .rec-card h4 { margin: 0 0 8px; color: #f8fafc; font-size: 14px; }
    .rec-card p { margin: 4px 0; font-size: 13px; color: #cbd5e1; line-height: 1.5; }
  </style>
</head>
<body>
  <div class="topbar">
    <div>
      <h1>btc-quantum-audit v${version} — Live Local Scanner</h1>
      <div class="subtitle">Zero-private-key Bitcoin Quantum Readiness audit. Queries real on-chain data via Esplora/Mempool API (or your self-hosted node).</div>
    </div>
    <div class="topbar-pill">MIT Open Source | Local Mode</div>
  </div>

  <div class="container">
    <div class="widget">
      <div class="widget-header">Scan Targets &amp; Node Configuration</div>
      <div class="widget-body">
        <div class="grid">
          <div>
            <label for="addresses">Public Addresses (one per line)</label>
            <textarea id="addresses" placeholder="bc1q...&#10;bc1p...&#10;1A1z..."></textarea>
          </div>
          <div>
            <label for="xpubs">Extended Public Keys (xpub / ypub / zpub)</label>
            <textarea id="xpubs" placeholder="zpub... (derives 0/* and 1/* locally; xprv/zprv rejected)"></textarea>
          </div>
          <div>
            <label for="descriptors">Output Descriptors (wpkh / wsh / tr + NUMS)</label>
            <textarea id="descriptors" placeholder="tr(50929b74c1...,pk(xpub.../0/*))&#10;wpkh([deadbeef/84h/0h/0h]xpub.../<0;1>/*)"></textarea>
          </div>
          <div>
            <label for="txids">Transaction IDs (for raw P2PK / P2MS outputs)</label>
            <textarea id="txids" placeholder="4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b"></textarea>
          </div>
        </div>

        <div class="grid" style="margin-top: 14px;">
          <div>
            <label for="apiUrl">Esplora / Mempool API Endpoint</label>
            <input id="apiUrl" type="text" value="${defaultApiUrl}" />
          </div>
          <div>
            <label for="gapLimit">Gap Limit (for xpub/zpub)</label>
            <input id="gapLimit" type="number" min="1" max="100" value="20" />
          </div>
        </div>

        <div class="row">
          <button id="runBtn" class="btn-primary">Run Real Audit</button>
          <button id="sampleBtn" class="btn-secondary" type="button">Load Mainnet Examples</button>
          <button id="dlJsonBtn" class="btn-secondary" type="button" style="display:none;">Download JSON</button>
          <button id="dlMdBtn" class="btn-secondary" type="button" style="display:none;">Download Markdown</button>
          <span id="statusText" class="status">Ready.</span>
        </div>
      </div>
    </div>

    <div id="errorBox" class="error-box"></div>
    <div id="resultsRoot"></div>
  </div>

  <script>
    const addrEl = document.getElementById('addresses');
    const xpubEl = document.getElementById('xpubs');
    const descEl = document.getElementById('descriptors');
    const txidEl = document.getElementById('txids');
    const apiEl = document.getElementById('apiUrl');
    const gapEl = document.getElementById('gapLimit');
    const runBtn = document.getElementById('runBtn');
    const sampleBtn = document.getElementById('sampleBtn');
    const dlJsonBtn = document.getElementById('dlJsonBtn');
    const dlMdBtn = document.getElementById('dlMdBtn');
    const statusText = document.getElementById('statusText');
    const errorBox = document.getElementById('errorBox');
    const resultsRoot = document.getElementById('resultsRoot');
    let lastPayload = null;

    function loadExamples() {
      addrEl.value = [
        'bc1qgdjqv0av3q56jvd82tkdjpy7gdp9ut8tlqmgrpmv24sq90ecnvqqjwvw97',
        'bc1p5d7rjq7g6rdk2yhzks9smlaqtedr4dekq08ge8ztwac72sfr9rusxg3297',
        '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa',
        '3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy'
      ].join('\\n');
      xpubEl.value = '';
      descEl.value = '';
      txidEl.value = '4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b';
    }

    function esc(s) {
      return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
    }

    function explorerLink(target) {
      const clean = target.replace(/^\\[\\d+\\/\\d+\\]\\s*/, '').trim();
      if (/^(1|3|bc1|tb1|bcrt1|m|n|2)[a-zA-Z0-9]{20,}$/.test(clean)) {
        return 'https://mempool.space/address/' + encodeURIComponent(clean);
      }
      return null;
    }

    function downloadFile(filename, content, mime) {
      const blob = new Blob([content], { type: mime });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      a.click();
      URL.revokeObjectURL(url);
    }

    function renderReport(report) {
      const s = report.summary;
      const exposedBtc = (s.exposedBalanceSats / 1e8).toLocaleString('en-US', { maximumFractionDigits: 8 });
      const privacyHtml = report.privacyWarning
        ? '<div class="privacy-banner"><strong>Privacy Notice:</strong> ' + esc(report.privacyWarning) + '</div>'
        : '';

      const rowsHtml = report.results.map(r => {
        const badgeClass = r.riskLevel === 'CRITICAL' ? 'badge-critical' : r.riskLevel === 'HIGH' ? 'badge-high' : r.riskLevel === 'LOW' ? 'badge-low' : 'badge-info';
        const link = explorerLink(r.target);
        const targetCell = link
          ? '<a class="target-link" href="' + link + '" target="_blank" rel="noopener noreferrer">' + esc(r.target) + '</a>'
          : esc(r.target);
        return '<tr>' +
          '<td class="mono">' + targetCell + '</td>' +
          '<td class="mono">' + esc(r.scriptType) + '</td>' +
          '<td><span class="badge ' + badgeClass + '">' + esc(r.riskLevel) + '</span></td>' +
          '<td class="' + (r.publicKeyExposed ? 'exposed-yes' : 'exposed-no') + '">' + (r.publicKeyExposed ? 'YES' : 'NO') + '</td>' +
          '<td class="num mono">' + r.balanceSats.toLocaleString('en-US') + '</td>' +
          '<td class="num mono">' + r.spentTxoCount + '</td>' +
        '</tr>';
      }).join('');

      const recsHtml = report.results.map(r =>
        '<div class="rec-card">' +
          '<h4><span class="mono">' + esc(r.target) + '</span> (' + esc(r.scriptType) + ' - ' + esc(r.riskLevel) + ')</h4>' +
          '<p><strong>Reason:</strong> ' + esc(r.exposureReason) + '</p>' +
          '<p><strong>Action:</strong> ' + esc(r.recommendation) + '</p>' +
        '</div>'
      ).join('');

      resultsRoot.innerHTML =
        '<div class="kpis">' +
          '<div class="kpi kpi-info"><div class="kpi-label">Total Scanned</div><div class="kpi-val c-info">' + s.totalScanned + '</div></div>' +
          '<div class="kpi kpi-crit"><div class="kpi-label">Critical Risk</div><div class="kpi-val c-crit">' + s.criticalCount + '</div></div>' +
          '<div class="kpi kpi-high"><div class="kpi-label">High Risk</div><div class="kpi-val c-high">' + s.highCount + '</div></div>' +
          '<div class="kpi kpi-low"><div class="kpi-label">Low Risk</div><div class="kpi-val c-low">' + s.lowCount + '</div></div>' +
          '<div class="kpi kpi-crit"><div class="kpi-label">Exposed Balance (BTC)</div><div class="kpi-val c-crit">' + exposedBtc + ' BTC</div><div class="kpi-sub">' + s.exposedBalanceSats.toLocaleString('en-US') + ' sats</div></div>' +
        '</div>' +
        privacyHtml +
        '<table><thead><tr><th>Target (click to verify on mempool.space)</th><th>Script Type</th><th>Risk</th><th>Pubkey Exposed</th><th class="num">Balance (sats)</th><th class="num">Spent TXOs</th></tr></thead><tbody>' + rowsHtml + '</tbody></table>' +
        '<h2>Recommendations</h2>' +
        '<div class="rec-grid">' + recsHtml + '</div>';
    }

    async function runAudit() {
      errorBox.style.display = 'none';
      runBtn.disabled = true;
      statusText.textContent = 'Querying blockchain data...';
      try {
        const splitLines = v => v.split(/\\r?\\n|,/).map(x => x.trim()).filter(Boolean);
        const splitDescLines = v => v.split(/\\r?\\n/).map(x => x.trim()).filter(Boolean);
        const res = await fetch('/api/audit', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            addresses: splitLines(addrEl.value),
            xpubs: splitLines(xpubEl.value),
            descriptors: splitDescLines(descEl.value),
            txids: splitLines(txidEl.value),
            gapLimit: Number(gapEl.value) || 20,
            apiUrl: apiEl.value.trim() || undefined,
          }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Audit failed');
        lastPayload = data;
        renderReport(data.report);
        dlJsonBtn.style.display = 'inline-block';
        dlMdBtn.style.display = 'inline-block';
        statusText.textContent = 'Completed at ' + new Date().toLocaleTimeString();
      } catch (err) {
        errorBox.textContent = err.message || String(err);
        errorBox.style.display = 'block';
        statusText.textContent = 'Failed.';
      } finally {
        runBtn.disabled = false;
      }
    }

    sampleBtn.addEventListener('click', () => { loadExamples(); runAudit(); });
    runBtn.addEventListener('click', runAudit);
    dlJsonBtn.addEventListener('click', () => {
      if (lastPayload) downloadFile('btc-quantum-audit.json', JSON.stringify(lastPayload.report, null, 2), 'application/json');
    });
    dlMdBtn.addEventListener('click', () => {
      if (lastPayload) downloadFile('btc-quantum-audit.md', lastPayload.markdown, 'text/markdown');
    });

    loadExamples();
    runAudit();
  </script>
</body>
</html>`;
}

export function startAuditServer(options: ServeOptions): void {
  const defaultApiUrl = (options.apiUrl ?? 'https://mempool.space/api').replace(/\/+$/, '');

  const server = createServer(async (req: IncomingMessage, res: ServerResponse) => {
    try {
      if (req.method === 'GET' && (req.url === '/' || req.url === '/index.html')) {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(renderWebUiHtml(defaultApiUrl, options.version));
        return;
      }

      if (req.method === 'POST' && req.url === '/api/audit') {
        const body = await readJsonBody(req);
        const addresses = [...new Set(body.addresses ?? [])];
        const xpubs = [...new Set(body.xpubs ?? [])];
        const descriptors = [...new Set(body.descriptors ?? [])];
        const txids = [...new Set(body.txids ?? [])];

        if (
          addresses.length === 0 &&
          xpubs.length === 0 &&
          descriptors.length === 0 &&
          txids.length === 0
        ) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              error: 'Provide at least one address, xpub/zpub, descriptor, or txid.',
            })
          );
          return;
        }

        const client = new EsploraClient({ apiUrl: body.apiUrl ?? defaultApiUrl });
        const privacyWarning = client.getPrivacyWarning();
        const gapLimit = body.gapLimit && body.gapLimit > 0 ? Math.min(100, body.gapLimit) : 20;

        const results: AuditResult[] = [];
        for (const addr of addresses) {
          const stats = await client.fetchAddressStats(addr);
          results.push(auditAddress(stats));
        }
        for (const xpub of xpubs) {
          const used = await scanXpub(xpub, client, gapLimit);
          for (const entry of used) results.push(auditAddress(entry));
        }
        for (const descriptor of descriptors) {
          const used = await scanDescriptor(descriptor, client, gapLimit);
          for (const entry of used) results.push(auditAddress(entry));
        }
        for (const txid of txids) {
          const outs = await client.fetchTransactionOutputs(txid);
          for (const out of outs) results.push(auditAddress(out));
        }

        const report = buildAuditReport(results, client.apiUrl, options.version, privacyWarning);
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(
          JSON.stringify({
            report,
            markdown: formatMarkdownReport(report),
            html: formatHtmlReport(report),
          })
        );
        return;
      }

      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Not found' }));
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      const isClientError =
        /Refusing|Unsupported|Invalid|Missing|Failed to encode/i.test(message);
      res.writeHead(isClientError ? 400 : 500, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: message }));
    }
  });

  server.listen(options.port, '127.0.0.1', () => {
    console.log(`btc-quantum-audit Web UI listening at http://127.0.0.1:${options.port}`);
  });
}
