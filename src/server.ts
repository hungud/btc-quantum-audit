import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { auditAddress, buildAuditReport } from './analyzer.js';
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
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 28px; }
    .container { max-width: 1240px; margin: 0 auto; }
    h1 { margin: 0 0 6px; color: #f8fafc; font-size: 26px; }
    .subtitle { color: #94a3b8; font-size: 14px; margin-bottom: 22px; }
    .panel { background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 20px; margin-bottom: 24px; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 16px; }
    label { display: block; font-size: 13px; font-weight: 600; color: #cbd5e1; margin-bottom: 6px; }
    textarea, input { width: 100%; background: #0f172a; color: #f8fafc; border: 1px solid #475569; border-radius: 8px; padding: 10px 12px; font-family: ui-monospace, Consolas, monospace; font-size: 13px; }
    textarea { min-height: 92px; resize: vertical; }
    .row { display: flex; flex-wrap: wrap; gap: 12px; align-items: center; margin-top: 16px; }
    button { border: none; border-radius: 8px; padding: 10px 18px; font-weight: 600; font-size: 14px; cursor: pointer; }
    .btn-primary { background: #2563eb; color: #ffffff; }
    .btn-primary:hover { background: #1d4ed8; }
    .btn-primary:disabled { opacity: 0.6; cursor: wait; }
    .btn-secondary { background: #334155; color: #e2e8f0; }
    .btn-secondary:hover { background: #475569; }
    .status { font-size: 13px; color: #94a3b8; }
    .error-box { background: #450a0a; border: 1px solid #dc2626; color: #fecaca; padding: 12px 16px; border-radius: 8px; margin-bottom: 20px; display: none; }
    .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 16px; margin-bottom: 20px; }
    .kpi { background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 16px; min-width: 0; overflow: hidden; }
    .kpi-label { font-size: 12px; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.04em; }
    .kpi-val { font-size: clamp(20px, 2vw, 26px); font-weight: 700; margin-top: 6px; font-variant-numeric: tabular-nums; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    .kpi-sub { font-size: 12px; color: #94a3b8; margin-top: 4px; font-family: ui-monospace, Consolas, monospace; }
    .c-crit { color: #f87171; } .c-high { color: #fb923c; } .c-low { color: #4ade80; } .c-info { color: #38bdf8; }
    .privacy-banner { background: #451a03; border: 1px solid #d97706; color: #fde68a; padding: 12px 16px; border-radius: 8px; margin-bottom: 20px; font-size: 14px; }
    table { width: 100%; border-collapse: collapse; background: #18181b; border-radius: 10px; overflow: hidden; margin-bottom: 24px; }
    th, td { padding: 12px 14px; border-bottom: 1px solid #27272a; text-align: left; font-size: 14px; }
    th { background: #1e293b; color: #cbd5e1; font-weight: 600; }
    .num { text-align: right; }
    .mono { font-family: ui-monospace, Consolas, monospace; word-break: break-all; }
    .target-link { color: #38bdf8; text-decoration: none; }
    .target-link:hover { text-decoration: underline; }
    .badge { padding: 3px 8px; border-radius: 6px; font-weight: 700; font-size: 12px; }
    .badge-critical { background: #7f1d1d; color: #fecaca; }
    .badge-high { background: #7c2d12; color: #fed7aa; }
    .badge-low { background: #14532d; color: #bbf7d0; }
    .badge-info { background: #0c4a6e; color: #bae6fd; }
    .exposed-yes { color: #f87171; font-weight: 700; }
    .exposed-no { color: #4ade80; font-weight: 700; }
    .rec-card { background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 14px 16px; margin-bottom: 12px; }
    .rec-card h4 { margin: 0 0 8px; color: #f8fafc; }
    .rec-card p { margin: 4px 0; font-size: 14px; color: #cbd5e1; }
  </style>
</head>
<body>
  <div class="container">
    <h1>btc-quantum-audit v${version} — Live Local Scanner</h1>
    <div class="subtitle">Zero-private-key Bitcoin Quantum Readiness audit. Queries real on-chain data via Esplora/Mempool API (or your self-hosted node).</div>

    <div class="panel">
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

    <div id="errorBox" class="error-box"></div>
    <div id="resultsRoot"></div>
  </div>

  <script>
    const addrEl = document.getElementById('addresses');
    const xpubEl = document.getElementById('xpubs');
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
      const exposedBtc = (s.exposedBalanceSats / 1e8).toLocaleString('en-US', { maximumFractionDigits: 4 });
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
          '<div class="kpi"><div class="kpi-label">Total Scanned</div><div class="kpi-val c-info">' + s.totalScanned + '</div></div>' +
          '<div class="kpi"><div class="kpi-label">Critical Risk</div><div class="kpi-val c-crit">' + s.criticalCount + '</div></div>' +
          '<div class="kpi"><div class="kpi-label">High Risk</div><div class="kpi-val c-high">' + s.highCount + '</div></div>' +
          '<div class="kpi"><div class="kpi-label">Low Risk</div><div class="kpi-val c-low">' + s.lowCount + '</div></div>' +
          '<div class="kpi"><div class="kpi-label">Exposed Balance (BTC)</div><div class="kpi-val c-crit">' + exposedBtc + ' BTC</div><div class="kpi-sub">' + s.exposedBalanceSats.toLocaleString('en-US') + ' sats</div></div>' +
        '</div>' +
        privacyHtml +
        '<table><thead><tr><th>Target (click to verify on mempool.space)</th><th>Script Type</th><th>Risk</th><th>Pubkey Exposed</th><th class="num">Balance (sats)</th><th class="num">Spent TXOs</th></tr></thead><tbody>' + rowsHtml + '</tbody></table>' +
        '<h2>Recommendations</h2>' + recsHtml;
    }

    async function runAudit() {
      errorBox.style.display = 'none';
      runBtn.disabled = true;
      statusText.textContent = 'Querying blockchain data...';
      try {
        const splitLines = v => v.split(/\\r?\\n|,/).map(x => x.trim()).filter(Boolean);
        const res = await fetch('/api/audit', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            addresses: splitLines(addrEl.value),
            xpubs: splitLines(xpubEl.value),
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
        const txids = [...new Set(body.txids ?? [])];

        if (addresses.length === 0 && xpubs.length === 0 && txids.length === 0) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Provide at least one address, xpub/zpub, or txid.' }));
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
      res.writeHead(500, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({ error: err instanceof Error ? err.message : String(err) })
      );
    }
  });

  server.listen(options.port, '127.0.0.1', () => {
    console.log(`btc-quantum-audit Web UI listening at http://127.0.0.1:${options.port}`);
  });
}
