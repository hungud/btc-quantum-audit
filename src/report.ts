import type { AuditReport } from './types.js';

export function formatJsonReport(report: AuditReport): string {
  return JSON.stringify(report, null, 2);
}

export function formatMarkdownReport(report: AuditReport): string {
  const lines: string[] = [];

  lines.push(`# Bitcoin Quantum Readiness Audit Report`);
  lines.push('');
  lines.push(`- **Tool:** \`${report.tool}\` v${report.version}`);
  lines.push(`- **Generated At:** ${report.generatedAt}`);
  lines.push(`- **API Endpoint:** \`${report.apiUrl}\``);
  if (report.privacyWarning) {
    lines.push(`- **Privacy Notice:** ${report.privacyWarning}`);
  }
  lines.push('');
  lines.push('## Summary');
  lines.push('');
  lines.push(`| Metric | Value |`);
  lines.push(`|---|---|`);
  lines.push(`| Total Targets Scanned | ${report.summary.totalScanned} |`);
  lines.push(`| CRITICAL Risk | ${report.summary.criticalCount} |`);
  lines.push(`| HIGH Risk | ${report.summary.highCount} |`);
  lines.push(`| LOW Risk | ${report.summary.lowCount} |`);
  lines.push(`| Total Balance (sats) | ${report.summary.totalBalanceSats.toLocaleString('en-US')} |`);
  lines.push(
    `| Quantum-Exposed Balance (sats) | ${report.summary.exposedBalanceSats.toLocaleString('en-US')} |`
  );
  lines.push('');
  lines.push('## Detailed Findings');
  lines.push('');
  lines.push('| Target | Script Type | Risk | Pubkey Exposed | Balance (sats) | Spent TXOs |');
  lines.push('|---|---|---|---|---:|---:|');

  for (const r of report.results) {
    lines.push(
      `| \`${r.target}\` | ${r.scriptType} | **${r.riskLevel}** | ${r.publicKeyExposed ? 'YES' : 'NO'} | ${r.balanceSats.toLocaleString('en-US')} | ${r.spentTxoCount} |`
    );
  }

  lines.push('');
  lines.push('## Recommendations');
  lines.push('');
  for (const r of report.results) {
    lines.push(`### \`${r.target}\` (${r.scriptType} - ${r.riskLevel})`);
    lines.push(`- **Reason:** ${r.exposureReason}`);
    lines.push(`- **Action:** ${r.recommendation}`);
    lines.push('');
  }

  return lines.join('\n');
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function buildExplorerLink(target: string): string | undefined {
  const clean = target.replace(/^\[\d+\/\d+\]\s*/, '').trim();
  if (/^(1|3|bc1|tb1|bcrt1|m|n|2)[a-zA-Z0-9]{20,}$/.test(clean)) {
    return `https://mempool.space/address/${encodeURIComponent(clean)}`;
  }
  return undefined;
}

export function formatHtmlReport(report: AuditReport): string {
  const rows = report.results
    .map((r) => {
      const badgeClass =
        r.riskLevel === 'CRITICAL'
          ? 'badge-critical'
          : r.riskLevel === 'HIGH'
            ? 'badge-high'
            : r.riskLevel === 'LOW'
              ? 'badge-low'
              : 'badge-info';
      const exposedClass = r.publicKeyExposed ? 'exposed-yes' : 'exposed-no';
      const explorerUrl = buildExplorerLink(r.target);
      const targetHtml = explorerUrl
        ? `<a class="target-link" href="${explorerUrl}" target="_blank" rel="noopener noreferrer">${escapeHtml(r.target)}</a>`
        : escapeHtml(r.target);
      return `<tr>
        <td class="mono">${targetHtml}</td>
        <td class="mono">${escapeHtml(r.scriptType)}</td>
        <td><span class="badge ${badgeClass}">${escapeHtml(r.riskLevel)}</span></td>
        <td class="${exposedClass}">${r.publicKeyExposed ? 'YES' : 'NO'}</td>
        <td class="num mono">${r.balanceSats.toLocaleString('en-US')}</td>
        <td class="num mono">${r.spentTxoCount}</td>
      </tr>`;
    })
    .join('\n');

  const recommendations = report.results
    .map(
      (r) => `<div class="rec-card">
        <h4><span class="mono">${escapeHtml(r.target)}</span> (${escapeHtml(r.scriptType)} - ${escapeHtml(r.riskLevel)})</h4>
        <p><strong>Reason:</strong> ${escapeHtml(r.exposureReason)}</p>
        <p><strong>Action:</strong> ${escapeHtml(r.recommendation)}</p>
      </div>`
    )
    .join('\n');

  const privacyBanner = report.privacyWarning
    ? `<div class="privacy-banner"><strong>Privacy Notice:</strong> ${escapeHtml(report.privacyWarning)}</div>`
    : '';

  const exposedBtc = (report.summary.exposedBalanceSats / 1e8).toLocaleString('en-US', {
    maximumFractionDigits: 8,
  });

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Bitcoin Quantum Readiness Audit Report</title>
  <style>
    * { box-sizing: border-box; }
    body { font-family: "Open Sans", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0b1120; color: #e2e8f0; margin: 0; padding: 24px 32px; }
    .container { max-width: 1600px; margin: 0 auto; }
    h1 { margin: 0 0 6px; color: #f8fafc; font-size: 24px; }
    .meta { color: #94a3b8; font-size: 13px; margin-bottom: 20px; }
    .kpis { display: grid; grid-template-columns: repeat(4, minmax(140px, 1fr)) minmax(280px, 2fr); gap: 16px; margin-bottom: 20px; }
    @media (max-width: 1024px) { .kpis { grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); } }
    .kpi { background: #162032; border: 1px solid #2a3950; border-top: 3px solid #334155; border-radius: 6px; padding: 16px 18px; min-width: 0; }
    .kpi.kpi-crit { border-top-color: #ef4444; } .kpi.kpi-high { border-top-color: #f97316; } .kpi.kpi-low { border-top-color: #22c55e; } .kpi.kpi-info { border-top-color: #38bdf8; }
    .kpi-label { font-size: 11px; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.06em; font-weight: 600; }
    .kpi-val { font-size: 24px; font-weight: 700; margin-top: 8px; font-variant-numeric: tabular-nums; white-space: nowrap; }
    .kpi-sub { font-size: 12px; color: #94a3b8; margin-top: 4px; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; }
    .c-crit { color: #f87171; } .c-high { color: #fb923c; } .c-low { color: #4ade80; } .c-info { color: #38bdf8; }
    .privacy-banner { background: #451a03; border: 1px solid #d97706; color: #fde68a; padding: 12px 16px; border-radius: 6px; margin-bottom: 20px; font-size: 13px; }
    table { width: 100%; border-collapse: collapse; background: #111827; border: 1px solid #2a3950; border-radius: 6px; overflow: hidden; margin-bottom: 28px; }
    th, td { padding: 12px 14px; border-bottom: 1px solid #1f2937; text-align: left; font-size: 14px; }
    th { background: #162032; color: #cbd5e1; font-weight: 600; font-size: 13px; text-transform: uppercase; letter-spacing: 0.03em; }
    .num { text-align: right; }
    .mono { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; word-break: break-all; }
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
  <div class="container">
    <h1>Bitcoin Quantum Readiness Audit Report</h1>
    <div class="meta">Tool: <code>${escapeHtml(report.tool)}</code> v${escapeHtml(report.version)} | Endpoint: <code>${escapeHtml(report.apiUrl)}</code> | Generated: ${escapeHtml(report.generatedAt)}</div>
    <div class="kpis">
      <div class="kpi kpi-info"><div class="kpi-label">Total Scanned</div><div class="kpi-val c-info">${report.summary.totalScanned}</div></div>
      <div class="kpi kpi-crit"><div class="kpi-label">Critical Risk</div><div class="kpi-val c-crit">${report.summary.criticalCount}</div></div>
      <div class="kpi kpi-high"><div class="kpi-label">High Risk</div><div class="kpi-val c-high">${report.summary.highCount}</div></div>
      <div class="kpi kpi-low"><div class="kpi-label">Low Risk</div><div class="kpi-val c-low">${report.summary.lowCount}</div></div>
      <div class="kpi kpi-crit"><div class="kpi-label">Exposed Balance (BTC)</div><div class="kpi-val c-crit">${exposedBtc} BTC</div><div class="kpi-sub">${report.summary.exposedBalanceSats.toLocaleString('en-US')} sats</div></div>
    </div>
    ${privacyBanner}
    <table>
      <thead>
        <tr><th>Target</th><th>Script Type</th><th>Risk</th><th>Pubkey Exposed</th><th class="num">Balance (sats)</th><th class="num">Spent TXOs</th></tr>
      </thead>
      <tbody>
        ${rows}
      </tbody>
    </table>
    <h2>Recommendations</h2>
    <div class="rec-grid">${recommendations}</div>
  </div>
</body>
</html>`;
}
