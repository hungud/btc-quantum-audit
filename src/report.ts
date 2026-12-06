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
