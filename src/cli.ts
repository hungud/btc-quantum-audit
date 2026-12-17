#!/usr/bin/env node
import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { auditAddress, buildAuditReport } from './analyzer.js';
import { scanDescriptor } from './descriptor.js';
import { EsploraClient } from './esplora.js';
import { formatHtmlReport, formatJsonReport, formatMarkdownReport } from './report.js';
import { startAuditServer } from './server.js';
import { scanXpub } from './xpub.js';
import type { AuditResult } from './types.js';

const VERSION = '0.4.0';

function printHelp(): void {
  console.log(`btc-quantum-audit v${VERSION}
Audit Bitcoin public addresses, extended public keys, output descriptors, and transactions for post-quantum (Shor's algorithm) exposure.

Usage:
  btc-quantum-audit serve [--port 8787] [--api-url <url>]
  btc-quantum-audit --address <addr> [--address <addr2> ...] [options]
  btc-quantum-audit --xpub <xpub|ypub|zpub> [--gap-limit 20] [options]
  btc-quantum-audit --descriptor "<wpkh(...)|tr(...)>" [--gap-limit 20] [options]
  btc-quantum-audit --tx <txid> [options]
  btc-quantum-audit --file <addresses.txt> [options]

Options:
  serve                  Start interactive local Web UI on 127.0.0.1
  --port <n>             Port for local Web UI (default: 8787)
  --address, -a <addr>   Bitcoin public address (repeatable or comma-separated)
  --xpub <key>           Extended public key (xpub/ypub/zpub/tpub/vpub; derives locally)
  --descriptor, -d <str> Output descriptor (pkh, wpkh, sh(wpkh), wsh(multi|sortedmulti), tr)
  --gap-limit <n>        Gap limit per chain for --xpub / --descriptor (default: 20)
  --tx <txid>            Audit all outputs (vout) of a transaction (catches raw P2PK/P2MS)
  --file, -f <path>      File containing one Bitcoin address per line (# comments ignored)
  --api-url <url>        Esplora/Mempool REST API base URL (default: https://mempool.space/api)
  --format <fmt>         Output format: md | json | html (default: md)
  --out, -o <path>       Write output to file instead of stdout
  --help, -h             Show this help message
`);
}

interface CliArgs {
  serve: boolean;
  port: number;
  addresses: string[];
  xpubs: string[];
  descriptors: string[];
  txids: string[];
  gapLimit: number;
  file?: string;
  apiUrl?: string;
  format: 'md' | 'json' | 'html';
  out?: string;
  help: boolean;
}

function parseArgs(argv: string[]): CliArgs {
  const args: CliArgs = {
    serve: false,
    port: 8787,
    addresses: [],
    xpubs: [],
    descriptors: [],
    txids: [],
    gapLimit: 20,
    format: 'md',
    help: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (token === 'serve') {
      args.serve = true;
    } else if (token === '--port') {
      const val = Number(argv[++i]);
      if (!Number.isInteger(val) || val < 1 || val > 65535) {
        throw new Error('Invalid --port; expected 1..65535');
      }
      args.port = val;
    } else if (token === '--help' || token === '-h') {
      args.help = true;
    } else if (token === '--address' || token === '-a') {
      const val = argv[++i];
      if (!val) throw new Error('Missing value for --address');
      for (const part of val.split(',')) {
        const trimmed = part.trim();
        if (trimmed) args.addresses.push(trimmed);
      }
    } else if (token === '--xpub') {
      const val = argv[++i];
      if (!val) throw new Error('Missing value for --xpub');
      args.xpubs.push(val.trim());
    } else if (token === '--descriptor' || token === '-d') {
      const val = argv[++i];
      if (!val) throw new Error('Missing value for --descriptor');
      args.descriptors.push(val.trim());
    } else if (token === '--gap-limit') {
      const val = Number(argv[++i]);
      if (!Number.isInteger(val) || val < 1) {
        throw new Error('Invalid --gap-limit; expected a positive integer');
      }
      args.gapLimit = val;
    } else if (token === '--tx') {
      const val = argv[++i];
      if (!val) throw new Error('Missing value for --tx');
      for (const part of val.split(',')) {
        const trimmed = part.trim();
        if (trimmed) args.txids.push(trimmed);
      }
    } else if (token === '--file' || token === '-f') {
      args.file = argv[++i];
      if (!args.file) throw new Error('Missing value for --file');
    } else if (token === '--api-url') {
      args.apiUrl = argv[++i];
      if (!args.apiUrl) throw new Error('Missing value for --api-url');
    } else if (token === '--format') {
      const fmt = argv[++i];
      if (fmt !== 'md' && fmt !== 'json' && fmt !== 'html') {
        throw new Error(`Invalid --format "${fmt}". Expected "md", "json", or "html".`);
      }
      args.format = fmt;
    } else if (token === '--out' || token === '-o') {
      args.out = argv[++i];
      if (!args.out) throw new Error('Missing value for --out');
    } else {
      throw new Error(`Unknown argument: ${token}`);
    }
  }

  return args;
}

async function main(): Promise<void> {
  const parsed = parseArgs(process.argv.slice(2));
  if (parsed.help) {
    printHelp();
    return;
  }

  if (parsed.serve) {
    startAuditServer({ port: parsed.port, apiUrl: parsed.apiUrl, version: VERSION });
    return;
  }

  const targets = [...parsed.addresses];
  if (parsed.file) {
    const raw = readFileSync(resolve(parsed.file), 'utf8');
    for (const line of raw.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (trimmed && !trimmed.startsWith('#')) {
        targets.push(trimmed);
      }
    }
  }

  const uniqueTargets = [...new Set(targets)];
  const uniqueXpubs = [...new Set(parsed.xpubs)];
  const uniqueDescriptors = [...new Set(parsed.descriptors)];
  const uniqueTxids = [...new Set(parsed.txids)];
  if (
    uniqueTargets.length === 0 &&
    uniqueXpubs.length === 0 &&
    uniqueDescriptors.length === 0 &&
    uniqueTxids.length === 0
  ) {
    printHelp();
    process.exitCode = 1;
    return;
  }

  const client = new EsploraClient({ apiUrl: parsed.apiUrl });
  const privacyWarning = client.getPrivacyWarning();
  if (privacyWarning) {
    console.error(`[PRIVACY WARNING] ${privacyWarning}\n`);
  }

  const results: AuditResult[] = [];
  for (const addr of uniqueTargets) {
    const stats = await client.fetchAddressStats(addr);
    results.push(auditAddress(stats));
  }
  for (const xpub of uniqueXpubs) {
    const usedAddresses = await scanXpub(xpub, client, parsed.gapLimit);
    for (const entry of usedAddresses) {
      results.push(auditAddress(entry));
    }
  }
  for (const descriptor of uniqueDescriptors) {
    const usedAddresses = await scanDescriptor(descriptor, client, parsed.gapLimit);
    for (const entry of usedAddresses) {
      results.push(auditAddress(entry));
    }
  }
  for (const txid of uniqueTxids) {
    const outputs = await client.fetchTransactionOutputs(txid);
    for (const out of outputs) {
      results.push(auditAddress(out));
    }
  }

  const report = buildAuditReport(results, client.apiUrl, VERSION, privacyWarning);
  const output =
    parsed.format === 'json'
      ? formatJsonReport(report)
      : parsed.format === 'html'
        ? formatHtmlReport(report)
        : formatMarkdownReport(report);

  if (parsed.out) {
    writeFileSync(resolve(parsed.out), output, 'utf8');
    console.error(`Report written to ${resolve(parsed.out)}`);
  } else {
    console.log(output);
  }
}

main().catch((err) => {
  console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
  process.exitCode = 1;
});
