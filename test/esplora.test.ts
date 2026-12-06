import test from 'node:test';
import assert from 'node:assert/strict';
import { EsploraClient, isPublicApiUrl } from '../src/esplora.js';
import { buildAuditReport, auditAddress } from '../src/analyzer.js';
import { formatMarkdownReport } from '../src/report.js';

test('isPublicApiUrl distinguishes localhost/local from public endpoints', () => {
  assert.equal(isPublicApiUrl('https://mempool.space/api'), true);
  assert.equal(isPublicApiUrl('https://blockstream.info/api'), true);
  assert.equal(isPublicApiUrl('http://localhost:3000/api'), false);
  assert.equal(isPublicApiUrl('http://127.0.0.1:8999/api'), false);
});

test('EsploraClient retries on HTTP 429 and parses address stats offline', async () => {
  let calls = 0;
  const mockFetch = async (): Promise<Response> => {
    calls++;
    if (calls === 1) {
      return new Response('rate limited', { status: 429 });
    }
    return new Response(
      JSON.stringify({
        address: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4',
        chain_stats: {
          funded_txo_count: 2,
          funded_txo_sum: 300_000,
          spent_txo_count: 1,
          spent_txo_sum: 100_000,
          tx_count: 3,
        },
        mempool_stats: {
          funded_txo_count: 0,
          funded_txo_sum: 0,
          spent_txo_count: 0,
          spent_txo_sum: 0,
          tx_count: 0,
        },
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } }
    );
  };

  const client = new EsploraClient({
    apiUrl: 'http://127.0.0.1:3000/api',
    retryDelayMs: 1,
    fetchFn: mockFetch,
  });

  assert.equal(client.getPrivacyWarning(), undefined);
  const stats = await client.fetchAddressStats('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4');
  assert.equal(calls, 2);
  assert.equal(stats.balanceSats, 200_000);
  assert.equal(stats.spentTxoCount, 1);
});

test('formatMarkdownReport renders summary table and privacy warning', () => {
  const result = auditAddress({
    target: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4',
    address: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4',
    fundedTxoCount: 2,
    spentTxoCount: 1,
    balanceSats: 200_000,
  });
  const report = buildAuditReport(
    [result],
    'https://mempool.space/api',
    '0.1.0',
    'Using public Esplora API'
  );
  const md = formatMarkdownReport(report);

  assert.match(md, /Bitcoin Quantum Readiness Audit Report/);
  assert.match(md, /CRITICAL/);
  assert.match(md, /200,000/);
  assert.match(md, /Privacy Notice/);
});

test('EsploraClient.fetchTransactionOutputs detects P2PK outputs from tx vout offline', async () => {
  const mockFetch = async (): Promise<Response> =>
    new Response(
      JSON.stringify({
        txid: '4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b',
        vout: [
          {
            scriptpubkey: '4104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac',
            scriptpubkey_type: 'p2pk',
            value: 5_000_000_000,
          },
          {
            scriptpubkey: '6a04deadbeef',
            scriptpubkey_type: 'op_return',
            value: 0,
          },
        ],
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } }
    );

  const client = new EsploraClient({
    apiUrl: 'http://127.0.0.1:3000/api',
    fetchFn: mockFetch,
  });

  const outputs = await client.fetchTransactionOutputs(
    '4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b'
  );
  assert.equal(outputs.length, 2);

  const p2pkAudit = auditAddress(outputs[0]);
  assert.equal(p2pkAudit.scriptType, 'P2PK');
  assert.equal(p2pkAudit.riskLevel, 'CRITICAL');
  assert.equal(p2pkAudit.publicKeyExposed, true);

  const opReturnAudit = auditAddress(outputs[1]);
  assert.equal(opReturnAudit.scriptType, 'OP_RETURN');
  assert.equal(opReturnAudit.riskLevel, 'INFO');
});
