import test from 'node:test';
import assert from 'node:assert/strict';
import { deriveAddressFromXpub, detectExtKeyKind, scanXpub } from '../src/xpub.js';
import { EsploraClient } from '../src/esplora.js';
import { auditAddress, buildAuditReport } from '../src/analyzer.js';
import { formatHtmlReport } from '../src/report.js';

// Standard BIP-32 / BIP-84 public test vectors (public keys only, no real funds)
const SAMPLE_XPUB =
  'xpub6CUGRUonZSQ4TWtTMmzXdrXDtypWKiKrhko4egpiMZbpiaQL2jkwSB1icqYh2cfDfVxdx4df189oLKnC5fSwqPfgyP3hooxujYzAu3fDVmz';
const SAMPLE_ZPUB =
  'zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs';

test('detectExtKeyKind rejects extended private keys', () => {
  assert.throws(
    () =>
      detectExtKeyKind(
        'xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi'
      ),
    /Refusing extended private key/
  );
  assert.throws(() => detectExtKeyKind('zprvAabcd'), /Refusing extended private key/);
  assert.equal(detectExtKeyKind(SAMPLE_XPUB), 'xpub');
  assert.equal(detectExtKeyKind(SAMPLE_ZPUB), 'zpub');
});

test('deriveAddressFromXpub derives P2PKH from xpub and P2WPKH from zpub', () => {
  const p2pkh = deriveAddressFromXpub(SAMPLE_XPUB, 0, 0);
  assert.ok(p2pkh.startsWith('1'));

  // BIP-84 vector m/84'/0'/0'/0/0 -> bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu
  const p2wpkh = deriveAddressFromXpub(SAMPLE_ZPUB, 0, 0);
  assert.equal(p2wpkh, 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu');
});

test('scanXpub scans receive and change chains and stops after gapLimit', async () => {
  const addr0 = deriveAddressFromXpub(SAMPLE_ZPUB, 0, 0);
  const change0 = deriveAddressFromXpub(SAMPLE_ZPUB, 1, 0);
  let requestedCount = 0;

  const mockFetch = async (url: string): Promise<Response> => {
    requestedCount++;
    const addr = decodeURIComponent(url.split('/address/')[1] ?? '');
    const isReusedChange = addr === change0;
    const isActiveReceive = addr === addr0;

    return new Response(
      JSON.stringify({
        address: addr,
        chain_stats: {
          funded_txo_count: isReusedChange ? 2 : isActiveReceive ? 1 : 0,
          funded_txo_sum: isReusedChange ? 150_000 : isActiveReceive ? 50_000 : 0,
          spent_txo_count: isReusedChange ? 1 : 0,
          spent_txo_sum: isReusedChange ? 50_000 : 0,
          tx_count: isReusedChange ? 3 : isActiveReceive ? 1 : 0,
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
    fetchFn: mockFetch,
  });

  const entries = await scanXpub(SAMPLE_ZPUB, client, 2);
  // 2 chains * (1 used + 2 unused gap) = 6 queries
  assert.equal(requestedCount, 6);
  assert.equal(entries.length, 2);
  assert.equal(entries[0].target, `[0/0] ${addr0}`);
  assert.equal(entries[1].target, `[1/0] ${change0}`);

  const auditedChange = auditAddress(entries[1]);
  assert.equal(auditedChange.riskLevel, 'CRITICAL');
  assert.equal(auditedChange.publicKeyExposed, true);
});

test('formatHtmlReport produces self-contained HTML and escapes special characters', () => {
  const result = auditAddress({
    target: '<script>alert(1)</script>',
    address: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4',
    fundedTxoCount: 1,
    spentTxoCount: 0,
    balanceSats: 100_000,
  });
  const report = buildAuditReport([result], 'http://127.0.0.1:3000/api', '0.2.0');
  const html = formatHtmlReport(report);

  assert.match(html, /<!DOCTYPE html>/);
  assert.ok(!html.includes('<script>alert(1)</script>'));
  assert.ok(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
});
