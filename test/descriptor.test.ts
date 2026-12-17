import test from 'node:test';
import assert from 'node:assert/strict';
import {
  deriveDescriptorAddress,
  inspectDescriptor,
  isBip341NumsKey,
  scanDescriptor,
} from '../src/descriptor.js';
import { auditAddress } from '../src/analyzer.js';
import { EsploraClient } from '../src/esplora.js';

const BIP341_H = '50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0';
const SAMPLE_XPUB_1 =
  'xpub6CUGRUonZSQ4TWtTMmzXdrXDtypWKiKrhko4egpiMZbpiaQL2jkwSB1icqYh2cfDfVxdx4df189oLKnC5fSwqPfgyP3hooxujYzAu3fDVmz';
const SAMPLE_XPUB_2 =
  'xpub6BosfCnifzxcFwrSzQiqu2DBVTshkCXacvNsWGYJVVhhawA7d4R5WSWGFNbi8Aw6ZRc1brxMyWMzG3DSSSSoekkudhUd9yLb6qx39T9nMdj';

test('isBip341NumsKey detects standard BIP-341 unspendable H point', () => {
  assert.equal(isBip341NumsKey(BIP341_H), true);
  assert.equal(isBip341NumsKey(`02${BIP341_H}`), true);
  assert.equal(isBip341NumsKey(SAMPLE_XPUB_1), false);
});

test('inspectDescriptor rejects private keys and parses wpkh/sh(wpkh)/wsh(sortedmulti)/tr', () => {
  assert.throws(
    () =>
      inspectDescriptor(
        'wpkh(xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi/0/*)'
      ),
    /Refusing extended private key/
  );

  const wpkh = inspectDescriptor(`wpkh([deadbeef/84h/0h/0h]${SAMPLE_XPUB_1}/<0;1>/*)#abc123`);
  assert.equal(wpkh.kind, 'wpkh');
  assert.equal(wpkh.isRanged, true);
  assert.equal(wpkh.isMultipath, true);
  assert.equal(wpkh.taprootNumsInternalKey, false);

  const trNums = inspectDescriptor(`tr(${BIP341_H},pk(${SAMPLE_XPUB_1}/0/*))`);
  assert.equal(trNums.kind, 'tr');
  assert.equal(trNums.taprootNumsInternalKey, true);
});

test('deriveDescriptorAddress derives valid P2WPKH, P2SH-P2WPKH, P2WSH, and P2TR addresses', () => {
  const wpkh0 = deriveDescriptorAddress(`wpkh(${SAMPLE_XPUB_1}/<0;1>/*)`, 0, 0);
  assert.ok(wpkh0.address.startsWith('bc1q'));
  assert.equal(wpkh0.address.length, 42);

  const shWpkh0 = deriveDescriptorAddress(`sh(wpkh(${SAMPLE_XPUB_1}/0/*))`, 0, 0);
  assert.ok(shWpkh0.address.startsWith('3'));

  const wsh0 = deriveDescriptorAddress(
    `wsh(sortedmulti(2,${SAMPLE_XPUB_1}/0/*,${SAMPLE_XPUB_2}/0/*))`,
    0,
    0
  );
  assert.ok(wsh0.address.startsWith('bc1q'));
  assert.equal(wsh0.address.length, 62);

  const trNums0 = deriveDescriptorAddress(`tr(${BIP341_H},pk(${SAMPLE_XPUB_1}/0/*))`, 0, 0);
  assert.ok(trNums0.address.startsWith('bc1p'));
  assert.equal(trNums0.taprootNumsInternalKey, true);
});

test('scanDescriptor + auditAddress marks unspent NUMS P2TR as LOW and reused NUMS P2TR as CRITICAL', async () => {
  const desc = `tr(${BIP341_H},pk(${SAMPLE_XPUB_1}/0/*))`;
  const addr0 = deriveDescriptorAddress(desc, 0, 0).address;
  const addr1 = deriveDescriptorAddress(desc, 0, 1).address;

  const mockFetch = async (url: string): Promise<Response> => {
    const addr = decodeURIComponent(url.split('/address/')[1] ?? '');
    const isFresh = addr === addr0;
    const isReused = addr === addr1;

    return new Response(
      JSON.stringify({
        address: addr,
        chain_stats: {
          funded_txo_count: isFresh ? 1 : isReused ? 2 : 0,
          funded_txo_sum: isFresh ? 100_000 : isReused ? 200_000 : 0,
          spent_txo_count: isReused ? 1 : 0,
          spent_txo_sum: isReused ? 50_000 : 0,
          tx_count: isFresh ? 1 : isReused ? 3 : 0,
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

  const entries = await scanDescriptor(desc, client, 2);
  assert.equal(entries.length, 2);

  const freshAudit = auditAddress(entries[0]);
  assert.equal(freshAudit.scriptType, 'P2TR');
  assert.equal(freshAudit.taprootNumsInternalKey, true);
  assert.equal(freshAudit.publicKeyExposed, false);
  assert.equal(freshAudit.riskLevel, 'LOW');

  const reusedAudit = auditAddress(entries[1]);
  assert.equal(reusedAudit.scriptType, 'P2TR');
  assert.equal(reusedAudit.taprootNumsInternalKey, true);
  assert.equal(reusedAudit.publicKeyExposed, true);
  assert.equal(reusedAudit.riskLevel, 'CRITICAL');
});
