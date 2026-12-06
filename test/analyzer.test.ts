import test from 'node:test';
import assert from 'node:assert/strict';
import { auditAddress, detectScriptType } from '../src/analyzer.js';

test('detectScriptType identifies P2PK uncompressed and compressed scripts', () => {
  const uncompressedP2pk = '41' + '04' + 'ab'.repeat(64) + 'ac';
  const compressedP2pk = '21' + '02' + 'cd'.repeat(32) + 'ac';

  assert.equal(detectScriptType(undefined, uncompressedP2pk), 'P2PK');
  assert.equal(detectScriptType(undefined, compressedP2pk), 'P2PK');
});

test('detectScriptType identifies P2TR, P2WPKH, P2WSH, P2PKH, P2SH', () => {
  assert.equal(
    detectScriptType('bc1p5d7rjq7g6rdk2yhzks9smlaqtedr4dekq08ge8ztwac72sfr9rusxg3297'),
    'P2TR'
  );
  assert.equal(detectScriptType('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4'), 'P2WPKH');
  assert.equal(
    detectScriptType('bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3'),
    'P2WSH'
  );
  assert.equal(detectScriptType('1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa'), 'P2PKH');
  assert.equal(detectScriptType('3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy'), 'P2SH');
});

test('auditAddress flags funded P2PK as CRITICAL with exposed pubkey', () => {
  const result = auditAddress({
    target: 'p2pk-genesis',
    scriptPubKeyHex: '41' + '04' + '11'.repeat(64) + 'ac',
    fundedTxoCount: 1,
    spentTxoCount: 0,
    balanceSats: 5_000_000_000,
  });

  assert.equal(result.scriptType, 'P2PK');
  assert.equal(result.publicKeyExposed, true);
  assert.equal(result.riskLevel, 'CRITICAL');
});

test('auditAddress flags funded P2TR as HIGH and notes BIP-341 key-path exposure', () => {
  const result = auditAddress({
    target: 'bc1p5d7rjq7g6rdk2yhzks9smlaqtedr4dekq08ge8ztwac72sfr9rusxg3297',
    address: 'bc1p5d7rjq7g6rdk2yhzks9smlaqtedr4dekq08ge8ztwac72sfr9rusxg3297',
    fundedTxoCount: 1,
    spentTxoCount: 0,
    balanceSats: 100_000,
  });

  assert.equal(result.scriptType, 'P2TR');
  assert.equal(result.publicKeyExposed, true);
  assert.equal(result.riskLevel, 'HIGH');
  assert.match(result.recommendation, /BIP-360|P2MR|NUMS/i);
});

test('auditAddress flags reused P2WPKH with remaining balance as CRITICAL', () => {
  const result = auditAddress({
    target: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4',
    address: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4',
    fundedTxoCount: 3,
    spentTxoCount: 1,
    balanceSats: 50_000,
  });

  assert.equal(result.scriptType, 'P2WPKH');
  assert.equal(result.publicKeyExposed, true);
  assert.equal(result.riskLevel, 'CRITICAL');
});

test('auditAddress marks unspent P2WPKH as LOW risk (pubkey not exposed)', () => {
  const result = auditAddress({
    target: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4',
    address: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4',
    fundedTxoCount: 1,
    spentTxoCount: 0,
    balanceSats: 250_000,
  });

  assert.equal(result.scriptType, 'P2WPKH');
  assert.equal(result.publicKeyExposed, false);
  assert.equal(result.riskLevel, 'LOW');
});

test('auditAddress flags bare multisig (P2MS) as CRITICAL when funded', () => {
  const p2msHex =
    '51' + // OP_1
    '21' + '02' + 'aa'.repeat(32) +
    '21' + '03' + 'bb'.repeat(32) +
    '52' + // OP_2
    'ae'; // OP_CHECKMULTISIG

  const result = auditAddress({
    target: 'p2ms-sample',
    scriptPubKeyHex: p2msHex,
    fundedTxoCount: 1,
    spentTxoCount: 0,
    balanceSats: 10_000,
  });

  assert.equal(result.scriptType, 'P2MS');
  assert.equal(result.publicKeyExposed, true);
  assert.equal(result.riskLevel, 'CRITICAL');
});
