import type { AddressAuditInput, AuditReport, AuditResult, RiskLevel, ScriptType } from './types.js';

const P2PK_UNCOMPRESSED_RE = /^4104[0-9a-f]{128}ac$/i;
const P2PK_COMPRESSED_RE = /^21(02|03)[0-9a-f]{64}ac$/i;
const P2TR_HEX_RE = /^5120[0-9a-f]{64}$/i;
const P2WPKH_HEX_RE = /^0014[0-9a-f]{40}$/i;
const P2WSH_HEX_RE = /^0020[0-9a-f]{64}$/i;
const P2PKH_HEX_RE = /^76a914[0-9a-f]{40}88ac$/i;
const P2SH_HEX_RE = /^a914[0-9a-f]{40}87$/i;
const P2MS_HEX_RE = /^5[1-9a-f](?:21(?:02|03)[0-9a-f]{64}|4104[0-9a-f]{128})+5[1-9a-f]ae$/i;

export function detectScriptType(address?: string, scriptPubKeyHex?: string): ScriptType {
  if (scriptPubKeyHex) {
    const hex = scriptPubKeyHex.trim().toLowerCase();
    if (P2PK_UNCOMPRESSED_RE.test(hex) || P2PK_COMPRESSED_RE.test(hex)) return 'P2PK';
    if (P2TR_HEX_RE.test(hex)) return 'P2TR';
    if (P2WPKH_HEX_RE.test(hex)) return 'P2WPKH';
    if (P2WSH_HEX_RE.test(hex)) return 'P2WSH';
    if (P2PKH_HEX_RE.test(hex)) return 'P2PKH';
    if (P2SH_HEX_RE.test(hex)) return 'P2SH';
    if (P2MS_HEX_RE.test(hex)) return 'P2MS';
    if (hex.startsWith('6a')) return 'OP_RETURN';
  }

  if (address) {
    const addr = address.trim();
    const lower = addr.toLowerCase();

    if (lower.startsWith('bc1p') || lower.startsWith('tb1p') || lower.startsWith('bcrt1p')) {
      return 'P2TR';
    }
    if (lower.startsWith('bc1q') || lower.startsWith('tb1q') || lower.startsWith('bcrt1q')) {
      if (lower.length <= 44) return 'P2WPKH';
      return 'P2WSH';
    }
    if (addr.startsWith('1') || addr.startsWith('m') || addr.startsWith('n')) {
      return 'P2PKH';
    }
    if (addr.startsWith('3') || addr.startsWith('2')) {
      return 'P2SH';
    }
  }

  return 'UNKNOWN';
}

export function auditAddress(input: AddressAuditInput): AuditResult {
  const scriptType = detectScriptType(input.address, input.scriptPubKeyHex);
  const hasBalance = input.balanceSats > 0;
  const hasSpent = input.spentTxoCount > 0;

  let publicKeyExposed = false;
  let riskLevel: RiskLevel = 'LOW';
  let exposureReason = '';
  let recommendation = '';

  switch (scriptType) {
    case 'P2PK':
      publicKeyExposed = true;
      riskLevel = hasBalance ? 'CRITICAL' : 'HIGH';
      exposureReason =
        'Raw ECDSA public key is permanently embedded in the scriptPubKey on-chain.';
      recommendation = hasBalance
        ? 'Sweep UTXOs immediately to a fresh hashed address (P2WPKH/P2WSH) and never reuse.'
        : 'Legacy P2PK script with exposed public key. Do not send funds to this script.';
      break;

    case 'P2MS':
      publicKeyExposed = true;
      riskLevel = hasBalance ? 'CRITICAL' : 'HIGH';
      exposureReason =
        'Bare multisig embeds raw secp256k1 public keys directly in scriptPubKey.';
      recommendation = hasBalance
        ? 'Migrate funds to P2WSH multisig without address reuse.'
        : 'Do not send funds to bare multisig scripts.';
      break;

    case 'P2TR':
      if (input.taprootNumsInternalKey) {
        if (hasSpent) {
          publicKeyExposed = true;
          riskLevel = hasBalance ? 'CRITICAL' : 'LOW';
          exposureReason =
            'Taproot script-path-only (BIP-341 NUMS internal key) with prior spend: script leaf and public key(s) were revealed in witness.';
          recommendation = hasBalance
            ? 'Sweep remaining funds to a fresh, never-spent address immediately.'
            : 'Script path is already revealed on-chain. Never reuse this Taproot address.';
        } else {
          publicKeyExposed = false;
          riskLevel = 'LOW';
          exposureReason =
            'Taproot script-path-only using BIP-341 NUMS unspendable internal key; key-path is provably disabled and script has not been revealed yet.';
          recommendation =
            'Safe while unspent; spend cleanly once and never reuse. Track BIP-360 (P2MR) for native key-path-free outputs.';
        }
      } else {
        publicKeyExposed = true;
        riskLevel = hasBalance ? 'HIGH' : 'LOW';
        exposureReason =
          'Taproot output exposes the 32-byte tweaked Schnorr public key directly in scriptPubKey (key-path spendable under BIP-341).';
        recommendation = hasBalance
          ? 'Monitor BIP-360 (P2MR) / post-quantum soft-fork proposals; avoid long-term cold storage in standard BIP-341 key-path P2TR unless using a provably unspendable NUMS internal key.'
          : 'Avoid reusing this Taproot address; consider P2WPKH/P2WSH without reuse for cold storage until BIP-360/P2MR is available.';
      }
      break;

    case 'P2PKH':
    case 'P2WPKH':
    case 'P2SH':
    case 'P2WSH':
      if (hasSpent) {
        publicKeyExposed = true;
        riskLevel = hasBalance ? 'CRITICAL' : 'LOW';
        exposureReason =
          'Address reuse detected (spentTxoCount > 0): public key or redeem/witness script was revealed in prior spending transaction input.';
        recommendation = hasBalance
          ? 'Sweep remaining funds to a fresh, never-spent address immediately to eliminate Shor exposure.'
          : 'Address is spent and public key/script is public. Never reuse this address for future deposits.';
      } else {
        publicKeyExposed = false;
        riskLevel = 'LOW';
        exposureReason =
          'Hashed script output with zero prior spends; raw public key has not been revealed on-chain.';
        recommendation =
          'Keep unspent until needed, spend all UTXOs cleanly in one transaction, and never reuse the address afterward.';
      }
      break;

    case 'OP_RETURN':
      publicKeyExposed = false;
      riskLevel = 'INFO';
      exposureReason = 'Unspendable OP_RETURN data carrier output.';
      recommendation = 'No quantum key exposure action required.';
      break;

    default:
      publicKeyExposed = false;
      riskLevel = 'INFO';
      exposureReason = 'Unrecognized script pattern; manual inspection recommended.';
      recommendation = 'Verify scriptPubKey manually before storing significant value.';
      break;
  }

  return {
    target: input.target,
    scriptType,
    riskLevel,
    publicKeyExposed,
    exposureReason,
    recommendation,
    balanceSats: input.balanceSats,
    fundedTxoCount: input.fundedTxoCount,
    spentTxoCount: input.spentTxoCount,
    ...(input.taprootNumsInternalKey !== undefined
      ? { taprootNumsInternalKey: input.taprootNumsInternalKey }
      : {}),
  };
}

export function buildAuditReport(
  results: AuditResult[],
  apiUrl: string,
  version: string,
  privacyWarning?: string
): AuditReport {
  let criticalCount = 0;
  let highCount = 0;
  let lowCount = 0;
  let exposedBalanceSats = 0;
  let totalBalanceSats = 0;

  for (const r of results) {
    totalBalanceSats += r.balanceSats;
    if (r.publicKeyExposed) {
      exposedBalanceSats += r.balanceSats;
    }
    if (r.riskLevel === 'CRITICAL') criticalCount++;
    else if (r.riskLevel === 'HIGH') highCount++;
    else if (r.riskLevel === 'LOW') lowCount++;
  }

  return {
    tool: 'btc-quantum-audit',
    version,
    generatedAt: new Date().toISOString(),
    apiUrl,
    ...(privacyWarning ? { privacyWarning } : {}),
    summary: {
      totalScanned: results.length,
      criticalCount,
      highCount,
      lowCount,
      exposedBalanceSats,
      totalBalanceSats,
    },
    results,
  };
}
