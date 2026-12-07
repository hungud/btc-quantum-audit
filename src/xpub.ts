import { HDKey } from '@scure/bip32';
import * as btc from '@scure/btc-signer';
import type { EsploraClient } from './esplora.js';
import type { AddressAuditInput } from './types.js';

export type ExtKeyKind = 'xpub' | 'ypub' | 'zpub' | 'tpub' | 'vpub';

const BIP32_VERSIONS = {
  xpub: { private: 0x0488ade4, public: 0x0488b21e },
  ypub: { private: 0x049d7878, public: 0x049d7cb2 },
  zpub: { private: 0x04b2430c, public: 0x04b24746 },
  tpub: { private: 0x04358394, public: 0x043587cf },
  vpub: { private: 0x045f18bc, public: 0x045f1cf6 },
} as const;

export function detectExtKeyKind(extKey: string): ExtKeyKind {
  const trimmed = extKey.trim();
  const lowerPrefix = trimmed.slice(0, 4).toLowerCase();

  if (
    lowerPrefix === 'xprv' ||
    lowerPrefix === 'yprv' ||
    lowerPrefix === 'zprv' ||
    lowerPrefix === 'tprv' ||
    lowerPrefix === 'vprv'
  ) {
    throw new Error(
      'Refusing extended private key. Only public extended keys (xpub/ypub/zpub/tpub/vpub) are permitted.'
    );
  }

  if (
    lowerPrefix === 'xpub' ||
    lowerPrefix === 'ypub' ||
    lowerPrefix === 'zpub' ||
    lowerPrefix === 'tpub' ||
    lowerPrefix === 'vpub'
  ) {
    return lowerPrefix;
  }

  throw new Error(`Unsupported extended key prefix "${trimmed.slice(0, 4)}".`);
}

export function deriveAddressFromXpub(
  extPubKey: string,
  chain: 0 | 1,
  index: number
): string {
  const kind = detectExtKeyKind(extPubKey);
  const versions = BIP32_VERSIONS[kind];
  const node = HDKey.fromExtendedKey(extPubKey.trim(), versions);
  const child = node.deriveChild(chain).deriveChild(index);
  if (!child.publicKey) {
    throw new Error(`Failed to derive public key at ${chain}/${index}`);
  }

  const network = kind === 'tpub' || kind === 'vpub' ? btc.TEST_NETWORK : btc.NETWORK;

  if (kind === 'xpub' || kind === 'tpub') {
    const out = btc.p2pkh(child.publicKey, network);
    if (!out.address) throw new Error('Failed to encode P2PKH address');
    return out.address;
  }

  if (kind === 'ypub') {
    const inner = btc.p2wpkh(child.publicKey, network);
    const out = btc.p2sh(inner, network);
    if (!out.address) throw new Error('Failed to encode P2SH-P2WPKH address');
    return out.address;
  }

  // zpub / vpub -> Native SegWit P2WPKH
  const out = btc.p2wpkh(child.publicKey, network);
  if (!out.address) throw new Error('Failed to encode P2WPKH address');
  return out.address;
}

export async function scanXpub(
  extPubKey: string,
  client: EsploraClient,
  gapLimit = 20
): Promise<AddressAuditInput[]> {
  if (!Number.isInteger(gapLimit) || gapLimit < 1) {
    throw new Error(`Invalid gapLimit "${gapLimit}". Must be a positive integer.`);
  }

  // Validate key upfront (also rejects xprv/yprv/zprv immediately)
  detectExtKeyKind(extPubKey);

  const discovered: AddressAuditInput[] = [];

  for (const chain of [0, 1] as const) {
    let consecutiveUnused = 0;
    let index = 0;

    while (consecutiveUnused < gapLimit) {
      const address = deriveAddressFromXpub(extPubKey, chain, index);
      const stats = await client.fetchAddressStats(address);
      const isUsed = stats.fundedTxoCount > 0 || stats.spentTxoCount > 0;

      if (isUsed) {
        consecutiveUnused = 0;
        discovered.push({
          ...stats,
          target: `[${chain}/${index}] ${address}`,
        });
      } else {
        consecutiveUnused++;
      }

      index++;
    }
  }

  return discovered;
}
