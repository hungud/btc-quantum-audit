import { HDKey } from '@scure/bip32';
import * as btc from '@scure/btc-signer';
import type { EsploraClient } from './esplora.js';
import type { AddressAuditInput } from './types.js';

export interface ParsedDescriptorInfo {
  kind: 'pkh' | 'wpkh' | 'sh-wpkh' | 'wsh-multi' | 'tr';
  isRanged: boolean;
  isMultipath: boolean;
  taprootNumsInternalKey: boolean;
}

const BIP341_NUMS_X_HEX =
  '50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0';

const BIP32_VERSIONS: Record<string, { private: number; public: number }> = {
  xpub: { private: 0x0488ade4, public: 0x0488b21e },
  ypub: { private: 0x049d7878, public: 0x049d7cb2 },
  zpub: { private: 0x04b2430c, public: 0x04b24746 },
  tpub: { private: 0x04358394, public: 0x043587cf },
  vpub: { private: 0x045f18bc, public: 0x045f1cf6 },
};

function stripChecksum(descriptor: string): string {
  const trimmed = descriptor.trim();
  const hashIdx = trimmed.indexOf('#');
  return hashIdx >= 0 ? trimmed.slice(0, hashIdx).trim() : trimmed;
}

function assertNoPrivateKeys(descriptor: string): void {
  if (/\b(xprv|yprv|zprv|tprv|vprv)[1-9A-HJ-NP-Za-km-z]+/i.test(descriptor)) {
    throw new Error(
      'Refusing extended private key inside descriptor. Only public keys/xpubs are permitted.'
    );
  }
}

function splitTopLevelArgs(inner: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    if (ch === '(' || ch === '{' || ch === '[') depth++;
    else if (ch === ')' || ch === '}' || ch === ']') depth--;
    else if (ch === ',' && depth === 0) {
      parts.push(inner.slice(start, i).trim());
      start = i + 1;
    }
  }
  const last = inner.slice(start).trim();
  if (last) parts.push(last);
  return parts;
}

function unwrapFn(expr: string, name: string): string | undefined {
  const trimmed = expr.trim();
  const prefix = `${name}(`;
  if (!trimmed.startsWith(prefix) || !trimmed.endsWith(')')) return undefined;
  return trimmed.slice(prefix.length, -1).trim();
}

export function isBip341NumsKey(keyExpr: string): boolean {
  const cleaned = stripOrigin(keyExpr).toLowerCase();
  if (cleaned === BIP341_NUMS_X_HEX) return true;
  if ((cleaned.startsWith('02') || cleaned.startsWith('03')) && cleaned.length === 66) {
    return cleaned.slice(2) === BIP341_NUMS_X_HEX;
  }
  return false;
}

function stripOrigin(keyExpr: string): string {
  return keyExpr.trim().replace(/^\[[^\]]+\]/, '').trim();
}

function resolveKeyToPubkeyBytes(
  keyExpr: string,
  chain: 0 | 1,
  index: number,
  xOnly = false
): Uint8Array {
  const withoutOrigin = stripOrigin(keyExpr);

  // Raw hex public key (32-byte x-only or 33-byte compressed)
  if (/^[0-9a-fA-F]{64}$/.test(withoutOrigin)) {
    const raw = Buffer.from(withoutOrigin, 'hex');
    return xOnly ? raw : Buffer.concat([Buffer.from([0x02]), raw]);
  }
  if (/^(02|03)[0-9a-fA-F]{64}$/.test(withoutOrigin)) {
    const raw = Buffer.from(withoutOrigin, 'hex');
    return xOnly ? raw.subarray(1) : raw;
  }

  // Extended public key with optional derivation path, e.g. xpub.../<0;1>/* or xpub.../0/*
  const slashIdx = withoutOrigin.indexOf('/');
  const extKey = slashIdx >= 0 ? withoutOrigin.slice(0, slashIdx) : withoutOrigin;
  const pathPart = slashIdx >= 0 ? withoutOrigin.slice(slashIdx + 1) : '';
  const prefix = extKey.slice(0, 4).toLowerCase();
  const versions = BIP32_VERSIONS[prefix];
  if (!versions) {
    throw new Error(`Unsupported key expression in descriptor: "${keyExpr}"`);
  }

  let node = HDKey.fromExtendedKey(extKey, versions);
  if (pathPart) {
    const segments = pathPart.split('/').filter(Boolean);
    for (const seg of segments) {
      if (seg === '*') {
        node = node.deriveChild(index);
      } else if (/^<0;1>$/.test(seg) || /^<1;0>$/.test(seg)) {
        node = node.deriveChild(chain);
      } else if (/^\d+$/.test(seg)) {
        node = node.deriveChild(Number(seg));
      } else {
        throw new Error(`Unsupported derivation segment "${seg}" in descriptor`);
      }
    }
  }

  if (!node.publicKey) {
    throw new Error(`Failed to derive public key from "${keyExpr}"`);
  }
  return xOnly ? node.publicKey.subarray(1) : node.publicKey;
}

function detectNetworkFromDescriptor(descriptor: string): typeof btc.NETWORK {
  return /\b(tpub|vpub)[1-9A-HJ-NP-Za-km-z]+/i.test(descriptor)
    ? btc.TEST_NETWORK
    : btc.NETWORK;
}

export function inspectDescriptor(descriptor: string): ParsedDescriptorInfo {
  const clean = stripChecksum(descriptor);
  assertNoPrivateKeys(clean);

  const isRanged = clean.includes('/*');
  const isMultipath = /<0;1>|<1;0>/.test(clean);

  if (unwrapFn(clean, 'pkh') !== undefined) {
    return { kind: 'pkh', isRanged, isMultipath, taprootNumsInternalKey: false };
  }
  if (unwrapFn(clean, 'wpkh') !== undefined) {
    return { kind: 'wpkh', isRanged, isMultipath, taprootNumsInternalKey: false };
  }
  const shInner = unwrapFn(clean, 'sh');
  if (shInner !== undefined && unwrapFn(shInner, 'wpkh') !== undefined) {
    return { kind: 'sh-wpkh', isRanged, isMultipath, taprootNumsInternalKey: false };
  }
  const wshInner = unwrapFn(clean, 'wsh');
  if (
    wshInner !== undefined &&
    (unwrapFn(wshInner, 'multi') !== undefined || unwrapFn(wshInner, 'sortedmulti') !== undefined)
  ) {
    return { kind: 'wsh-multi', isRanged, isMultipath, taprootNumsInternalKey: false };
  }
  const trInner = unwrapFn(clean, 'tr');
  if (trInner !== undefined) {
    const args = splitTopLevelArgs(trInner);
    const hasScriptTree = args.length >= 2;
    const nums = hasScriptTree && isBip341NumsKey(args[0]);
    return { kind: 'tr', isRanged, isMultipath, taprootNumsInternalKey: nums };
  }

  throw new Error(
    `Unsupported descriptor "${clean}". Supported: pkh(), wpkh(), sh(wpkh()), wsh(multi|sortedmulti()), tr().`
  );
}

export function deriveDescriptorAddress(
  descriptor: string,
  chain: 0 | 1,
  index: number
): { address: string; taprootNumsInternalKey: boolean } {
  const clean = stripChecksum(descriptor);
  const info = inspectDescriptor(clean);
  const network = detectNetworkFromDescriptor(clean);

  if (info.kind === 'pkh') {
    const keyExpr = unwrapFn(clean, 'pkh')!;
    const pub = resolveKeyToPubkeyBytes(keyExpr, chain, index);
    const out = btc.p2pkh(pub, network);
    if (!out.address) throw new Error('Failed to encode pkh() address');
    return { address: out.address, taprootNumsInternalKey: false };
  }

  if (info.kind === 'wpkh') {
    const keyExpr = unwrapFn(clean, 'wpkh')!;
    const pub = resolveKeyToPubkeyBytes(keyExpr, chain, index);
    const out = btc.p2wpkh(pub, network);
    if (!out.address) throw new Error('Failed to encode wpkh() address');
    return { address: out.address, taprootNumsInternalKey: false };
  }

  if (info.kind === 'sh-wpkh') {
    const wpkhExpr = unwrapFn(clean, 'sh')!;
    const keyExpr = unwrapFn(wpkhExpr, 'wpkh')!;
    const pub = resolveKeyToPubkeyBytes(keyExpr, chain, index);
    const out = btc.p2sh(btc.p2wpkh(pub, network), network);
    if (!out.address) throw new Error('Failed to encode sh(wpkh()) address');
    return { address: out.address, taprootNumsInternalKey: false };
  }

  if (info.kind === 'wsh-multi') {
    const wshInner = unwrapFn(clean, 'wsh')!;
    const sortedArgs = unwrapFn(wshInner, 'sortedmulti');
    const multiArgs = sortedArgs ?? unwrapFn(wshInner, 'multi')!;
    const parts = splitTopLevelArgs(multiArgs);
    const threshold = Number(parts[0]);
    const pubkeys = parts.slice(1).map((k) => resolveKeyToPubkeyBytes(k, chain, index));
    const orderedPubkeys = sortedArgs
      ? [...pubkeys].sort((a, b) => Buffer.compare(a, b))
      : pubkeys;
    const scriptOut = btc.p2wsh(btc.p2ms(threshold, orderedPubkeys), network);
    if (!scriptOut.address) throw new Error('Failed to encode wsh(multi()) address');
    return { address: scriptOut.address, taprootNumsInternalKey: false };
  }

  // tr(KEY) or tr(KEY, pk(LEAF_KEY))
  const trInner = unwrapFn(clean, 'tr')!;
  const args = splitTopLevelArgs(trInner);
  const internalPub = resolveKeyToPubkeyBytes(args[0], chain, index, true);

  if (args.length === 1) {
    const out = btc.p2tr(internalPub, undefined, network);
    if (!out.address) throw new Error('Failed to encode tr() address');
    return { address: out.address, taprootNumsInternalKey: false };
  }

  const leafExpr = args[1];
  const pkLeaf = unwrapFn(leafExpr, 'pk');
  if (!pkLeaf) {
    throw new Error(`Unsupported Taproot script tree expression: "${leafExpr}". Currently supports pk().`);
  }
  const leafPub = resolveKeyToPubkeyBytes(pkLeaf, chain, index, true);
  const leafScript = btc.p2tr_pk(leafPub);
  const out = btc.p2tr(internalPub, { script: leafScript.script }, network);
  if (!out.address) throw new Error('Failed to encode tr(KEY, pk()) address');
  return { address: out.address, taprootNumsInternalKey: info.taprootNumsInternalKey };
}

export async function scanDescriptor(
  descriptor: string,
  client: EsploraClient,
  gapLimit = 20
): Promise<AddressAuditInput[]> {
  if (!Number.isInteger(gapLimit) || gapLimit < 1) {
    throw new Error(`Invalid gapLimit "${gapLimit}". Must be a positive integer.`);
  }

  const info = inspectDescriptor(descriptor);
  const discovered: AddressAuditInput[] = [];

  if (!info.isRanged) {
    const { address, taprootNumsInternalKey } = deriveDescriptorAddress(descriptor, 0, 0);
    const stats = await client.fetchAddressStats(address);
    return [{ ...stats, target: address, taprootNumsInternalKey }];
  }

  const chains: Array<0 | 1> = info.isMultipath ? [0, 1] : [0];
  for (const chain of chains) {
    let consecutiveUnused = 0;
    let index = 0;

    while (consecutiveUnused < gapLimit) {
      const { address, taprootNumsInternalKey } = deriveDescriptorAddress(descriptor, chain, index);
      const stats = await client.fetchAddressStats(address);
      const isUsed = stats.fundedTxoCount > 0 || stats.spentTxoCount > 0;

      if (isUsed) {
        consecutiveUnused = 0;
        discovered.push({
          ...stats,
          target: `[${chain}/${index}] ${address}`,
          taprootNumsInternalKey,
        });
      } else {
        consecutiveUnused++;
      }
      index++;
    }
  }

  return discovered;
}
