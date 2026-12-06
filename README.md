# btc-quantum-audit

A lightweight, privacy-conscious CLI and TypeScript library to audit Bitcoin public addresses and scriptPubKeys for post-quantum (Shor's algorithm) public key exposure on `secp256k1`.

**Zero private key access:** `btc-quantum-audit` only inspects public addresses, public scriptPubKeys, and on-chain spend counts. It never touches private keys, mnemonics, or seed phrases.

## Why Quantum Readiness Matters for Bitcoin

Cryptographically Relevant Quantum Computers (CRQCs) running Shor's algorithm threaten elliptic curve cryptography (`secp256k1` ECDSA and Schnorr) when raw public keys are exposed on-chain:

| Script Type | Public Key Exposure | Risk Level (when funded) | Notes |
|---|---|---|---|
| `P2PK` | Exposed permanently in `scriptPubKey` | `CRITICAL` | Legacy pay-to-pubkey outputs |
| `P2MS` | Exposed permanently in `scriptPubKey` | `CRITICAL` | Bare multisig outputs |
| `P2TR` | Exposed directly as 32-byte tweaked key | `HIGH` | Standard BIP-341 Taproot allows key-path spend; track BIP-360 (P2MR) |
| `P2PKH` / `P2WPKH` / `P2SH` / `P2WSH` (reused) | Exposed on-chain in prior `scriptSig`/`witness` | `CRITICAL` | Address has `spent_txo_count > 0` and still holds funds |
| `P2PKH` / `P2WPKH` / `P2SH` / `P2WSH` (unspent) | Protected behind `HASH160` / `SHA256` | `LOW` | Safe until spent, provided the address is never reused |

## Installation & Quick Start

Requires Node.js `>= 20`.

```bash
npm install
npm run build
```

Run an audit via CLI:

```bash
node dist/src/cli.js --address 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa,bc1p5d7rjq7g6rdk2yhzks9smlaqtedr4dekq08ge8ztwac72sfr9rusxg3297 --format md
```

Scan a list of addresses from a file and output JSON:

```bash
node dist/src/cli.js --file addresses.txt --format json --out report.json
```

## Privacy & Self-Hosted Node Support

Querying multiple addresses against a public Esplora/Mempool API allows a third-party server to correlate your wallet addresses. By default, `btc-quantum-audit` prints a privacy warning when using a public endpoint.

For full privacy, point `--api-url` to your own local Esplora/Mempool instance:

```bash
node dist/src/cli.js --file addresses.txt --api-url http://127.0.0.1:3000/api
```

## Library Usage

```ts
import { EsploraClient, auditAddress, buildAuditReport } from 'btc-quantum-audit';

const client = new EsploraClient({ apiUrl: 'http://127.0.0.1:3000/api' });
const stats = await client.fetchAddressStats('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4');
const result = auditAddress(stats);
const report = buildAuditReport([result], client.apiUrl, '0.1.0');
```

## Offline Testing

All unit tests run 100% offline using mocked Esplora fixtures:

```bash
npm test
```

## Roadmap

- Phase 1 (Done): Address & `scriptPubKey` classifier (`P2PK`, `P2MS`, `P2TR`, `P2PKH`, `P2WPKH`, `P2SH`, `P2WSH`), Esplora client with retry/backoff and privacy warning, JSON/Markdown reports, offline test suite.
- Phase 2 (Planned): Local `xpub` / `zpub` / Output Descriptor derivation (`@scure/bip32`) with configurable gap limit, Electrum server adapter, and BIP-360 (`P2MR`) readiness checks.

## License

MIT
