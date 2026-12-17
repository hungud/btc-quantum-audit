# btc-quantum-audit

**[English](README.md) | [Tiếng Việt](README.vi.md)**

A lightweight, privacy-conscious CLI and TypeScript library to audit Bitcoin addresses, extended public keys (`xpub`/`ypub`/`zpub`), and transaction outputs for post-quantum (Shor's algorithm) public key exposure on `secp256k1`.

**Zero private key access:** `btc-quantum-audit` only inspects public addresses, extended public keys, and on-chain spend counts. Extended private keys (`xprv`/`yprv`/`zprv`) are explicitly rejected.

![Live Mainnet QA Report](docs/qa_live_audit_report.png)

## Why Quantum Readiness Matters for Bitcoin

Cryptographically Relevant Quantum Computers (CRQCs) running Shor's algorithm threaten `secp256k1` (ECDSA and Schnorr) whenever raw public keys are exposed on-chain:

| Script Type | Public Key Exposure | Risk Level (when funded) | Notes |
|---|---|---|---|
| `P2PK` | Exposed permanently in `scriptPubKey` | `CRITICAL` | Legacy pay-to-pubkey outputs (detected via `--tx`) |
| `P2MS` | Exposed permanently in `scriptPubKey` | `CRITICAL` | Bare multisig outputs |
| `P2TR` | Exposed directly as 32-byte tweaked key | `HIGH` | Standard BIP-341 Taproot allows key-path spend; track BIP-360 (`P2MR`) |
| `P2PKH` / `P2WPKH` / `P2SH` / `P2WSH` (reused) | Exposed on-chain in prior `scriptSig`/`witness` | `CRITICAL` | Address has `spent_txo_count > 0` and still holds funds |
| `P2PKH` / `P2WPKH` / `P2SH` / `P2WSH` (unspent) | Protected behind `HASH160` / `SHA256` | `LOW` | Safe until spent, provided the address is never reused |

## Installation & Quick Start

Requires Node.js `>= 20`.

```bash
npm install
npm run build
```

### 0. Launch Interactive Local Web UI (`v0.3.0`)

Start the built-in local scanner dashboard on `http://127.0.0.1:8787` (no external web server required):

```bash
node dist/src/cli.js serve --port 8787
```

### 1. Audit Public Addresses

```bash
node dist/src/cli.js --address 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa,bc1p5d7rjq7g6rdk2yhzks9smlaqtedr4dekq08ge8ztwac72sfr9rusxg3297 --format md
```

### 2. Audit an HD Wallet (`xpub` / `ypub` / `zpub`) Locally

Derives both receive (`0/*`) and change (`1/*`) chains locally using `@scure/bip32` + `@scure/btc-signer`, stopping after `--gap-limit` consecutive unused addresses (default `20`):

```bash
node dist/src/cli.js --xpub zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs --gap-limit 20 --format html --out report.html
```

### 3. Audit Output Descriptors & Taproot NUMS Keys (`v0.4.0`)

Supports `pkh()`, `wpkh()`, `sh(wpkh())`, `wsh(multi|sortedmulti())`, and `tr()` (with BIP-341 NUMS internal key detection to distinguish script-path-only `P2TR` from key-path-exposed `P2TR`):

```bash
node dist/src/cli.js --descriptor "tr(50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0,pk(xpub.../0/*))" --gap-limit 20
```

### 4. Audit Raw Transaction Outputs (`P2PK` / `P2MS`)

```bash
node dist/src/cli.js --tx 4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b --format md
```

### 4. Output Formats

- `--format md` — Markdown table + recommendations (default)
- `--format json` — Machine-readable JSON report
- `--format html` — Self-contained dark-theme HTML dashboard

## Privacy & Self-Hosted Node Support

Querying multiple addresses against a public Esplora/Mempool API allows a third-party server to correlate your wallet addresses. By default, `btc-quantum-audit` prints a privacy warning when using a public endpoint.

For full privacy, point `--api-url` to your own local Esplora/Mempool instance:

```bash
node dist/src/cli.js --xpub zpub... --api-url http://127.0.0.1:3000/api
```

## Library Usage

```ts
import { EsploraClient, auditAddress, buildAuditReport, scanXpub } from 'btc-quantum-audit';

const client = new EsploraClient({ apiUrl: 'http://127.0.0.1:3000/api' });
const entries = await scanXpub('zpub...', client, 20);
const results = entries.map(auditAddress);
const report = buildAuditReport(results, client.apiUrl, '0.2.0');
```

## Offline Testing

All 15 unit tests run 100% offline using mocked Esplora fixtures and standard BIP-32/BIP-84 test vectors:

```bash
npm test
```

![Offline Unit Tests Red to Green](docs/qa_tests_red_green.png)

## Roadmap

- **v0.4.0 (Done):** Output Descriptors (`pkh`, `wpkh`, `sh(wpkh)`, `wsh(multi|sortedmulti)`, `tr`) + automatic BIP-341 NUMS internal key detection for script-path-only Taproot.
- **v0.3.0 (Done):** Built-in interactive local Web UI (`serve`), wide responsive dashboard layout, clickable `mempool.space` verification links, JSON/Markdown/HTML exports.
- **v0.2.0 (Done):** Address & `scriptPubKey` classifier, `--tx` raw output scanner, local `xpub`/`ypub`/`zpub` scanner (`0/*` & `1/*` with gap limit), self-hosted `--api-url`, offline CI test suite (15/15 passing).
- **Next:** Output Descriptors (`wpkh(...)`, `tr(...)`, `wsh(multi(...))`), native Electrum & Bitcoin Core RPC adapters, and BIP-360 (`P2MR`) migration checklists.

## License

MIT
