import type { AddressAuditInput } from './types.js';

export interface EsploraAddressResponse {
  address: string;
  chain_stats: {
    funded_txo_count: number;
    funded_txo_sum: number;
    spent_txo_count: number;
    spent_txo_sum: number;
    tx_count: number;
  };
  mempool_stats: {
    funded_txo_count: number;
    funded_txo_sum: number;
    spent_txo_count: number;
    spent_txo_sum: number;
    tx_count: number;
  };
}

export interface EsploraTxResponse {
  txid: string;
  vout: Array<{
    scriptpubkey: string;
    scriptpubkey_type: string;
    scriptpubkey_address?: string;
    value: number;
  }>;
}

export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export interface EsploraClientOptions {
  apiUrl?: string;
  maxRetries?: number;
  retryDelayMs?: number;
  fetchFn?: FetchLike;
}

const DEFAULT_API_URL = 'https://mempool.space/api';

export function isPublicApiUrl(apiUrl: string): boolean {
  try {
    const parsed = new URL(apiUrl);
    const host = parsed.hostname.toLowerCase();
    return !(
      host === 'localhost' ||
      host === '127.0.0.1' ||
      host === '::1' ||
      host.endsWith('.local') ||
      host.endsWith('.onion')
    );
  } catch {
    return true;
  }
}

export class EsploraClient {
  readonly apiUrl: string;
  private readonly maxRetries: number;
  private readonly retryDelayMs: number;
  private readonly fetchFn: FetchLike;

  constructor(options: EsploraClientOptions = {}) {
    this.apiUrl = (options.apiUrl ?? DEFAULT_API_URL).replace(/\/+$/, '');
    this.maxRetries = options.maxRetries ?? 3;
    this.retryDelayMs = options.retryDelayMs ?? 500;
    this.fetchFn = options.fetchFn ?? fetch;
  }

  getPrivacyWarning(): string | undefined {
    if (!isPublicApiUrl(this.apiUrl)) return undefined;
    return (
      `Using public Esplora API (${this.apiUrl}). Querying multiple addresses from a single ` +
      'session may allow the third-party server to correlate your wallet addresses. ' +
      'For full privacy, run a local Esplora/Mempool instance and pass --api-url.'
    );
  }

  async fetchAddressStats(address: string): Promise<AddressAuditInput> {
    const url = `${this.apiUrl}/address/${encodeURIComponent(address.trim())}`;
    const data = await this.fetchJsonWithRetry<EsploraAddressResponse>(url);

    const fundedTxoCount =
      data.chain_stats.funded_txo_count + data.mempool_stats.funded_txo_count;
    const spentTxoCount =
      data.chain_stats.spent_txo_count + data.mempool_stats.spent_txo_count;
    const fundedSum =
      data.chain_stats.funded_txo_sum + data.mempool_stats.funded_txo_sum;
    const spentSum =
      data.chain_stats.spent_txo_sum + data.mempool_stats.spent_txo_sum;

    return {
      target: data.address,
      address: data.address,
      fundedTxoCount,
      spentTxoCount,
      balanceSats: Math.max(0, fundedSum - spentSum),
    };
  }

  async fetchTransactionOutputs(txid: string): Promise<AddressAuditInput[]> {
    const cleanTxid = txid.trim();
    const url = `${this.apiUrl}/tx/${encodeURIComponent(cleanTxid)}`;
    const data = await this.fetchJsonWithRetry<EsploraTxResponse>(url);

    return data.vout.map((out, index) => ({
      target: `${cleanTxid.slice(0, 12)}...#${index}`,
      address: out.scriptpubkey_address,
      scriptPubKeyHex: out.scriptpubkey,
      fundedTxoCount: 1,
      spentTxoCount: 0,
      balanceSats: out.value,
    }));
  }

  private async fetchJsonWithRetry<T>(url: string): Promise<T> {
    let lastError: unknown;

    for (let attempt = 0; attempt <= this.maxRetries; attempt++) {
      try {
        const res = await this.fetchFn(url, {
          headers: { Accept: 'application/json' },
        });

        if (res.status === 429 || res.status >= 500) {
          if (attempt < this.maxRetries) {
            await sleep(this.retryDelayMs * Math.pow(2, attempt));
            continue;
          }
          throw new Error(`HTTP ${res.status} from ${url}`);
        }

        if (!res.ok) {
          const text = await res.text();
          throw new Error(`HTTP ${res.status} from ${url}: ${text.slice(0, 200)}`);
        }

        return (await res.json()) as T;
      } catch (err) {
        lastError = err;
        if (attempt < this.maxRetries) {
          await sleep(this.retryDelayMs * Math.pow(2, attempt));
        }
      }
    }

    throw lastError instanceof Error ? lastError : new Error(String(lastError));
  }
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
