export type ScriptType =
  | 'P2PK'
  | 'P2MS'
  | 'P2TR'
  | 'P2PKH'
  | 'P2WPKH'
  | 'P2SH'
  | 'P2WSH'
  | 'OP_RETURN'
  | 'UNKNOWN';

export type RiskLevel = 'CRITICAL' | 'HIGH' | 'LOW' | 'INFO';

export interface AddressAuditInput {
  target: string;
  address?: string;
  scriptPubKeyHex?: string;
  fundedTxoCount: number;
  spentTxoCount: number;
  balanceSats: number;
  taprootNumsInternalKey?: boolean;
}

export interface AuditResult {
  target: string;
  scriptType: ScriptType;
  riskLevel: RiskLevel;
  publicKeyExposed: boolean;
  exposureReason: string;
  recommendation: string;
  balanceSats: number;
  fundedTxoCount: number;
  spentTxoCount: number;
  taprootNumsInternalKey?: boolean;
}

export interface AuditReport {
  tool: string;
  version: string;
  generatedAt: string;
  apiUrl: string;
  privacyWarning?: string;
  summary: {
    totalScanned: number;
    criticalCount: number;
    highCount: number;
    lowCount: number;
    exposedBalanceSats: number;
    totalBalanceSats: number;
  };
  results: AuditResult[];
}
