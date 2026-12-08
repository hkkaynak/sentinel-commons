import { scanSecrets } from "../secret-scanner";
import { scanPii } from "../pii";
import type { ShieldAction, ShieldResult } from "../shield";
import { sha256Hex } from "../telemetry";

/**
 * SOC2, ISO 27001, KVKK & GDPR Tamper-Evident Audit Trail (Hash-Chained Ledger + KMS/WebCrypto).
 *
 * ZERO RAW DATA INVARIANT:
 * Under no circumstances is a raw prompt, raw secret, or raw PII value stored in an
 * audit entry. Only rule identifiers, redaction counts, SHA-256 digests, and compliance
 * mappings are recorded and cryptographically signed.
 */

export const GENESIS_HASH = "0000000000000000000000000000000000000000000000000000000000000000";

export type ComplianceControlId =
  | "SOC2 CC6.1"
  | "ISO 27001 A.8.12"
  | "KVKK Madde 12"
  | "GDPR Art. 32";

export const COMPLIANCE_CONTROLS: readonly ComplianceControlId[] = [
  "SOC2 CC6.1",
  "ISO 27001 A.8.12",
  "KVKK Madde 12",
  "GDPR Art. 32",
] as const;

export type SigningMethod = "aws-kms-sha256" | "webcrypto-hmac-sha256";

export interface RedactionCountSummary {
  secretsRedacted: number;
  piiRedacted: number;
  semanticEntitiesRedacted: number;
}

export interface AuditEntryPayload {
  sequence: number;
  eventId: string;
  timestamp: string;
  organizationId: string;
  surface: string;
  action: ShieldAction;
  riskScore: number;
  flaggedRules: string[];
  redactionSummary: RedactionCountSummary;
  sanitizedSha256: string;
  complianceControls: ComplianceControlId[];
  previousHash: string;
}

export interface SignedAuditEntry extends AuditEntryPayload {
  entryHash: string;
  signature: string;
  signingMethod: SigningMethod;
  keyId: string;
}

export interface AuditSignerOptions {
  /** Secret key for WebCrypto HMAC fallback. Defaults to env SENTINEL_AUDIT_SIGNING_KEY. */
  signingSecret?: string;
  /** AWS KMS Key ID or alias (e.g., alias/guardino-sentinel-audit). */
  kmsKeyId?: string;
  /** Optional AWS KMS HTTP endpoint for KMS Sign/Verify calls. */
  kmsEndpoint?: string;
  /** Optional AWS KMS bearer/session token for proxy or mock testing. */
  kmsAuthToken?: string;
  /** Custom fetch implementation for testing KMS calls. */
  fetchImpl?: typeof fetch;
}

export interface AuditVerificationResult {
  valid: boolean;
  entryCount: number;
  merkleRoot: string;
  firstTimestamp: string | null;
  lastTimestamp: string | null;
  brokenAtSequence: number | null;
  reason: string | null;
  complianceSummary: Record<ComplianceControlId, number>;
}

export interface ComplianceReportJson {
  reportVersion: "1.0";
  generatedAt: string;
  organizationId: string;
  verification: AuditVerificationResult;
  frameworks: {
    "SOC2 CC6.1": { description: string; matchedEvents: number };
    "ISO 27001 A.8.12": { description: string; matchedEvents: number };
    "KVKK Madde 12": { description: string; matchedEvents: number };
    "GDPR Art. 32": { description: string; matchedEvents: number };
  };
  entries: SignedAuditEntry[];
}

const DEFAULT_DEV_SIGNING_SECRET = "guardino-sentinel-default-audit-hmac-key-2026";

/**
 * Enforces the Zero Raw Data rule: verifies no string field contains raw secrets or PII.
 */
export function assertZeroRawData(candidateText: string): void {
  if (!candidateText) return;
  const secrets = scanSecrets(candidateText);
  if (secrets.findings.length > 0) {
    throw new Error("Zero-Raw-Data Violation: raw secret detected in audit payload");
  }
  const pii = scanPii(candidateText);
  if (pii.findings.length > 0) {
    throw new Error("Zero-Raw-Data Violation: raw PII detected in audit payload");
  }
}

/**
 * Deterministic canonical JSON serialization for cryptographic hashing.
 */
export function canonicalizePayload(payload: AuditEntryPayload): string {
  const ordered = {
    action: payload.action,
    complianceControls: [...payload.complianceControls],
    eventId: payload.eventId,
    flaggedRules: [...payload.flaggedRules],
    organizationId: payload.organizationId,
    previousHash: payload.previousHash,
    redactionSummary: {
      piiRedacted: payload.redactionSummary.piiRedacted,
      secretsRedacted: payload.redactionSummary.secretsRedacted,
      semanticEntitiesRedacted: payload.redactionSummary.semanticEntitiesRedacted,
    },
    riskScore: payload.riskScore,
    sanitizedSha256: payload.sanitizedSha256,
    sequence: payload.sequence,
    surface: payload.surface,
    timestamp: payload.timestamp,
  };
  return JSON.stringify(ordered);
}

export async function computeEntryHash(payload: AuditEntryPayload): Promise<string> {
  const canonical = canonicalizePayload(payload);
  return sha256Hex(`${payload.previousHash}:${canonical}`);
}

/**
 * Computes a binary SHA-256 Merkle tree root over all entry hashes in the ledger.
 */
export async function computeMerkleRoot(entryHashes: readonly string[]): Promise<string> {
  if (entryHashes.length === 0) return GENESIS_HASH;
  let layer = [...entryHashes];
  while (layer.length > 1) {
    const next: string[] = [];
    for (let i = 0; i < layer.length; i += 2) {
      const left = layer[i];
      const right = layer[i + 1] ?? left;
      next.push(await sha256Hex(`${left}:${right}`));
    }
    layer = next;
  }
  return layer[0];
}

async function hmacSha256Hex(message: string, secret: string): Promise<string> {
  const enc = new TextEncoder();
  const key = await globalThis.crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await globalThis.crypto.subtle.sign("HMAC", key, enc.encode(message));
  return Array.from(new Uint8Array(sig), (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Signs an entryHash via AWS KMS (if configured and reachable) or WebCrypto HMAC-SHA256 fallback.
 */
export async function signEntryHash(
  entryHash: string,
  opts: AuditSignerOptions = {},
): Promise<{ signature: string; signingMethod: SigningMethod; keyId: string }> {
  const kmsKeyId = opts.kmsKeyId ?? process.env.AWS_KMS_AUDIT_KEY_ID;
  const kmsEndpoint = opts.kmsEndpoint ?? process.env.AWS_KMS_ENDPOINT;

  if (kmsKeyId && kmsEndpoint) {
    const fetchFn = opts.fetchImpl ?? globalThis.fetch;
    try {
      const res = await fetchFn(kmsEndpoint, {
        method: "POST",
        headers: {
          "content-type": "application/x-amz-json-1.1",
          "x-amz-target": "TrentService.Sign",
          ...(opts.kmsAuthToken ? { authorization: `Bearer ${opts.kmsAuthToken}` } : {}),
        },
        body: JSON.stringify({
          KeyId: kmsKeyId,
          Message: entryHash,
          MessageType: "DIGEST",
          SigningAlgorithm: "RSASSA_PSS_SHA_256",
        }),
      });
      if (res.ok) {
        const data = (await res.json()) as { Signature?: string; KeyId?: string };
        if (data.Signature) {
          return {
            signature: data.Signature,
            signingMethod: "aws-kms-sha256",
            keyId: data.KeyId ?? kmsKeyId,
          };
        }
      }
    } catch {
      // Fall through seamlessly to WebCrypto HMAC-SHA256 fallback
    }
  }

  const secret =
    opts.signingSecret ??
    process.env.SENTINEL_AUDIT_SIGNING_KEY ??
    DEFAULT_DEV_SIGNING_SECRET;
  const signature = await hmacSha256Hex(entryHash, secret);
  return {
    signature,
    signingMethod: "webcrypto-hmac-sha256",
    keyId: kmsKeyId ?? "local-hmac-sha256-v1",
  };
}

export async function verifyEntrySignature(
  entry: SignedAuditEntry,
  opts: AuditSignerOptions = {},
): Promise<boolean> {
  if (entry.signingMethod === "aws-kms-sha256") {
    const kmsEndpoint = opts.kmsEndpoint ?? process.env.AWS_KMS_ENDPOINT;
    if (kmsEndpoint) {
      const fetchFn = opts.fetchImpl ?? globalThis.fetch;
      try {
        const res = await fetchFn(kmsEndpoint, {
          method: "POST",
          headers: {
            "content-type": "application/x-amz-json-1.1",
            "x-amz-target": "TrentService.Verify",
            ...(opts.kmsAuthToken ? { authorization: `Bearer ${opts.kmsAuthToken}` } : {}),
          },
          body: JSON.stringify({
            KeyId: entry.keyId,
            Message: entry.entryHash,
            MessageType: "DIGEST",
            Signature: entry.signature,
            SigningAlgorithm: "RSASSA_PSS_SHA_256",
          }),
        });
        if (res.ok) {
          const data = (await res.json()) as { SignatureValid?: boolean };
          return data.SignatureValid === true;
        }
      } catch {
        return false;
      }
    }
    return false;
  }

  const secret =
    opts.signingSecret ??
    process.env.SENTINEL_AUDIT_SIGNING_KEY ??
    DEFAULT_DEV_SIGNING_SECRET;
  const expected = await hmacSha256Hex(entry.entryHash, secret);
  return expected === entry.signature;
}

export interface CreateAuditEntryInput {
  shieldResult: ShieldResult;
  organizationId?: string;
  surface?: string;
  sequence?: number;
  previousHash?: string;
  eventId?: string;
  timestamp?: string;
  signerOptions?: AuditSignerOptions;
}

/**
 * Creates a single cryptographically signed, zero-raw-data audit entry from a `ShieldResult`.
 */
export async function createSignedAuditEntry(
  input: CreateAuditEntryInput,
): Promise<SignedAuditEntry> {
  const orgId = input.organizationId ?? "org_default";
  const surface = input.surface ?? "api:gateway";
  assertZeroRawData(orgId);
  assertZeroRawData(surface);

  const sanitizedSha256 = await sha256Hex(input.shieldResult.sanitized);
  const payload: AuditEntryPayload = {
    sequence: input.sequence ?? 1,
    eventId: input.eventId ?? globalThis.crypto.randomUUID(),
    timestamp: input.timestamp ?? new Date().toISOString(),
    organizationId: orgId,
    surface,
    action: input.shieldResult.action,
    riskScore: input.shieldResult.riskScore,
    flaggedRules: [...input.shieldResult.flaggedRules],
    redactionSummary: {
      secretsRedacted: input.shieldResult.redactions.secrets.length,
      piiRedacted: input.shieldResult.redactions.pii.length,
      semanticEntitiesRedacted: input.shieldResult.semantic?.entities.length ?? 0,
    },
    sanitizedSha256,
    complianceControls: [...COMPLIANCE_CONTROLS],
    previousHash: input.previousHash ?? GENESIS_HASH,
  };

  for (const rule of payload.flaggedRules) {
    assertZeroRawData(rule);
  }

  const entryHash = await computeEntryHash(payload);
  const signed = await signEntryHash(entryHash, input.signerOptions);

  return {
    ...payload,
    entryHash,
    signature: signed.signature,
    signingMethod: signed.signingMethod,
    keyId: signed.keyId,
  };
}

/**
 * Verifies an ordered chain of `SignedAuditEntry` items for tamper-evidence.
 */
export async function verifyAuditChain(
  entries: readonly SignedAuditEntry[],
  opts: AuditSignerOptions = {},
): Promise<AuditVerificationResult> {
  const complianceSummary: Record<ComplianceControlId, number> = {
    "SOC2 CC6.1": 0,
    "ISO 27001 A.8.12": 0,
    "KVKK Madde 12": 0,
    "GDPR Art. 32": 0,
  };

  if (entries.length === 0) {
    return {
      valid: true,
      entryCount: 0,
      merkleRoot: GENESIS_HASH,
      firstTimestamp: null,
      lastTimestamp: null,
      brokenAtSequence: null,
      reason: null,
      complianceSummary,
    };
  }

  let expectedPrevHash = GENESIS_HASH;
  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i];
    const expectedSequence = i + 1;

    if (entry.sequence !== expectedSequence) {
      return {
        valid: false,
        entryCount: entries.length,
        merkleRoot: GENESIS_HASH,
        firstTimestamp: entries[0].timestamp,
        lastTimestamp: entries[entries.length - 1].timestamp,
        brokenAtSequence: entry.sequence,
        reason: `Sequence mismatch at index ${i}: expected ${expectedSequence}, got ${entry.sequence}`,
        complianceSummary,
      };
    }

    if (entry.previousHash !== expectedPrevHash) {
      return {
        valid: false,
        entryCount: entries.length,
        merkleRoot: GENESIS_HASH,
        firstTimestamp: entries[0].timestamp,
        lastTimestamp: entries[entries.length - 1].timestamp,
        brokenAtSequence: entry.sequence,
        reason: `Broken previousHash link at sequence ${entry.sequence}`,
        complianceSummary,
      };
    }

    const recomputedHash = await computeEntryHash(entry);
    if (recomputedHash !== entry.entryHash) {
      return {
        valid: false,
        entryCount: entries.length,
        merkleRoot: GENESIS_HASH,
        firstTimestamp: entries[0].timestamp,
        lastTimestamp: entries[entries.length - 1].timestamp,
        brokenAtSequence: entry.sequence,
        reason: `Entry hash mismatch (tampered payload) at sequence ${entry.sequence}`,
        complianceSummary,
      };
    }

    const sigOk = await verifyEntrySignature(entry, opts);
    if (!sigOk) {
      return {
        valid: false,
        entryCount: entries.length,
        merkleRoot: GENESIS_HASH,
        firstTimestamp: entries[0].timestamp,
        lastTimestamp: entries[entries.length - 1].timestamp,
        brokenAtSequence: entry.sequence,
        reason: `Invalid cryptographic signature at sequence ${entry.sequence}`,
        complianceSummary,
      };
    }

    for (const ctrl of entry.complianceControls) {
      if (ctrl in complianceSummary) {
        complianceSummary[ctrl] += 1;
      }
    }

    expectedPrevHash = entry.entryHash;
  }

  const merkleRoot = await computeMerkleRoot(entries.map((e) => e.entryHash));
  return {
    valid: true,
    entryCount: entries.length,
    merkleRoot,
    firstTimestamp: entries[0].timestamp,
    lastTimestamp: entries[entries.length - 1].timestamp,
    brokenAtSequence: null,
    reason: null,
    complianceSummary,
  };
}

function escapeCsvCell(value: string | number): string {
  const str = String(value);
  if (/[",\n\r]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

/**
 * Generates a SOC2 / ISO 27001 / KVKK / GDPR compliance report in JSON or CSV format.
 */
export async function generateComplianceReport(
  entries: readonly SignedAuditEntry[],
  format: "json" | "csv" = "json",
  opts: AuditSignerOptions & { organizationId?: string } = {},
): Promise<ComplianceReportJson | string> {
  const verification = await verifyAuditChain(entries, opts);
  const orgId = opts.organizationId ?? entries[0]?.organizationId ?? "org_default";

  if (format === "csv") {
    const header = [
      "sequence",
      "eventId",
      "timestamp",
      "organizationId",
      "surface",
      "action",
      "riskScore",
      "flaggedRules",
      "secretsRedacted",
      "piiRedacted",
      "semanticEntitiesRedacted",
      "sanitizedSha256",
      "complianceControls",
      "previousHash",
      "entryHash",
      "signingMethod",
      "keyId",
      "chainValid",
    ].join(",");

    const rows = entries.map((e) =>
      [
        e.sequence,
        e.eventId,
        e.timestamp,
        e.organizationId,
        e.surface,
        e.action,
        e.riskScore,
        e.flaggedRules.join("|"),
        e.redactionSummary.secretsRedacted,
        e.redactionSummary.piiRedacted,
        e.redactionSummary.semanticEntitiesRedacted,
        e.sanitizedSha256,
        e.complianceControls.join("|"),
        e.previousHash,
        e.entryHash,
        e.signingMethod,
        e.keyId,
        verification.valid ? "TRUE" : "FALSE",
      ]
        .map(escapeCsvCell)
        .join(","),
    );
    return [header, ...rows].join("\n");
  }

  return {
    reportVersion: "1.0",
    generatedAt: new Date().toISOString(),
    organizationId: orgId,
    verification,
    frameworks: {
      "SOC2 CC6.1": {
        description: "Logical access security and prevention of unauthorized data transmission",
        matchedEvents: verification.complianceSummary["SOC2 CC6.1"],
      },
      "ISO 27001 A.8.12": {
        description: "Data leakage prevention across AI gateways and external endpoints",
        matchedEvents: verification.complianceSummary["ISO 27001 A.8.12"],
      },
      "KVKK Madde 12": {
        description: "Veri güvenliğine ilişkin yükümlülükler ve kişisel verilerin maskelenmesi",
        matchedEvents: verification.complianceSummary["KVKK Madde 12"],
      },
      "GDPR Art. 32": {
        description: "Security of processing, pseudonymisation and cryptographic auditability",
        matchedEvents: verification.complianceSummary["GDPR Art. 32"],
      },
    },
    entries: [...entries],
  };
}

/**
 * Stateful in-memory append-only hash-chained ledger for session/organization auditing.
 */
export class AuditLedger {
  private readonly entries: SignedAuditEntry[] = [];
  private readonly signerOptions: AuditSignerOptions;

  constructor(signerOptions: AuditSignerOptions = {}) {
    this.signerOptions = signerOptions;
  }

  public async append(
    shieldResult: ShieldResult,
    meta: { organizationId?: string; surface?: string; eventId?: string; timestamp?: string } = {},
  ): Promise<SignedAuditEntry> {
    const prev = this.entries[this.entries.length - 1];
    const entry = await createSignedAuditEntry({
      shieldResult,
      organizationId: meta.organizationId,
      surface: meta.surface,
      eventId: meta.eventId,
      timestamp: meta.timestamp,
      sequence: this.entries.length + 1,
      previousHash: prev ? prev.entryHash : GENESIS_HASH,
      signerOptions: this.signerOptions,
    });
    this.entries.push(entry);
    return entry;
  }

  public getEntries(): readonly SignedAuditEntry[] {
    return [...this.entries];
  }

  public async verify(): Promise<AuditVerificationResult> {
    return verifyAuditChain(this.entries, this.signerOptions);
  }
}
