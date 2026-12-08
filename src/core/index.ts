/**
 * Sentinel Commons - Open Local-First AI Security & Audit Core (MIT).
 * Zero external network calls required for detection, redaction, canary checks, or hash-chained audit logs.
 */

export { analyzePrompt } from "./prompt-injection";
export type {
  InjectionResult,
  InjectionFinding,
  Verdict,
  OwaspLlm,
} from "./prompt-injection";

export { scanSecrets, mask } from "./secret-scanner";
export type { ScanResult, SecretFinding, Confidence } from "./secret-scanner";
export { redactSecrets, redactionKind, placeholder } from "./secret-scanner/redact";
export type { Redaction, RedactionKind, RedactSecretsResult } from "./secret-scanner/redact";

export { scanPii, redactPii, luhnValid, ibanValid, tcknValid } from "./pii";
export type { PiiFinding, PiiKind, PiiScanResult, RedactPiiResult } from "./pii";

export { verifyOutput, mintCanary, isCanary } from "./output-verifier";
export type { VerifyOutputResult, VerifyOutputOptions, LeakFinding, LeakKind } from "./output-verifier";

export {
  generateCanaryToken,
  detectCanaryToken,
  findCanaryTokens,
  DEFAULT_CANARY_PREFIX,
  MIN_CANARY_LENGTH,
} from "./canary";
export type { CanaryToken, CanaryMatch } from "./canary";

export {
  evaluateLocalSemantic,
  SemanticCircuitBreaker,
  defaultSemanticCircuitBreaker,
} from "./semantic";
export type {
  SemanticEntityLabel,
  SemanticThreatCategory,
  SemanticEntity,
  SemanticGuardFinding,
  SemanticLayerResult,
  SemanticCircuitBreakerOptions,
} from "./semantic";

export {
  GENESIS_HASH,
  COMPLIANCE_CONTROLS,
  assertZeroRawData,
  canonicalizePayload,
  computeEntryHash,
  computeMerkleRoot,
  signEntryHash,
  verifyEntrySignature,
  createSignedAuditEntry,
  verifyAuditChain,
  generateComplianceReport,
  AuditLedger,
} from "./audit";
export type {
  ComplianceControlId,
  SigningMethod,
  RedactionCountSummary,
  AuditEntryPayload,
  SignedAuditEntry,
  AuditSignerOptions,
  AuditVerificationResult,
  ComplianceReportJson,
  CreateAuditEntryInput,
} from "./audit";

export {
  compressContextWithHeadroom,
  buildBifrostGatewayHeaders,
  estimateTokenCount,
} from "./headroom-compressor";
export type {
  HeadroomCompressOptions,
  HeadroomCompressionResult,
  BifrostGatewayConfig,
} from "./headroom-compressor";

export { shield, shieldWithSemantic } from "./shield";
export type { ShieldResult, ShieldAction, ShieldOptions, AsyncShieldOptions } from "./shield";

export {
  eventsFromShield,
  eventsFromVerify,
  postSentinelEvents,
  sha256Hex,
  isValidSurface,
  SENTINEL_EXCERPT_MAX,
  SENTINEL_MAX_BATCH,
  DEFAULT_TELEMETRY_URL,
} from "./telemetry";
export type {
  SentinelEventInput,
  SentinelSource,
  SentinelCategory,
  SentinelSeverity,
  SentinelAction,
  EventContext,
  PostOptions,
  PostResult,
} from "./telemetry";
