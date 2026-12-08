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
} from "./audit-trail";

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
} from "./audit-trail";
