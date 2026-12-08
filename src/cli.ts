#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { AuditLedger, shield, verifyAuditChain, type SignedAuditEntry } from "./core/index.js";

/**
 * sentinel-audit: Local-first, zero-egress CLI for small organizations.
 * Scans prompt/agent text locally for prompt injection, API keys/secrets, and PII,
 * or verifies tamper-evident SHA-256 audit ledger JSON files.
 *
 * Exit codes:
 *   0 = ALLOW / valid
 *   2 = WARN (findings detected or text redacted)
 *   3 = BLOCK / invalid audit ledger
 */

async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
  }
  return Buffer.concat(chunks).toString("utf8");
}

function usage(): void {
  process.stderr.write(
    [
      "sentinel-audit (Sentinel Commons MIT CLI)",
      "Usage:",
      "  sentinel-audit scan [--file <path>] [--org <id>] [--audit]",
      "  sentinel-audit verify-ledger --file <ledger.json>",
      "",
      "Options:",
      "  --file <path>   Read input text or audit ledger JSON from file (default: stdin)",
      "  --org <id>      Organization identifier for zero-raw-data audit entry",
      "  --audit         Emit a signed SHA-256 hash-chained audit entry alongside verdict",
      "  --json          Output structured JSON report (default: true)",
    ].join("\n") + "\n",
  );
}

function argValue(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx === -1 || idx + 1 >= args.length) return undefined;
  return args[idx + 1];
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const cmd = args[0];

  if (!cmd || cmd === "--help" || cmd === "-h") {
    usage();
    process.exit(0);
  }

  const filePath = argValue(args, "--file");

  if (cmd === "verify-ledger") {
    if (!filePath) {
      process.stderr.write("Error: verify-ledger requires --file <ledger.json>\n");
      process.exit(1);
    }
    const raw = readFileSync(filePath, "utf8");
    const parsed = JSON.parse(raw) as SignedAuditEntry[];
    const result = await verifyAuditChain(parsed);
    process.stdout.write(JSON.stringify(result, null, 2) + "\n");
    process.exit(result.valid ? 0 : 3);
  }

  if (cmd !== "scan") {
    usage();
    process.exit(1);
  }

  const text = filePath ? readFileSync(filePath, "utf8") : await readStdin();
  const result = shield(text, { semanticLayer: true });

  const output: Record<string, unknown> = {
    action: result.action,
    riskScore: result.riskScore,
    redacted: result.redacted,
    flaggedRules: result.flaggedRules,
    redactionCounts: {
      secrets: result.redactions.secrets.length,
      pii: result.redactions.pii.length,
      semantic: result.semantic?.entities.length ?? 0,
    },
    sanitized: result.sanitized,
  };

  if (args.includes("--audit")) {
    const ledger = new AuditLedger();
    const entry = await ledger.append(result, {
      organizationId: argValue(args, "--org") ?? "org_local",
      surface: "cli:sentinel-audit",
    });
    output.auditEntry = entry;
  }

  process.stdout.write(JSON.stringify(output, null, 2) + "\n");
  if (result.action === "BLOCK") process.exit(3);
  if (result.action === "WARN" || result.redacted) process.exit(2);
  process.exit(0);
}

main().catch((err) => {
  process.stderr.write(`sentinel-audit error: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(1);
});
