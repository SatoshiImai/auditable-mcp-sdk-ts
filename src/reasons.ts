/**
 * The §7.6 two-tier reason and anomaly vocabulary.
 *
 * Tier 1 (normative, fixed) codes are the only ones carried on the wire or sealed into the ledger.
 * They occupy three distinct code spaces — a host reject/unavailable `reason`, a tool abort `reason`,
 * and a ledger anomaly `kind` — disambiguated by the field they appear in (so `schema-invalid` and
 * `signature-invalid` legitimately appear in more than one space). Every reject, unavailable, abort,
 * and anomaly condition this SDK produces maps to exactly one Tier-1 code; finer causes are Tier-2
 * local diagnostics that MUST NOT reach the wire or ledger.
 */

// Host reject / unavailable reason codes (§7.6). The tool branches on these.
export const SCHEMA_INVALID = 'schema-invalid';
export const REPLAY_DETECTED = 'replay-detected';
export const SIGNATURE_INVALID = 'signature-invalid';
export const L2_UNSIGNED = 'l2-unsigned';
export const UNKNOWN_KEY = 'unknown-key';
export const INTERNAL_ERROR = 'internal-error';

// Tool abort reason codes, recorded on a fail-closed `aborted` outcome (§7.2, §7.6).
export const HASH_MISMATCH = 'hash-mismatch';
export const HOST_REJECTED = 'host-rejected';
export const HOST_UNAVAILABLE = 'host-unavailable';
export const HOST_UNCOUNTERSIGNED = 'host-uncountersigned';
// Reused below as an anomaly kind: a tool aborts on it at runtime, a verifier reports it from a ledger.
export const HOST_SIGNATURE_INVALID = 'host-signature-invalid';

/** The Tier-1 codes a tool records on a fail-closed `aborted` outcome (§7.2, §7.6). */
export type AbortReason =
  | typeof HASH_MISMATCH
  | typeof HOST_REJECTED
  | typeof HOST_UNAVAILABLE
  | typeof HOST_UNCOUNTERSIGNED
  | typeof HOST_SIGNATURE_INVALID;

// Ledger anomaly kinds a verifier reports (§7.6). SCHEMA_INVALID / SIGNATURE_INVALID above are reused
// here (a distinct code space, disambiguated by the anomaly `kind` field).
export const RECORD_HASH_MISMATCH = 'record-hash-mismatch';
export const DIGEST_MISMATCH = 'digest-mismatch';
// a-MCP §10.10 requires a deployment with several principals in one store to bind identity and the
// verifier to check it; SEP-3004 binds `principal_id` in its hashed core and detects tampering of it
// (§2.6 event_hash recompute) but never compares that identity against the principal a partition is
// expected to hold. This kind flags that comparison - the detection half SEP-3004 does not define.
export const PRINCIPAL_MISMATCH = 'principal-mismatch';
export const SEQ_GAP = 'seq-gap';
export const SIGNER_SEQ_GAP = 'signer-seq-gap';
export const ORPHANED_OUTCOME = 'orphaned-outcome';
// Recorded by the host, which observes a call's end; a verifier reading a ledger cannot produce it (§6.3).
export const UNRESOLVED_ATTEMPT = 'unresolved-attempt';
export const UNREPORTED_EGRESS = 'unreported-egress';
// Recorded by the host, which compares the content a read delivered with its sealed retrieval (§7.7).
export const CONTENT_MISMATCH = 'content-mismatch';

// Every Tier-1 code, across the three §7.6 spaces. The host's local anomaly `kind` is always one of
// these constants (never a free string), so the type catches a non-Tier-1 kind at compile time.
export type Tier1Code =
  | typeof SCHEMA_INVALID
  | typeof REPLAY_DETECTED
  | typeof SIGNATURE_INVALID
  | typeof L2_UNSIGNED
  | typeof UNKNOWN_KEY
  | typeof INTERNAL_ERROR
  | typeof HASH_MISMATCH
  | typeof HOST_REJECTED
  | typeof HOST_UNAVAILABLE
  | typeof HOST_UNCOUNTERSIGNED
  | typeof HOST_SIGNATURE_INVALID
  | typeof RECORD_HASH_MISMATCH
  | typeof DIGEST_MISMATCH
  | typeof PRINCIPAL_MISMATCH
  | typeof SEQ_GAP
  | typeof SIGNER_SEQ_GAP
  | typeof ORPHANED_OUTCOME
  | typeof UNRESOLVED_ATTEMPT
  | typeof UNREPORTED_EGRESS
  | typeof CONTENT_MISMATCH;
