/**
 * Verify a sealed ledger for non-tampering and completeness (§8.3, §10.7).
 *
 * The chain is recomputed from the record bodies rather than read from the stored hashes, so any
 * mutation of an event propagates to the tail digest and is localized. An out-of-band anchored digest
 * (§8.3) catches a fully re-linked rewrite or truncation that an internally-consistent chain cannot.
 * This is a read-only auditor over records that may come straight from a `Ledger` or be reloaded from
 * untrusted storage. `verifyChain` checks chain integrity alone (§8.3); `verifyLedger` adds A-MCP
 * event-schema validation on top (§7.1).
 */

import { CanonicalizationError } from './canonical';
import * as fields from './fields';
import { computeRecordHash, countersignaturePayload, GENESIS_HASH } from './hashing';
import type { SealedRecord } from './ledger';
import { firstSealedValidationError, isSessionlessSpecVersion, KNOWN_SPEC_VERSIONS, Outcome } from './models';
import * as reasons from './reasons';
import { AmcpUsageError } from './transport';
import { VERSION } from './version';

// A verifier reports only the §7.6 Tier-1 anomaly kinds. Re-exported here for convenience so callers
// can match against them without importing `reasons` directly; finer causes go in `detail` (Tier-2).
export const SCHEMA_INVALID = reasons.SCHEMA_INVALID;
export const SEQ_GAP = reasons.SEQ_GAP;
export const RECORD_HASH_MISMATCH = reasons.RECORD_HASH_MISMATCH;
export const DIGEST_MISMATCH = reasons.DIGEST_MISMATCH;
export const PRINCIPAL_MISMATCH = reasons.PRINCIPAL_MISMATCH;
export const ORPHANED_OUTCOME = reasons.ORPHANED_OUTCOME;
export const REPLAY_DETECTED = reasons.REPLAY_DETECTED;

/** A single verification failure. `seq` is null for whole-ledger issues (e.g. digest mismatch). */
export interface VerifyIssue {
  seq: number | null;
  kind: string;
  detail: string;
}

/** The result of verifying a ledger; `ok` is true only when `issues` is empty. */
export interface VerifyReport {
  /** True when the checks that ran found nothing. Not the same as having checked everything. */
  ok: boolean;
  count: number;
  computedDigest: string;
  issues: VerifyIssue[];
  /**
   * Checks that were applicable and did not run (§11.4).
   *
   * Countersignature determination and Level-2 signature re-verification both need an out-of-band registry,
   * and a verifier without one performs neither. §11.4 requires that to be reported rather than left
   * as an absence of anomalies - an unchecked signature and a valid one are not the same finding.
   */
  unchecked: readonly string[];
  /** True when nothing was found and nothing applicable was skipped (§11.4). */
  complete: boolean;
  /**
   * Where this verification stopped, to go on from with `resumeFrom` once the chain has grown. Always present on a
   * report `verifyChain` or `verifyLedger` returns; optional so that a report built elsewhere still types.
   */
  checkpoint?: VerifyCheckpoint;
}

/**
 * Where a verification stopped: everything it carries from one record to the next (§11.4), so that a later
 * verification of the records sealed since reports what one of the whole chain would.
 *
 * Opaque, and made only by `verifyChain` and `verifyLedger`. A checkpoint therefore always stands on a chain
 * this verifier recomputed from genesis; a position supplied from outside the verifier is never one. Using a
 * checkpoint does not change it.
 */
export interface VerifyCheckpoint {
  /** How many records the verification has read: the `seq` the next record must carry. */
  readonly count: number;
  /** The recomputed `record_hash` of the last record read. */
  readonly computedDigest: string;
}

/**
 * Resolves a `host_key_id` and verifies a detached signature over canonical bytes (§7.1).
 *
 * Synchronous because offline ledger verification reads stored records and does no I/O;
 * `CountersignatureRegistryVerifier.check` is the registry-backed implementation.
 */
export type CountersignatureChecker = (hostKeyId: string, signature: string, payload: Uint8Array) => boolean;

/**
 * Verifies a sealed Level-2 event's own `signature` against the out-of-band key registry (§7.4).
 *
 * Synchronous for the same reason as `CountersignatureChecker`; `KeyRegistryVerifier.check` implements it.
 */
export type SignatureChecker = (event: Record<string, unknown>) => boolean;

/**
 * The identity a partition is expected to hold under §10.10's first construction, supplied out-of-band.
 *
 * `log_id` is distinct only among one host's chains (§7.1), so the identity is the `log_id` together
 * with the keys the partition's host countersigns under: another host may name a chain the same way.
 */
export interface ExpectedIdentity {
  logId: string;
  hostKeyIds: ReadonlySet<string>;
}

/** Out-of-band inputs to verification beyond the registries (§10.10, §11.4). */
export interface VerifyOptions {
  /**
   * The chain must be countersigned: an uncountersigned record is `host-signature-invalid` rather than a
   * state (§11.4). A storage-level attacker can strip a countersignature it cannot forge, so only an
   * input from outside the ledger tells a stripped record from one that never carried one.
   */
  countersignatureRequired?: boolean;
  /**
   * Every record must carry the full countersignature triple under this `log_id` and one of these
   * `host_key_id`s, else `principal-mismatch` (§10.10). Compared as strings, including for a record that
   * fails every other check.
   */
  expectedIdentity?: ExpectedIdentity;
}

/**
 * Every input to `verifyChain` / `verifyLedger` by name - the alternative to the positional form, with
 * the same names and meaning as the Python port's keyword arguments.
 */
export interface VerifyLedgerOptions extends VerifyOptions {
  anchoredDigest?: string | undefined;
  /**
   * Go on from where an earlier verification of the same chain stopped: pass the `checkpoint` its report
   * returned, and in `records` only the records sealed after it (`seq` from the checkpoint's count on). The
   * report is the one a verification of the whole chain from genesis would return. Pass the same adapter,
   * checkers and out-of-band inputs as the verification that made the checkpoint.
   */
  resumeFrom?: VerifyCheckpoint | undefined;
  adapter?: RecordAdapter | undefined;
  expectedPrincipal?: unknown;
  /** A function, e.g. `CountersignatureRegistryVerifier#check` - not the verifier object itself. */
  countersignatureChecker?: CountersignatureChecker | undefined;
  /** A function, e.g. `KeyRegistryVerifier#check` - not the verifier object itself. */
  signatureChecker?: SignatureChecker | undefined;
}

/** The inputs of either calling form, resolved to one shape and checked. */
interface ResolvedInputs {
  anchoredDigest: string | undefined;
  resumeFrom: VerifyCheckpoint | undefined;
  adapter: RecordAdapter;
  expectedPrincipal: unknown;
  countersignatureChecker: CountersignatureChecker | undefined;
  signatureChecker: SignatureChecker | undefined;
  options: VerifyOptions;
}

/**
 * A checker is called per record, so an object passed where one belongs would surface as a
 * `TypeError` deep in the loop; it is refused up front, naming the method to pass instead.
 */
function requireChecker<T>(value: T | undefined, name: string, method: string): T | undefined {
  if (value !== undefined && typeof value !== 'function') {
    throw new AmcpUsageError(
      `${name} must be a function, not ${value === null ? 'null' : typeof value}; pass the verifier's bound ` +
        `check method (e.g. ${method}.check), not the verifier`,
    );
  }
  return value;
}

function resolveInputs(
  second: string | VerifyLedgerOptions | undefined,
  positional: {
    adapter: RecordAdapter;
    expectedPrincipal: unknown;
    countersignatureChecker: CountersignatureChecker | undefined;
    signatureChecker: SignatureChecker | undefined;
    options: VerifyOptions;
  },
): ResolvedInputs {
  if (second !== null && typeof second === 'object') {
    const {
      anchoredDigest,
      resumeFrom,
      adapter,
      expectedPrincipal,
      countersignatureChecker,
      signatureChecker,
      countersignatureRequired,
      expectedIdentity,
    } = second;
    return {
      anchoredDigest,
      resumeFrom,
      adapter: adapter ?? DEFAULT_ADAPTER,
      expectedPrincipal,
      countersignatureChecker: requireChecker(
        countersignatureChecker,
        'countersignatureChecker',
        'CountersignatureRegistryVerifier',
      ),
      signatureChecker: requireChecker(signatureChecker, 'signatureChecker', 'KeyRegistryVerifier'),
      options: {
        ...(countersignatureRequired === undefined ? {} : { countersignatureRequired }),
        ...(expectedIdentity === undefined ? {} : { expectedIdentity }),
      },
    };
  }
  return {
    anchoredDigest: second,
    resumeFrom: undefined,
    ...positional,
    countersignatureChecker: requireChecker(
      positional.countersignatureChecker,
      'countersignatureChecker',
      'CountersignatureRegistryVerifier',
    ),
    signatureChecker: requireChecker(positional.signatureChecker, 'signatureChecker', 'KeyRegistryVerifier'),
  };
}

/**
 * How the verifier reads a-MCP correlation fields, the embedded event, and the governed identity.
 *
 * The defaults (`DEFAULT_ADAPTER`) read a bare, top-level a-MCP event. A caller that seals a-MCP
 * records inside another envelope (e.g. SEP-3004) provides accessors that reach into it, so the
 * verifier can correlate, schema-check, and principal-match the enveloped event without the SDK
 * importing any specific envelope shape.
 */
export interface RecordAdapter {
  /**
   * Extract the correlation key that pairs an attempt with its terminal outcome. `undefined`/`null`
   * means the record names no call and is exempt from correlation - an envelope that seals records
   * which are not tool calls says so here.
   */
  idOf: (event: Record<string, unknown>) => unknown;
  /** True when the record is an attempt, false for a terminal outcome. */
  isAttempt: (event: Record<string, unknown>) => boolean;
  /**
   * Extract the audit session an attempt and its outcome share (§7.2 correlates by `session_id` and
   * `id`). Optional: without it a record is correlated by `idOf` alone.
   */
  sessionOf?: (event: Record<string, unknown>) => unknown;
  /** Extract the embedded a-MCP event that `verifyLedger` schema-checks. */
  eventOf: (event: Record<string, unknown>) => unknown;
  /**
   * Extract the governed identity a record is attributed to, compared against `expectedPrincipal`.
   * Optional: a bare a-MCP event binds no identity (attributing a record to a principal is the
   * envelope's concern, not a-MCP's). A deployment that seals records inside an identity-binding
   * envelope (e.g. SEP-3004, whose protected core carries `principal_id`) reads that identity here.
   * Normalization (e.g. tenant hierarchy) belongs here, so the comparison stays a strict equality.
   */
  principalOf?: (event: Record<string, unknown>) => unknown;
}

/**
 * The sealed event is itself a bare, top-level a-MCP event, binding no governed identity. Frozen so
 * the process-wide default cannot be mutated; spread it to override only what you need:
 * `{ ...DEFAULT_ADAPTER, idOf: (e) => (e.sep3004 as { id: unknown }).id }`.
 */
export const DEFAULT_ADAPTER: RecordAdapter = Object.freeze({
  idOf: (event: Record<string, unknown>) => event[fields.ID],
  isAttempt: (event: Record<string, unknown>) => event[fields.OUTCOME] === Outcome.ATTEMPTED,
  sessionOf: (event: Record<string, unknown>) => event[fields.SESSION_ID],
  eventOf: (event: Record<string, unknown>) => event,
  principalOf: () => undefined,
});

/**
 * The refusals that account for an unsealed attempt's `signer_seq` (§7.2, §11.4): the tool declined to
 * act because the host did not accept, so the attempt it numbered is not in the chain.
 */
const REFUSAL_REASONS: readonly string[] = [reasons.HOST_REJECTED, reasons.HOST_UNAVAILABLE];

/** One operation's correlation key: its audit session and its `id`, compared by type and value (§7.2). */
function operationKey(sessionId: unknown, id: unknown): string {
  return JSON.stringify([typeof sessionId, String(sessionId), typeof id, String(id)]);
}

/**
 * True for an event the per-session procedures apply to (§7.2, §11.4): one of v0.3 or later. An event
 * sealed before v0.3 has no audit session; it is correlated by its `call_id` and left out of the
 * `signer_seq` accounting and replay checks, which its per-key numbering does not fit.
 */
function isSessionScoped(event: Record<string, unknown>): boolean {
  return !isSessionlessSpecVersion(event[fields.SPEC_VERSION]);
}

/**
 * A maximal run of `signer_seq` values missing from one key's sequence in one audit session, no value of
 * which a sealed refusal accounts for (§11.4). `first` and `last` are inclusive.
 */
export interface UnaccountedSignerSeq {
  key_id: string;
  session_id: string;
  first: number;
  last: number;
}

/**
 * The values from 0 to the largest in `present` that are not in it, as `[first, last]` runs, computed
 * from the gaps between present values so a value near 2^53 costs one run (§11.4).
 */
function missingRuns(present: ReadonlySet<number>): Array<[number, number]> {
  const runs: Array<[number, number]> = [];
  let next = 0;
  for (const value of [...present].sort((a, b) => a - b)) {
    if (value > next) {
      runs.push([next, value - 1]);
    }
    next = value + 1;
  }
  return runs;
}

/**
 * Run §11.4's accounting over the sealed a-MCP events of one partition.
 *
 * A verifier does not see the events a host rejected, so a rejected attempt leaves its `signer_seq`
 * missing from the sealed sequence; the sealed refusal of that attempt accounts for it. The procedure is
 * pinned so that two verifiers report the same values for one ledger:
 *
 * 1. Per key and session, the missing values are those from 0 to the largest sealed value that are not
 *    sealed.
 * 2. The refusals are the sealed `aborted` outcomes with `host-rejected` or `host-unavailable` to which
 *    no sealed attempt correlates - none with the same `session_id` and `id` sealed before it - in
 *    ascending `signer_seq`.
 * 3. Each refusal accounts for the smallest missing value below its own not yet accounted for.
 * 4. What is left is unaccounted, one entry per maximal run.
 *
 * Events sealed before v0.3, when the sequence was per key, are not numbered this way and are left out.
 *
 * @param events The embedded a-MCP events of the partition's sealed records, in chain order.
 * @returns One entry per maximal run of unaccounted values, per key and session in order of first
 *   appearance, ascending.
 */
export function unaccountedSignerSeq(events: Iterable<unknown>): UnaccountedSignerSeq[] {
  const accounting = newAccounting();
  for (const event of events) {
    account(accounting, event);
  }
  return unaccountedOf(accounting);
}

/** What §11.4's accounting has read so far: carried from one record to the next, and across a checkpoint. */
interface SignerSeqAccounting {
  sealedAttempts: Set<string>;
  groups: Map<string, { keyId: string; sessionId: string; values: number[]; refusals: number[] }>;
}

function newAccounting(): SignerSeqAccounting {
  return { sealedAttempts: new Set(), groups: new Map() };
}

function copyAccounting(accounting: SignerSeqAccounting): SignerSeqAccounting {
  return {
    sealedAttempts: new Set(accounting.sealedAttempts),
    groups: new Map(
      [...accounting.groups].map(([group, entry]) => [
        group,
        { ...entry, values: [...entry.values], refusals: [...entry.refusals] },
      ]),
    ),
  };
}

/** Read one event, in chain order, into the accounting. */
function account(accounting: SignerSeqAccounting, candidate: unknown): void {
  if (candidate === null || typeof candidate !== 'object' || !isSessionScoped(candidate as Record<string, unknown>)) {
    return;
  }
  const event = candidate as Record<string, unknown>;
  // Read in chain order: a refusal is correlated only by an attempt sealed before it (§7.2).
  const operation = operationKey(event[fields.SESSION_ID], event[fields.ID]);
  const refusal =
    event[fields.OUTCOME] === Outcome.ABORTED &&
    REFUSAL_REASONS.includes(String(event[fields.REASON])) &&
    !accounting.sealedAttempts.has(operation);
  if (event[fields.OUTCOME] === Outcome.ATTEMPTED) {
    accounting.sealedAttempts.add(operation);
  }
  const keyId = event[fields.KEY_ID];
  const sessionId = event[fields.SESSION_ID];
  const signerSeq = event[fields.SIGNER_SEQ];
  if (
    typeof keyId === 'string' &&
    typeof sessionId === 'string' &&
    typeof signerSeq === 'number' &&
    Number.isSafeInteger(signerSeq) &&
    signerSeq >= 0
  ) {
    const group = JSON.stringify([keyId, sessionId]);
    const entry = accounting.groups.get(group) ?? { keyId, sessionId, values: [], refusals: [] };
    entry.values.push(signerSeq);
    if (refusal) {
      entry.refusals.push(signerSeq);
    }
    accounting.groups.set(group, entry);
  }
}

/** The unaccounted runs of what the accounting has read, leaving it as it was. */
function unaccountedOf(accounting: SignerSeqAccounting): UnaccountedSignerSeq[] {
  const unaccounted: UnaccountedSignerSeq[] = [];
  for (const { keyId, sessionId, values, refusals } of accounting.groups.values()) {
    const missing = missingRuns(new Set(values));
    // The smallest value still missing below a refusal is always the first of the first run.
    for (const refusal of [...refusals].sort((a, b) => a - b)) {
      const run = missing[0];
      if (run === undefined || run[0] >= refusal) {
        continue;
      }
      run[0] += 1;
      if (run[0] > run[1]) {
        missing.shift();
      }
    }
    for (const [first, last] of missing) {
      unaccounted.push({ key_id: keyId, session_id: sessionId, first, last });
    }
  }
  return unaccounted;
}

/** The out-of-band inputs a checkpoint can be compared on; a verification goes on only under the same ones. */
interface ComparableInputs {
  expectedPrincipal: unknown;
  /** The rest, as one string: the countersignature requirement, the identity, and whether there is each checker. */
  others: string;
}

/**
 * The inputs a checkpoint can be compared on. The checkers themselves cannot be compared, but whether there is one
 * can: a chain checked with one up to the checkpoint and without one after it would report what no verification of
 * the whole chain reports.
 */
function comparableInputs(inputs: ResolvedInputs): ComparableInputs {
  const identity = inputs.options.expectedIdentity;
  return {
    expectedPrincipal: inputs.expectedPrincipal,
    others: JSON.stringify([
      inputs.options.countersignatureRequired === true,
      identity === undefined ? null : [identity.logId, [...identity.hostKeyIds].map(String).sort()],
      inputs.countersignatureChecker !== undefined,
      inputs.signatureChecker !== undefined,
    ]),
  };
}

/** Everything `verifyChain` carries from one record to the next. */
interface ChainState {
  count: number;
  prevRecomputed: string;
  attempted: Set<string>;
  numbered: Map<string, number>;
  countersignatureUnchecked: boolean;
  l2Unchecked: boolean;
  /** The findings of the records read, in chain order; the whole-chain findings are added at the end. */
  recordIssues: VerifyIssue[];
  accounting: SignerSeqAccounting;
}

/** What `verifyLedger` carries beyond the chain's. */
interface LedgerState {
  latest: number;
  schemaIssues: VerifyIssue[];
  retrievalAttempts: Set<string>;
  retrievalIds: Map<string, Set<string>>;
  retrievalOrigins: Map<string, Set<string>>;
}

interface CheckpointState {
  kind: 'chain' | 'ledger';
  inputs: ComparableInputs;
  chain: ChainState;
  ledger: LedgerState | undefined;
}

function newChainState(): ChainState {
  return {
    count: 0,
    prevRecomputed: GENESIS_HASH,
    attempted: new Set(),
    numbered: new Map(),
    countersignatureUnchecked: false,
    l2Unchecked: false,
    recordIssues: [],
    accounting: newAccounting(),
  };
}

function copyChainState(state: ChainState): ChainState {
  return {
    ...state,
    attempted: new Set(state.attempted),
    numbered: new Map(state.numbered),
    recordIssues: [...state.recordIssues],
    accounting: copyAccounting(state.accounting),
  };
}

function newLedgerState(): LedgerState {
  return {
    latest: -1,
    schemaIssues: [],
    retrievalAttempts: new Set(),
    retrievalIds: new Map(),
    retrievalOrigins: new Map(),
  };
}

function copyLedgerState(state: LedgerState): LedgerState {
  const copySets = (map: Map<string, Set<string>>) => new Map([...map].map(([key, set]) => [key, new Set(set)]));
  return {
    ...state,
    schemaIssues: [...state.schemaIssues],
    retrievalAttempts: new Set(state.retrievalAttempts),
    retrievalIds: copySets(state.retrievalIds),
    retrievalOrigins: copySets(state.retrievalOrigins),
  };
}

// A checkpoint is a frozen handle; its state is held here, out of the caller's reach, so it cannot be made up.
const checkpointStates = new WeakMap<VerifyCheckpoint, CheckpointState>();

function makeCheckpoint(state: CheckpointState): VerifyCheckpoint {
  const checkpoint: VerifyCheckpoint = Object.freeze({
    count: state.chain.count,
    computedDigest: state.chain.prevRecomputed,
  });
  checkpointStates.set(checkpoint, state);
  return checkpoint;
}

/** The state a verification goes on from: a copy, so the checkpoint it came from stays as it was. */
function resumedState(
  checkpoint: VerifyCheckpoint | undefined,
  kind: 'chain' | 'ledger',
  inputs: ComparableInputs,
): CheckpointState {
  if (checkpoint === undefined) {
    return { kind, inputs, chain: newChainState(), ledger: kind === 'ledger' ? newLedgerState() : undefined };
  }
  const state = checkpointStates.get(checkpoint);
  if (state === undefined) {
    throw new AmcpUsageError('resumeFrom must be the checkpoint a verification returned, not a made-up position');
  }
  if (state.kind !== kind) {
    throw new AmcpUsageError(
      `resumeFrom is a checkpoint of ${state.kind === 'chain' ? 'verifyChain' : 'verifyLedger'}; go on with that function`,
    );
  }
  if (state.inputs.others !== inputs.others || state.inputs.expectedPrincipal !== inputs.expectedPrincipal) {
    throw new AmcpUsageError('resumeFrom was made under other out-of-band inputs; verify the whole chain instead');
  }
  return {
    kind,
    inputs,
    chain: copyChainState(state.chain),
    ledger: state.ledger === undefined ? undefined : copyLedgerState(state.ledger),
  };
}

/**
 * Verify chain integrity alone, independent of the event vocabulary (§8.3).
 *
 * Checks sequence order, previous-hash linkage, record-hash recomputation, attempt/outcome
 * correlation, the principal binding (when `expectedPrincipal` is set), and (with `anchoredDigest`)
 * the anchored-digest compare. This is the tamper-evidence guarantee for any events sealed through
 * `Ledger`; it never inspects the event schema.
 *
 * @param records The sealed records in append order (from a `Ledger` or reloaded storage).
 * @param anchoredDigest An out-of-band anchored tail digest to compare against, if available (§8.3).
 * @param adapter How to read the correlation key and attempt flag from each sealed record. Defaults to
 *   a bare top-level a-MCP event; inject accessors to correlate records sealed inside an envelope. A
 *   record whose `idOf` is `undefined`/`null` names no call and is exempt from attempt/outcome correlation.
 * @param expectedPrincipal When set, every record's `adapter.principalOf` is compared against it as a
 *   value (§11.4); a mismatch or an absent identity is flagged `principal-mismatch`. This is an SDK
 *   check, not an a-MCP anomaly: it detects a transplant only for records sealed in an identity-binding
 *   envelope. Omit to skip.
 * @param countersignatureChecker Resolves a `host_key_id` and verifies a countersignature over the
 *   canonical host-assigned fields and `log_id` (§7.1). A record carrying none of the triple is
 *   uncountersigned, which is a state and not an anomaly (§5.2); one whose signature fails, or that
 *   carries part of the triple, is `host-signature-invalid`. Without a checker, records that do carry one
 *   are counted in `unchecked` (§11.4).
 * @param signatureChecker Verifies a sealed Level-2 event's own `signature` against the key registry.
 *   Without one, records that carry Level-2 fields are counted in `unchecked` rather than verified.
 * @param options The out-of-band requirements: whether the chain must be countersigned, and the identity
 *   the partition is expected to hold where the deployment binds it by the countersignature (§10.10).
 * @returns A report; `ok` is true only when no issues were found.
 */
export function verifyChain(records: SealedRecord[], options?: VerifyLedgerOptions): VerifyReport;
export function verifyChain(
  records: SealedRecord[],
  anchoredDigest?: string,
  adapter?: RecordAdapter,
  expectedPrincipal?: unknown,
  countersignatureChecker?: CountersignatureChecker,
  signatureChecker?: SignatureChecker,
  options?: VerifyOptions,
): VerifyReport;
export function verifyChain(
  records: SealedRecord[],
  second?: string | VerifyLedgerOptions,
  positionalAdapter: RecordAdapter = DEFAULT_ADAPTER,
  positionalPrincipal?: unknown,
  positionalCountersignatureChecker?: CountersignatureChecker,
  positionalSignatureChecker?: SignatureChecker,
  positionalOptions: VerifyOptions = {},
): VerifyReport {
  const inputs = resolveInputs(second, {
    adapter: positionalAdapter,
    expectedPrincipal: positionalPrincipal,
    countersignatureChecker: positionalCountersignatureChecker,
    signatureChecker: positionalSignatureChecker,
    options: positionalOptions,
  });
  refuseStructuredPrincipal(inputs.expectedPrincipal);
  const state = resumedState(inputs.resumeFrom, 'chain', comparableInputs(inputs));
  const report = runChain(records, inputs, state.chain);
  return { ...report, checkpoint: makeCheckpoint(state) };
}

// §11.4 compares the expectation and the bound identity as values. A structured expectation would be compared
// by identity here and by value in the Python port, so two conforming verifiers would return opposite verdicts
// on one ledger; §10.10 binds a single primitive, so it is refused.
function refuseStructuredPrincipal(expectedPrincipal: unknown): void {
  if (
    expectedPrincipal !== undefined &&
    (typeof expectedPrincipal === 'object' || typeof expectedPrincipal === 'function')
  ) {
    throw new Error(
      'the expected principal is compared as a value; reduce a structured identity to a primitive (§10.10, §11.4)',
    );
  }
}

/**
 * Read `records` on from `state`, which they advance, and report the whole chain read so far.
 *
 * `records` continue the chain `state` has read: the first must carry `seq` `state.count`.
 */
function runChain(
  records: SealedRecord[],
  inputs: ResolvedInputs,
  state: ChainState,
): Omit<VerifyReport, 'checkpoint'> {
  const { anchoredDigest, adapter, expectedPrincipal, countersignatureChecker, signatureChecker, options } = inputs;
  const issues = state.recordIssues;
  const attempted = state.attempted;
  const numbered = state.numbered;
  let prevRecomputed = state.prevRecomputed;
  let countersignatureUnchecked = state.countersignatureUnchecked;
  let l2Unchecked = state.l2Unchecked;
  // Per-record, fail-closed (an absent identity !== the expected one): a valid chain transplanted under
  // the wrong principal passes hash + chain but fails this.
  const checkPrincipal = (record: SealedRecord): void => {
    if (expectedPrincipal !== undefined && adapter.principalOf?.(record.event) !== expectedPrincipal) {
      issues.push({
        seq: record.seq,
        kind: PRINCIPAL_MISMATCH,
        detail: `record principal does not match expected ${String(expectedPrincipal)}`,
      });
    }
  };

  // Countersignature determination and identity matching (§11.4). The signature is verified only over a
  // record whose hash was recomputed: over a stored hash the event does not produce, it confirms nothing.
  const checkCountersignature = (record: SealedRecord, hashable: boolean): void => {
    const present = [record.host_signature, record.host_key_id, record.log_id].filter(
      (value) => value !== undefined,
    ).length;
    if (present === 0 && options.countersignatureRequired === true) {
      issues.push({
        seq: record.seq,
        kind: reasons.HOST_SIGNATURE_INVALID,
        detail: 'the record is not countersigned, and the chain must be',
      });
    } else if (present !== 0 && present !== 3) {
      // §7.1 keeps the three together, and the response schema enforces it on the wire - but a stored
      // record is not schema-checked, so a partial triple reaches a verifier and establishes nothing.
      issues.push({
        seq: record.seq,
        kind: reasons.HOST_SIGNATURE_INVALID,
        detail: 'host_signature, host_key_id, and log_id must appear together or not at all',
      });
    } else if (
      hashable &&
      record.host_signature !== undefined &&
      record.host_key_id !== undefined &&
      record.log_id !== undefined
    ) {
      if (countersignatureChecker === undefined) {
        countersignatureUnchecked = true;
      } else {
        const payload = countersignaturePayload(
          record.seq,
          record.host_ts,
          record.log_id,
          record.previous_hash,
          record.record_hash,
        );
        if (!countersignatureChecker(record.host_key_id, record.host_signature, payload)) {
          issues.push({
            seq: record.seq,
            kind: reasons.HOST_SIGNATURE_INVALID,
            detail: `countersignature does not verify for host_key_id ${record.host_key_id}`,
          });
        }
      }
    }

    // §10.10's first construction: the countersignature's `log_id`, under the host's key, binds the
    // record to its partition. A record without the full triple carries no binding, so it cannot be
    // shown to belong where it was found.
    const expected = options.expectedIdentity;
    if (expected === undefined) {
      return;
    }
    let mismatch: string | null = null;
    if (present !== 3) {
      mismatch = 'the record is not countersigned, so it binds no identity';
    } else if (record.log_id !== expected.logId) {
      mismatch = `log_id ${String(record.log_id)} is not the expected ${expected.logId}`;
    } else if (!expected.hostKeyIds.has(String(record.host_key_id))) {
      mismatch = `host_key_id ${String(record.host_key_id)} is not one the partition's host countersigns under`;
    }
    if (mismatch !== null) {
      issues.push({ seq: record.seq, kind: PRINCIPAL_MISMATCH, detail: mismatch });
    }
  };

  const offset = state.count;
  for (let position = 0; position < records.length; position += 1) {
    const record = records[position];
    if (record === undefined) {
      continue;
    }
    const index = offset + position;
    const event = record.event;
    account(state.accounting, adapter.eventOf(event));

    if (record.seq !== index) {
      // Out-of-order is rolled up to seq-gap (Tier-1); the direction is a Tier-2 detail.
      issues.push({ seq: record.seq, kind: SEQ_GAP, detail: `expected seq ${index}, got ${record.seq}` });
    }

    // Recompute from the record body against the recomputed prior link, not the stored one, so a
    // mutation cannot hide behind its own stored hashes. A broken previous_hash link surfaces as a
    // record-hash-mismatch (Tier-1); the "link" detail distinguishes it locally.
    let recomputed: string;
    try {
      recomputed = computeRecordHash(event, record.seq, record.host_ts, prevRecomputed);
    } catch (error) {
      if (!(error instanceof CanonicalizationError)) {
        throw error;
      }
      // §11.4: a record that cannot be canonicalized is a finding, and the chain is checked on either
      // side of it - the next record links to the hash this one stored. Its identity is still compared:
      // a transplanted record must not escape the identity check by also being malformed.
      issues.push({ seq: record.seq, kind: reasons.SCHEMA_INVALID, detail: error.message });
      checkPrincipal(record);
      checkCountersignature(record, false);
      prevRecomputed = record.record_hash;
      continue;
    }
    if (record.previous_hash !== prevRecomputed) {
      issues.push({
        seq: record.seq,
        kind: RECORD_HASH_MISMATCH,
        detail: 'previous_hash does not link to prior record',
      });
    }
    if (record.record_hash !== recomputed) {
      issues.push({ seq: record.seq, kind: RECORD_HASH_MISMATCH, detail: 'stored record_hash != recomputed' });
    }

    // A record that names no call is not one half of a pair. An envelope may seal records that are not
    // tool calls at all - a prompt, a model's reasoning, a turn boundary - and their adapter returns
    // undefined/null here to say so. Correlating them would report every one as an outcome missing its
    // attempt, the check crying wolf on a chain that is intact.
    // An aborted outcome with no attempt before it is a sealed refusal, not an orphan (§7.2).
    const inner = adapter.eventOf(event) as Record<string, unknown> | null;
    const refusal = inner !== null && typeof inner === 'object' && inner[fields.OUTCOME] === Outcome.ABORTED;
    const eventId = adapter.idOf(event);
    if (eventId !== undefined && eventId !== null) {
      const earlier = inner !== null && typeof inner === 'object' && !isSessionScoped(inner);
      const operation = earlier
        ? JSON.stringify(['call_id', String(inner[fields.CALL_ID]), String(eventId)])
        : operationKey(adapter.sessionOf?.(event), eventId);
      if (adapter.isAttempt(event)) {
        attempted.add(operation);
      } else if (!attempted.has(operation) && !refusal) {
        issues.push({
          seq: record.seq,
          kind: ORPHANED_OUTCOME,
          detail: `terminal outcome with no matching attempt in its session, id=${String(eventId)}`,
        });
      }
    }

    // §11.4: two sealed records sharing one `signer_seq` for one key and session.
    if (inner !== null && typeof inner === 'object' && isSessionScoped(inner)) {
      const keyId = inner[fields.KEY_ID];
      const sessionId = inner[fields.SESSION_ID];
      const signerSeq = inner[fields.SIGNER_SEQ];
      if (typeof keyId === 'string' && typeof sessionId === 'string' && typeof signerSeq === 'number') {
        const numberKey = JSON.stringify([keyId, sessionId, signerSeq]);
        const first = numbered.get(numberKey);
        if (first === undefined) {
          numbered.set(numberKey, record.seq);
        } else {
          issues.push({
            seq: record.seq,
            kind: REPLAY_DETECTED,
            detail: `signer_seq ${signerSeq} of key ${keyId} in session ${sessionId} is also sealed at seq ${first}`,
          });
        }
      }
    }

    checkPrincipal(record);

    // §11.4 names the Level-2 re-verification it did not perform as well: this verifier checks the
    // chain, not the event signatures (§10.6 makes that optional), and an unchecked signature must not
    // read as a verified one.
    // Read through the adapter: a record sealed inside an envelope (e.g. SEP-3004) keeps the a-MCP
    // event, and its signature, inside it, so a top-level lookup would miss exactly the deployment
    // §10.10 recommends and report a complete verification of signatures nobody checked.
    const signed = inner !== null && typeof inner === 'object' && inner[fields.SIGNATURE] !== undefined;
    if (signed && signatureChecker === undefined) {
      l2Unchecked = true;
    } else if (signed && signatureChecker !== undefined && inner !== null && !signatureChecker(inner)) {
      issues.push({ seq: record.seq, kind: reasons.SIGNATURE_INVALID, detail: 'event signature does not verify' });
    }

    checkCountersignature(record, true);

    prevRecomputed = recomputed;
  }

  state.prevRecomputed = prevRecomputed;
  state.countersignatureUnchecked = countersignatureUnchecked;
  state.l2Unchecked = l2Unchecked;
  state.count = offset + records.length;

  // §11.4: a `signer_seq` missing within one key's sequence in one session, and not accounted for by a
  // sealed refusal, may mark a suppressed event. It is computable from the records alone - no registry -
  // so a verifier that omits it is silently dropping the one suppression signal the ledger carries.
  // Copies: a caller that edits a report's issues does not reach what the checkpoint carries.
  const whole = issues.map((issue) => ({ ...issue }));
  for (const gap of unaccountedOf(state.accounting)) {
    whole.push({
      seq: null,
      kind: reasons.SIGNER_SEQ_GAP,
      detail: `signer_seq ${gap.first}..${gap.last} of key ${gap.key_id} in session ${gap.session_id} is missing`,
    });
  }

  const computedDigest = prevRecomputed;
  if (anchoredDigest !== undefined && anchoredDigest !== computedDigest) {
    whole.push({
      seq: null,
      kind: DIGEST_MISMATCH,
      detail: `anchored ${anchoredDigest} != computed ${computedDigest}`,
    });
  }

  const unchecked: string[] = [];
  if (countersignatureUnchecked) {
    unchecked.push('countersignature');
  }
  if (l2Unchecked) {
    unchecked.push('level-2-signature');
  }
  return {
    ok: whole.length === 0,
    count: state.count,
    computedDigest,
    issues: whole,
    unchecked,
    complete: whole.length === 0 && unchecked.length === 0,
  };
}

/**
 * Verify chain integrity and A-MCP event-schema conformance (§8.3 + §7.1).
 *
 * `verifyChain` followed by a per-record schema check: a record whose embedded event is not a valid
 * A-MCP event is flagged `schema-invalid`, as a finding - it never throws on a malformed record. A record
 * sealed under an earlier published `spec_version` is validated against that version's schema and its
 * signature decoded as that version encoded it (§11.4). For valid A-MCP events the result is identical
 * to `verifyChain`.
 *
 * @param records The sealed records in append order (from a `Ledger` or reloaded storage).
 * @param anchoredDigest An out-of-band anchored tail digest to compare against, if available (§8.3).
 * @param adapter How to read the correlation fields and extract the embedded a-MCP event. Defaults to
 *   a bare top-level a-MCP event; inject `eventOf` to schema-check an event sealed inside an envelope.
 * @param expectedPrincipal When set, each record's `adapter.principalOf` is compared against it, else
 *   `principal-mismatch` (an SDK check); forwarded to `verifyChain`.
 * @param options The out-of-band requirements (§10.10, §11.4); forwarded to `verifyChain`.
 * @returns A report; `ok` is true only when no issues were found.
 */
export function verifyLedger(records: SealedRecord[], options?: VerifyLedgerOptions): VerifyReport;
export function verifyLedger(
  records: SealedRecord[],
  anchoredDigest?: string,
  adapter?: RecordAdapter,
  expectedPrincipal?: unknown,
  countersignatureChecker?: CountersignatureChecker,
  signatureChecker?: SignatureChecker,
  options?: VerifyOptions,
): VerifyReport;
export function verifyLedger(
  records: SealedRecord[],
  second?: string | VerifyLedgerOptions,
  positionalAdapter: RecordAdapter = DEFAULT_ADAPTER,
  positionalPrincipal?: unknown,
  positionalCountersignatureChecker?: CountersignatureChecker,
  positionalSignatureChecker?: SignatureChecker,
  positionalOptions: VerifyOptions = {},
): VerifyReport {
  const inputs = resolveInputs(second, {
    adapter: positionalAdapter,
    expectedPrincipal: positionalPrincipal,
    countersignatureChecker: positionalCountersignatureChecker,
    signatureChecker: positionalSignatureChecker,
    options: positionalOptions,
  });
  refuseStructuredPrincipal(inputs.expectedPrincipal);
  const state = resumedState(inputs.resumeFrom, 'ledger', comparableInputs(inputs));
  const ledger = state.ledger ?? newLedgerState();
  state.ledger = ledger;
  const { adapter } = inputs;
  const report = runChain(records, inputs, state.chain);
  const reported = new Set(report.issues.filter((issue) => issue.kind === SCHEMA_INVALID).map((issue) => issue.seq));
  // A chain's versions do not go backwards (§11.4): no conforming host seals a record of an earlier
  // version after one of a later version, so only a rewrite places it there.
  for (const record of records) {
    const inner = adapter.eventOf(record.event);
    const version =
      inner !== null && typeof inner === 'object' ? (inner as Record<string, unknown>)[fields.SPEC_VERSION] : undefined;
    const rank = (KNOWN_SPEC_VERSIONS as readonly unknown[]).indexOf(version);
    const regressed = rank !== -1 && rank < ledger.latest;
    ledger.latest = Math.max(ledger.latest, rank);
    const structural =
      firstSealedValidationError(inner) ??
      (regressed ? `spec_version ${String(version)} is sealed after a record of a later version` : null);
    // Kept whatever the chain reported, and left out only below: a record sealed after the checkpoint may claim the
    // `seq` of one before it.
    if (structural !== null) {
      ledger.schemaIssues.push({ seq: record.seq, kind: reasons.SCHEMA_INVALID, detail: structural });
    }
    readRetrieval(ledger, record, adapter);
  }
  const checkpoint = makeCheckpoint(state);
  const schemaIssues = [
    ...ledger.schemaIssues.filter((issue) => !reported.has(issue.seq)).map((issue) => ({ ...issue })),
    ...retrievalIssues(ledger),
  ];
  if (schemaIssues.length === 0) {
    return { ...report, checkpoint };
  }
  return {
    ok: false,
    count: report.count,
    computedDigest: report.computedDigest,
    issues: [...report.issues, ...schemaIssues],
    unchecked: report.unchecked,
    complete: false,
    checkpoint,
  };
}

/**
 * The per-session retrieval checks a verifier makes from the ledger alone (§11.4).
 *
 * Counted over attempts and the outcomes that correlate to a sealed attempt, since an aborted outcome with none
 * accounts for a refusal (§7.2): a session holding more than one retrieval attempt id, or more than one `origin`,
 * is `replay-detected`. Whether a session was a read's is not in the ledger.
 */
function readRetrieval(ledger: LedgerState, record: SealedRecord, adapter: RecordAdapter): void {
  const key = operationKey(adapter.sessionOf?.(record.event), adapter.idOf(record.event));
  if (adapter.isAttempt(record.event)) {
    ledger.retrievalAttempts.add(key);
  } else if (!ledger.retrievalAttempts.has(key)) {
    return;
  }
  const inner = adapter.eventOf(record.event);
  if (inner === null || typeof inner !== 'object') {
    return;
  }
  const event = inner as Record<string, unknown>;
  const origin = event[fields.ORIGIN];
  const sessionId = event[fields.SESSION_ID];
  if (typeof origin !== 'string' || typeof sessionId !== 'string') {
    return;
  }
  ledger.retrievalIds.set(sessionId, (ledger.retrievalIds.get(sessionId) ?? new Set()).add(String(event[fields.ID])));
  ledger.retrievalOrigins.set(sessionId, (ledger.retrievalOrigins.get(sessionId) ?? new Set()).add(origin));
}

function retrievalIssues(ledger: LedgerState): VerifyIssue[] {
  const issues: VerifyIssue[] = [];
  for (const sessionId of [...ledger.retrievalIds.keys()].sort()) {
    if ((ledger.retrievalIds.get(sessionId)?.size ?? 0) > 1) {
      issues.push({ seq: null, kind: REPLAY_DETECTED, detail: `session ${sessionId}: more than one retrieval` });
    }
    if ((ledger.retrievalOrigins.get(sessionId)?.size ?? 0) > 1) {
      issues.push({ seq: null, kind: REPLAY_DETECTED, detail: `session ${sessionId}: more than one origin` });
    }
  }
  return issues;
}

/**
 * A checkpoint refused on export or import: not one a verification returned, written by another SDK or version,
 * under another context, or not of the form this SDK writes. A caller that meets it verifies the chain from genesis.
 */
export class CheckpointRefused extends AmcpUsageError {
  constructor(message: string) {
    super(message);
    this.name = 'CheckpointRefused';
  }
}

/** Exporting a checkpoint. */
export interface ExportCheckpointOptions {
  /**
   * What the checkpoint is of, as the caller names it (the chain's partition, the adapter's version): an import must
   * name it alike. It tells one chain's checkpoint from another's; it is stored as written and defends nothing.
   */
  context: string;
}

/** Importing a checkpoint. */
export interface ImportCheckpointOptions {
  /**
   * The caller trusts where the checkpoint was kept as it trusts this verifier's memory. Required: a checkpoint read
   * back carries no proof that this verifier computed it, so whoever can write the store can make it say anything,
   * and that store needs the protection a §8.3 anchor needs.
   */
  trust: 'storage';
  /** As named when it was exported. */
  context: string;
}

const CHECKPOINT_FORMAT = 'auditable-mcp-checkpoint/1';
const CHECKPOINT_SDK = `auditable-mcp-sdk-ts@${VERSION}`;

/** A value written as JSON as it is, or refused: one JSON would not give back alike. */
function jsonValue(value: unknown, where: string): unknown {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') {
    return value;
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throw new CheckpointRefused(`${where} is a number JSON cannot hold`);
    }
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item, index) => jsonValue(item, `${where}[${index}]`));
  }
  if (typeof value === 'object' && Object.getPrototypeOf(value) === Object.prototype) {
    return Object.fromEntries(
      Object.entries(value as Record<string, unknown>).map(([key, item]) => [key, jsonValue(item, `${where}.${key}`)]),
    );
  }
  throw new CheckpointRefused(`${where} is a ${typeof value} JSON cannot hold`);
}

/** The expected principal, which is compared with `===`, written so that it reads back to a value `===` to it. */
function principalOut(value: unknown): unknown {
  if (value === undefined) {
    return { type: 'undefined' };
  }
  if (typeof value === 'string' || typeof value === 'boolean') {
    return { type: typeof value, value };
  }
  if (typeof value === 'number' && !Number.isNaN(value)) {
    return { type: 'number', value: Number.isFinite(value) ? value : String(value) };
  }
  if (typeof value === 'bigint') {
    return { type: 'bigint', value: String(value) };
  }
  throw new CheckpointRefused(`the expected principal is a ${typeof value}, which a checkpoint cannot carry`);
}

function principalIn(written: unknown): unknown {
  const { type, value } = record(written, 'inputs.expectedPrincipal');
  switch (type) {
    case 'undefined':
      return undefined;
    case 'string':
    case 'boolean':
      if (typeof value !== type) break;
      return value;
    case 'number':
      if (typeof value === 'number') return value;
      if (value === 'Infinity' || value === '-Infinity') return Number(value);
      break;
    case 'bigint':
      if (typeof value === 'string' && /^-?\d+$/.test(value)) return BigInt(value);
      break;
  }
  throw new CheckpointRefused('inputs.expectedPrincipal is not of the form this SDK writes');
}

function record(value: unknown, where: string): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    throw new CheckpointRefused(`${where} is not an object`);
  }
  return value as Record<string, unknown>;
}

function list(value: unknown, where: string): unknown[] {
  if (!Array.isArray(value)) {
    throw new CheckpointRefused(`${where} is not an array`);
  }
  return value;
}

function text(value: unknown, where: string): string {
  if (typeof value !== 'string') {
    throw new CheckpointRefused(`${where} is not a string`);
  }
  return value;
}

function count(value: unknown, where: string): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) {
    throw new CheckpointRefused(`${where} is not a count`);
  }
  return value;
}

function flag(value: unknown, where: string): boolean {
  if (typeof value !== 'boolean') {
    throw new CheckpointRefused(`${where} is not a boolean`);
  }
  return value;
}

/** A value read back as written: a record that did not canonicalize may have left one of any JSON type. */
function present(value: unknown, where: string): unknown {
  if (value === undefined) {
    throw new CheckpointRefused(`${where} is missing`);
  }
  return value;
}

function issuesIn(value: unknown, where: string): VerifyIssue[] {
  return list(value, where).map((item, index) => {
    const at = `${where}[${index}]`;
    const issue = record(item, at);
    return {
      seq: present(issue.seq, `${at}.seq`) as number | null,
      kind: text(issue.kind, `${at}.kind`),
      detail: text(issue.detail, `${at}.detail`),
    };
  });
}

function stringsIn(value: unknown, where: string): Set<string> {
  return new Set(list(value, where).map((item, index) => text(item, `${where}[${index}]`)));
}

function entriesIn(value: unknown, where: string): [string, unknown][] {
  return list(value, where).map((item, index) => {
    const pair = list(item, `${where}[${index}]`);
    if (pair.length !== 2) {
      throw new CheckpointRefused(`${where}[${index}] is not a pair`);
    }
    return [text(pair[0], `${where}[${index}][0]`), pair[1]];
  });
}

function stateOut(state: CheckpointState): unknown {
  const { chain, ledger } = state;
  return {
    chain: {
      count: chain.count,
      prevRecomputed: jsonValue(chain.prevRecomputed, 'the computed digest'),
      attempted: [...chain.attempted],
      numbered: [...chain.numbered],
      countersignatureUnchecked: chain.countersignatureUnchecked,
      l2Unchecked: chain.l2Unchecked,
      recordIssues: jsonValue(chain.recordIssues, 'a finding'),
      accounting: {
        sealedAttempts: [...chain.accounting.sealedAttempts],
        groups: jsonValue([...chain.accounting.groups], 'the signer-seq accounting'),
      },
    },
    ledger:
      ledger === undefined
        ? null
        : {
            latest: ledger.latest,
            schemaIssues: jsonValue(ledger.schemaIssues, 'a finding'),
            retrievalAttempts: [...ledger.retrievalAttempts],
            retrievalIds: [...ledger.retrievalIds].map(([session, ids]) => [session, [...ids]]),
            retrievalOrigins: [...ledger.retrievalOrigins].map(([session, origins]) => [session, [...origins]]),
          },
  };
}

function chainIn(value: unknown): ChainState {
  const chain = record(value, 'state.chain');
  const accounting = record(chain.accounting, 'state.chain.accounting');
  return {
    count: count(chain.count, 'state.chain.count'),
    prevRecomputed: present(chain.prevRecomputed, 'state.chain.prevRecomputed') as string,
    attempted: stringsIn(chain.attempted, 'state.chain.attempted'),
    numbered: new Map(
      entriesIn(chain.numbered, 'state.chain.numbered').map(([key, seq]) => [
        key,
        present(seq, 'state.chain.numbered seq') as number,
      ]),
    ),
    countersignatureUnchecked: flag(chain.countersignatureUnchecked, 'state.chain.countersignatureUnchecked'),
    l2Unchecked: flag(chain.l2Unchecked, 'state.chain.l2Unchecked'),
    recordIssues: issuesIn(chain.recordIssues, 'state.chain.recordIssues'),
    accounting: {
      sealedAttempts: stringsIn(accounting.sealedAttempts, 'state.chain.accounting.sealedAttempts'),
      groups: new Map(
        entriesIn(accounting.groups, 'state.chain.accounting.groups').map(([key, written]) => {
          const at = `state.chain.accounting.groups ${key}`;
          const entry = record(written, at);
          const numbers = (items: unknown, name: string) =>
            list(items, `${at}.${name}`).map((item) => count(item, `${at}.${name}`));
          return [
            key,
            {
              keyId: text(entry.keyId, `${at}.keyId`),
              sessionId: text(entry.sessionId, `${at}.sessionId`),
              values: numbers(entry.values, 'values'),
              refusals: numbers(entry.refusals, 'refusals'),
            },
          ];
        }),
      ),
    },
  };
}

function ledgerIn(value: unknown): LedgerState | undefined {
  if (value === null) {
    return undefined;
  }
  const ledger = record(value, 'state.ledger');
  const bySession = (items: unknown, name: string) =>
    new Map(
      entriesIn(items, `state.ledger.${name}`).map(([session, set]) => [
        session,
        stringsIn(set, `state.ledger.${name} ${session}`),
      ]),
    );
  const latest = ledger.latest;
  if (typeof latest !== 'number' || !Number.isSafeInteger(latest) || latest < -1) {
    throw new CheckpointRefused('state.ledger.latest is not a rank');
  }
  return {
    latest,
    schemaIssues: issuesIn(ledger.schemaIssues, 'state.ledger.schemaIssues'),
    retrievalAttempts: stringsIn(ledger.retrievalAttempts, 'state.ledger.retrievalAttempts'),
    retrievalIds: bySession(ledger.retrievalIds, 'retrievalIds'),
    retrievalOrigins: bySession(ledger.retrievalOrigins, 'retrievalOrigins'),
  };
}

function contextOf(value: unknown): string {
  if (typeof value !== 'string' || value.length === 0) {
    throw new CheckpointRefused('a checkpoint is exported and imported under a context, a non-empty string');
  }
  return value;
}

/**
 * Write a checkpoint `verifyChain` or `verifyLedger` returned as text, to be kept outside this process and read back
 * by `importCheckpoint` in a process running this same SDK version.
 *
 * The text is this SDK's own: another SDK, language or version refuses it, since what a checkpoint carries is how
 * this version's checks stood, and going on from another's would report what no verification of the whole chain
 * reports. It holds the findings so far and the attempts read, so it grows with the chain.
 *
 * @throws {CheckpointRefused} If `checkpoint` is not one a verification returned, `context` is empty, or the state
 *   holds a value JSON cannot hold (a non-finite number, an expected principal that is a symbol).
 */
export function exportCheckpoint(checkpoint: VerifyCheckpoint, options: ExportCheckpointOptions): string {
  const state = checkpointStates.get(checkpoint);
  if (state === undefined) {
    throw new CheckpointRefused('only a checkpoint a verification returned is exported');
  }
  return JSON.stringify({
    format: CHECKPOINT_FORMAT,
    sdk: CHECKPOINT_SDK,
    kind: state.kind,
    context: contextOf(options?.context),
    inputs: { expectedPrincipal: principalOut(state.inputs.expectedPrincipal), others: state.inputs.others },
    count: state.chain.count,
    computedDigest: jsonValue(state.chain.prevRecomputed, 'the computed digest'),
    state: stateOut(state),
  });
}

/**
 * Read a checkpoint `exportCheckpoint` wrote back, as one to pass as `resumeFrom`: going on from it reports what
 * going on from the checkpoint that was exported would.
 *
 * The caller vouches for where it was kept (`trust: 'storage'`): nothing in the text proves this verifier computed it.
 * Keeping an older checkpoint is safe, and costs only the records verified again. A ledger cut back past the
 * checkpoint is the caller's to tell from its tail: verify the whole chain with the checkpoint's `computedDigest` as
 * `anchoredDigest`, and the cut is reported as `digest-mismatch` (§8.3).
 *
 * @throws {CheckpointRefused} If `trust` is not `'storage'`, `context` differs or is empty, or the text was not
 *   written by `exportCheckpoint` of this SDK version.
 */
export function importCheckpoint(serialized: string, options: ImportCheckpointOptions): VerifyCheckpoint {
  try {
    return checkpointFrom(serialized, options);
  } catch (error) {
    if (error instanceof CheckpointRefused) throw error;
    // A text nested past what the engine can walk, or otherwise not of this SDK's form.
    throw new CheckpointRefused(`a checkpoint does not read back: ${error instanceof Error ? error.name : 'error'}`);
  }
}

function checkpointFrom(serialized: string, options: ImportCheckpointOptions): VerifyCheckpoint {
  if (options?.trust !== 'storage') {
    throw new CheckpointRefused("a checkpoint is imported only when the caller trusts its storage (trust: 'storage')");
  }
  const context = contextOf(options.context);
  let parsed: unknown;
  try {
    parsed = JSON.parse(text(serialized, 'a checkpoint'));
  } catch (error) {
    if (error instanceof CheckpointRefused) throw error;
    throw new CheckpointRefused('a checkpoint is not JSON');
  }
  const written = record(parsed, 'a checkpoint');
  if (written.format !== CHECKPOINT_FORMAT) {
    throw new CheckpointRefused(`a checkpoint of format ${String(written.format)} is not one this SDK reads`);
  }
  if (written.sdk !== CHECKPOINT_SDK) {
    throw new CheckpointRefused(`a checkpoint written by ${String(written.sdk)} is read back only by that SDK`);
  }
  if (written.kind !== 'chain' && written.kind !== 'ledger') {
    throw new CheckpointRefused('a checkpoint is of verifyChain or of verifyLedger');
  }
  if (written.context !== context) {
    throw new CheckpointRefused('a checkpoint is imported under the context it was exported under');
  }
  const inputs = record(written.inputs, 'inputs');
  const state = record(written.state, 'state');
  const chain = chainIn(state.chain);
  const ledger = ledgerIn(state.ledger);
  if ((written.kind === 'ledger') !== (ledger !== undefined)) {
    throw new CheckpointRefused('a checkpoint of verifyLedger carries the ledger state, and only that one');
  }
  if (
    written.count !== chain.count ||
    JSON.stringify(written.computedDigest) !== JSON.stringify(chain.prevRecomputed)
  ) {
    throw new CheckpointRefused('a checkpoint does not say the count and digest its state holds');
  }
  return makeCheckpoint({
    kind: written.kind,
    inputs: { expectedPrincipal: principalIn(inputs.expectedPrincipal), others: text(inputs.others, 'inputs.others') },
    chain,
    ledger,
  });
}
