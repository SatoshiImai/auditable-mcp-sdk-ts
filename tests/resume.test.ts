/** Going on from where a verification stopped reports what a verification of the whole chain would (§11.4). */

import { describe, expect, it } from 'vitest';
import { Ledger, type SealedRecord } from '../src/ledger';
import { AmcpUsageError } from '../src/transport';
import {
  type VerifyCheckpoint,
  type VerifyLedgerOptions,
  type VerifyReport,
  verifyChain,
  verifyLedger,
} from '../src/verify';
import { eventIdAt, MonotonicClock, makeAttempt, SESSION, signed } from './helpers';

const OTHER_SESSION = '0198f3a2-5c1e-7000-8000-00000000abc1';
const READ_SESSION = '0198f3a2-5c1e-7000-8000-00000000abc2';

function chain(events: Record<string, unknown>[]): SealedRecord[] {
  const ledger = new Ledger('tenant-a');
  const clock = new MonotonicClock();
  return events.map((event) => ledger.append(event, clock.now()));
}

/**
 * A chain holding a finding of every kind that spans records: a refusal that accounts for an earlier gap only
 * once it is sealed, a signer_seq sealed twice, an orphaned outcome, a version that goes backwards, a read with
 * two origins, a mutated record, and an outcome that correlates to an attempt sealed long before it.
 */
function eventful(): SealedRecord[] {
  const { session_id: _session, ...rest } = makeAttempt(eventIdAt(20));
  const records = chain([
    signed(makeAttempt(eventIdAt(1)), 0),
    signed(makeAttempt(eventIdAt(2)), 2),
    makeAttempt(eventIdAt(3), { session_id: OTHER_SESSION }),
    signed(makeAttempt(eventIdAt(4)), 3),
    signed(makeAttempt(eventIdAt(5)), 3),
    makeAttempt(eventIdAt(6), { outcome: 'success' }),
    makeAttempt(eventIdAt(7), { session_id: READ_SESSION, origin: SESSION }),
    makeAttempt(eventIdAt(8), { session_id: READ_SESSION, origin: OTHER_SESSION }),
    { ...rest, spec_version: 'auditable-mcp/0.2', call_id: 'call-1' },
    makeAttempt(eventIdAt(3), { session_id: OTHER_SESSION, outcome: 'success' }),
    signed(makeAttempt(eventIdAt(9), { outcome: 'aborted', reason: 'host-rejected' }), 1),
    signed(makeAttempt(eventIdAt(10)), 6),
  ]);
  const mutated = records[3];
  if (mutated) {
    records[3] = { ...mutated, event: { ...mutated.event, action_type: 'db.write' } };
  }
  return records;
}

function withoutCheckpoint(report: VerifyReport): Omit<VerifyReport, 'checkpoint'> {
  const { checkpoint: _checkpoint, ...rest } = report;
  return rest;
}

type Verify = (records: SealedRecord[], options: VerifyLedgerOptions) => VerifyReport;

/** Verify `records` in pieces cut at `cuts`, each piece going on from the one before. */
function inPieces(verify: Verify, records: SealedRecord[], cuts: number[], options: VerifyLedgerOptions): VerifyReport {
  let checkpoint: VerifyCheckpoint | undefined;
  let report: VerifyReport | undefined;
  let start = 0;
  for (const end of [...cuts, records.length]) {
    report = verify(records.slice(start, end), { ...options, ...(checkpoint ? { resumeFrom: checkpoint } : {}) });
    checkpoint = report.checkpoint;
    start = end;
  }
  if (report === undefined) throw new Error('no piece');
  return report;
}

const VERIFIERS: [string, Verify][] = [
  ['verifyChain', (records, options) => verifyChain(records, options)],
  ['verifyLedger', (records, options) => verifyLedger(records, options)],
];

describe.each(VERIFIERS)('%s going on from a checkpoint', (_name, verify) => {
  const records = eventful();
  const options: VerifyLedgerOptions = { signatureChecker: () => true, countersignatureRequired: true };

  it('finds something in the chain, so the comparisons below compare findings', () => {
    expect(verify(records, options).issues.length).toBeGreaterThan(4);
  });

  it('reports what the whole chain reports, wherever it is cut', () => {
    const whole = withoutCheckpoint(verify(records, options));
    for (let cut = 0; cut <= records.length; cut += 1) {
      expect(withoutCheckpoint(inPieces(verify, records, [cut], options)), `cut at ${cut}`).toEqual(whole);
    }
  });

  it('reports what the whole chain reports when it goes on record by record', () => {
    const cuts = records.map((_record, index) => index).slice(1);
    expect(withoutCheckpoint(inPieces(verify, records, cuts, options))).toEqual(
      withoutCheckpoint(verify(records, options)),
    );
  });

  it('compares the anchored digest with the tail of the whole chain', () => {
    const tail = verify(records, options).computedDigest;
    const first = verify(records.slice(0, 5), options);
    const rest = verify(records.slice(5), { ...options, resumeFrom: first.checkpoint, anchoredDigest: tail });
    expect(rest.issues.some((issue) => issue.kind === 'digest-mismatch')).toBe(false);
    const wrong = verify(records.slice(5), {
      ...options,
      resumeFrom: first.checkpoint,
      anchoredDigest: '0'.repeat(64),
    });
    expect(wrong.issues.some((issue) => issue.kind === 'digest-mismatch')).toBe(true);
  });

  it('leaves a checkpoint as it was, so it can be gone on from twice', () => {
    const first = verify(records.slice(0, 6), options);
    const once = withoutCheckpoint(verify(records.slice(6), { ...options, resumeFrom: first.checkpoint }));
    const twice = withoutCheckpoint(verify(records.slice(6), { ...options, resumeFrom: first.checkpoint }));
    expect(twice).toEqual(once);
    expect(first.checkpoint?.count).toBe(6);
  });

  it('finds a chain rewritten under the checkpoint: the next record does not link to what was verified', () => {
    const clean = chain([makeAttempt(eventIdAt(1)), makeAttempt(eventIdAt(1), { outcome: 'success' })]);
    const first = verify(clean.slice(0, 1), {});
    const other = chain([makeAttempt(eventIdAt(2)), makeAttempt(eventIdAt(2), { outcome: 'success' })]);
    const kinds = verify(other.slice(1), { resumeFrom: first.checkpoint }).issues.map((issue) => issue.kind);
    expect(kinds).toContain('record-hash-mismatch');
  });

  it('finds records missing after the checkpoint as a seq gap', () => {
    const clean = chain([makeAttempt(eventIdAt(1)), makeAttempt(eventIdAt(2)), makeAttempt(eventIdAt(3))]);
    const first = verify(clean.slice(0, 1), {});
    const kinds = verify(clean.slice(2), { resumeFrom: first.checkpoint }).issues.map((issue) => issue.kind);
    expect(kinds).toContain('seq-gap');
  });
});

describe('a checkpoint is the verifier own', () => {
  const records = chain([makeAttempt(eventIdAt(1)), makeAttempt(eventIdAt(1), { outcome: 'success' })]);

  it('refuses a position made up outside a verification', () => {
    const madeUp = { count: 1, computedDigest: '0'.repeat(64) } as VerifyCheckpoint;
    expect(() => verifyLedger(records.slice(1), { resumeFrom: madeUp })).toThrow(AmcpUsageError);
  });

  it('refuses to go on with the other function', () => {
    const chainCheckpoint = verifyChain(records.slice(0, 1)).checkpoint;
    expect(() => verifyLedger(records.slice(1), { resumeFrom: chainCheckpoint })).toThrow(AmcpUsageError);
    const ledgerCheckpoint = verifyLedger(records.slice(0, 1)).checkpoint;
    expect(() => verifyChain(records.slice(1), { resumeFrom: ledgerCheckpoint })).toThrow(AmcpUsageError);
  });

  it('refuses to go on under other out-of-band inputs', () => {
    const first = verifyLedger(records.slice(0, 1), { countersignatureRequired: false });
    expect(() =>
      verifyLedger(records.slice(1), { resumeFrom: first.checkpoint, countersignatureRequired: true }),
    ).toThrow(AmcpUsageError);
    const principal = verifyLedger(records.slice(0, 1), { expectedPrincipal: 'a' });
    expect(() => verifyLedger(records.slice(1), { resumeFrom: principal.checkpoint, expectedPrincipal: 'b' })).toThrow(
      AmcpUsageError,
    );
    const identity = verifyLedger(records.slice(0, 1), {
      expectedIdentity: { logId: 'x', hostKeyIds: new Set(['k']) },
    });
    expect(() =>
      verifyLedger(records.slice(1), {
        resumeFrom: identity.checkpoint,
        expectedIdentity: { logId: 'y', hostKeyIds: new Set(['k']) },
      }),
    ).toThrow(AmcpUsageError);
  });

  it('says how far it read and the tail it computed', () => {
    const report = verifyLedger(records);
    expect(report.checkpoint?.count).toBe(2);
    expect(report.checkpoint?.computedDigest).toBe(report.computedDigest);
    expect(Object.isFrozen(report.checkpoint)).toBe(true);
  });
});

/** Records that cannot be canonicalized, and one claiming the `seq` of a record before it. */
function awkward(): SealedRecord[] {
  const records = chain([
    makeAttempt(eventIdAt(1)),
    makeAttempt(eventIdAt(2)),
    makeAttempt(eventIdAt(3)),
    makeAttempt(eventIdAt(4)),
    makeAttempt(eventIdAt(5)),
    makeAttempt(eventIdAt(5), { outcome: 'success' }),
  ]);
  const at = (index: number): SealedRecord => {
    const record = records[index];
    if (record === undefined) throw new Error('no record');
    return record;
  };
  const { action_type: _dropped, ...withoutType } = at(1).event;
  records[1] = { ...at(1), event: withoutType };
  records[2] = { ...at(2), event: { ...at(2).event, n: 2 ** 60 } };
  records[3] = { ...at(3), seq: 1, event: { ...at(3).event, n: 2 ** 60 } };
  return records;
}

describe.each(VERIFIERS)('%s going on around what it cannot read', (_name, verify) => {
  it('reports what the whole chain reports around records that cannot be canonicalized', () => {
    // A finding the chain makes later for a `seq` decides what the ledger reports of it, whichever piece it is in.
    const records = awkward();
    const whole = withoutCheckpoint(verify(records, {}));
    for (let cut = 0; cut <= records.length; cut += 1) {
      expect(withoutCheckpoint(inPieces(verify, records, [cut], {})), `cut at ${cut}`).toEqual(whole);
    }
  });

  it('changes nothing for a piece of no records', () => {
    const records = eventful();
    const options: VerifyLedgerOptions = { signatureChecker: () => true, countersignatureRequired: true };
    expect(withoutCheckpoint(inPieces(verify, records, [4, 4, 4, 9], options))).toEqual(
      withoutCheckpoint(verify(records, options)),
    );
  });

  it('keeps what the checkpoint carries out of reach of a caller editing a report', () => {
    const records = eventful();
    const options: VerifyLedgerOptions = { signatureChecker: () => true, countersignatureRequired: true };
    const first = verify(records.slice(0, 6), options);
    for (const issue of first.issues) {
      issue.kind = 'edited';
      issue.detail = 'edited';
    }
    const rest = verify(records.slice(6), { ...options, resumeFrom: first.checkpoint });
    expect(rest.issues.some((issue) => issue.kind === 'edited')).toBe(false);
    expect(withoutCheckpoint(rest)).toEqual(withoutCheckpoint(verify(records, options)));
  });
});

describe('going on with a checker where there was none', () => {
  it('is refused: the chain would report what no verification of it reports', () => {
    const records = chain([makeAttempt(eventIdAt(1)), makeAttempt(eventIdAt(1), { outcome: 'success' })]);
    const first = verifyLedger(records.slice(0, 1));
    expect(() =>
      verifyLedger(records.slice(1), { resumeFrom: first.checkpoint, signatureChecker: () => true }),
    ).toThrow(AmcpUsageError);
    expect(() =>
      verifyLedger(records.slice(1), { resumeFrom: first.checkpoint, countersignatureChecker: () => true }),
    ).toThrow(AmcpUsageError);
  });
});
