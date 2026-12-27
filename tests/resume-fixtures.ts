/** A chain holding a finding of every kind that spans records, shared by the tests that go on from a checkpoint. */

import { Ledger, type SealedRecord } from '../src/ledger';
import { eventIdAt, MonotonicClock, makeAttempt, SESSION, signed } from './helpers';

export const OTHER_SESSION = '0198f3a2-5c1e-7000-8000-00000000abc1';
export const READ_SESSION = '0198f3a2-5c1e-7000-8000-00000000abc2';

export function chain(events: Record<string, unknown>[]): SealedRecord[] {
  const ledger = new Ledger('tenant-a');
  const clock = new MonotonicClock();
  return events.map((event) => ledger.append(event, clock.now()));
}

/**
 * A chain holding a finding of every kind that spans records: a refusal that accounts for an earlier gap only
 * once it is sealed, a signer_seq sealed twice, an orphaned outcome, a version that goes backwards, a read with
 * two origins, a mutated record, and an outcome that correlates to an attempt sealed long before it.
 */
export function eventful(): SealedRecord[] {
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
