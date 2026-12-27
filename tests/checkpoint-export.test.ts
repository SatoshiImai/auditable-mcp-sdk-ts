/** A checkpoint kept outside the process and read back goes on as the checkpoint it was exported from. */

import { describe, expect, it } from 'vitest';
import packageJson from '../package.json';
import type { SealedRecord } from '../src/ledger';
import { AmcpUsageError } from '../src/transport';
import {
  CheckpointRefused,
  exportCheckpoint,
  importCheckpoint,
  type VerifyCheckpoint,
  type VerifyLedgerOptions,
  type VerifyReport,
  verifyChain,
  verifyLedger,
} from '../src/verify';
import { VERSION } from '../src/version';
import { eventIdAt, makeAttempt, SESSION, signed } from './helpers';
import { chain, eventful, OTHER_SESSION, READ_SESSION } from './resume-fixtures';

type Verify = (records: SealedRecord[], options: VerifyLedgerOptions) => VerifyReport;

const VERIFIERS: [string, Verify][] = [
  ['verifyChain', (records, options) => verifyChain(records, options)],
  ['verifyLedger', (records, options) => verifyLedger(records, options)],
];

const CONTEXT = 'tenant-a/conversation-1';

function withoutCheckpoint(report: VerifyReport): Omit<VerifyReport, 'checkpoint'> {
  const { checkpoint: _checkpoint, ...rest } = report;
  return rest;
}

/** Through text and back, as a process that kept it would read it. */
function kept(checkpoint: VerifyCheckpoint): VerifyCheckpoint {
  return importCheckpoint(exportCheckpoint(checkpoint, { context: CONTEXT }), { trust: 'storage', context: CONTEXT });
}

/** Verify `records` in pieces cut at `cuts`, each piece going on from the one before, kept between pieces or not. */
function inPieces(
  verify: Verify,
  records: SealedRecord[],
  cuts: number[],
  options: VerifyLedgerOptions,
  keep: boolean,
): VerifyReport {
  let checkpoint: VerifyCheckpoint | undefined;
  let report: VerifyReport | undefined;
  let start = 0;
  for (const end of [...cuts, records.length]) {
    const from = checkpoint && keep ? kept(checkpoint) : checkpoint;
    report = verify(records.slice(start, end), { ...options, ...(from ? { resumeFrom: from } : {}) });
    checkpoint = report.checkpoint;
    start = end;
  }
  if (report === undefined) throw new Error('no piece');
  return report;
}

function exported(verify: Verify, records: SealedRecord[], options: VerifyLedgerOptions = {}): string {
  const checkpoint = verify(records, options).checkpoint;
  if (checkpoint === undefined) throw new Error('no checkpoint');
  return exportCheckpoint(checkpoint, { context: CONTEXT });
}

function rewritten(serialized: string, change: (written: Record<string, unknown>) => void): string {
  const written = JSON.parse(serialized) as Record<string, unknown>;
  change(written);
  return JSON.stringify(written);
}

describe.each(VERIFIERS)('%s going on from a checkpoint kept outside the process', (_name, verify) => {
  const records = eventful();
  const options: VerifyLedgerOptions = { signatureChecker: () => true, countersignatureRequired: true };
  const whole = withoutCheckpoint(verify(records, options));

  it.each(
    Array.from({ length: records.length + 1 }, (_, cut) => cut),
  )('reports what the whole chain does, cut after %i records', (cut) => {
    expect(withoutCheckpoint(inPieces(verify, records, [cut], options, true))).toEqual(whole);
  });

  it('reports what going on from the checkpoint in the process does, record by record', () => {
    const cuts = Array.from({ length: records.length - 1 }, (_, index) => index + 1);
    const keptAll = inPieces(verify, records, cuts, options, true);

    expect(withoutCheckpoint(keptAll)).toEqual(withoutCheckpoint(inPieces(verify, records, cuts, options, false)));
    expect(withoutCheckpoint(keptAll)).toEqual(whole);
  });

  it.each(
    Array.from({ length: records.length + 1 }, (_, cut) => cut),
  )('writes back the very text it read, cut after %i records', (cut) => {
    const serialized = exported(verify, records.slice(0, cut), options);
    const read = importCheckpoint(serialized, { trust: 'storage', context: CONTEXT });

    expect(exportCheckpoint(read, { context: CONTEXT })).toBe(serialized);
  });

  it('reads one text back twice as two checkpoints, each going on alike', () => {
    const serialized = exported(verify, records.slice(0, 5), options);
    const read = () => importCheckpoint(serialized, { trust: 'storage', context: CONTEXT });
    const first = verify(records.slice(5), { ...options, resumeFrom: read() });
    const second = verify(records.slice(5), { ...options, resumeFrom: read() });

    expect(withoutCheckpoint(first)).toEqual(whole);
    expect(withoutCheckpoint(second)).toEqual(whole);
  });

  it('is refused going on under other out-of-band inputs, as the checkpoint in the process is', () => {
    const resumeFrom = importCheckpoint(exported(verify, records.slice(0, 5), options), {
      trust: 'storage',
      context: CONTEXT,
    });

    expect(() => verify(records.slice(5), { resumeFrom })).toThrow(AmcpUsageError);
  });

  it.each([
    ['a string', 'principal-1'],
    ['a number', 7],
    ['an infinite number', Number.POSITIVE_INFINITY],
    ['a bigint', 12345678901234567890n],
    ['a boolean', false],
  ])('carries an expected principal that is %s, compared as it was', (_kind, expectedPrincipal) => {
    const resumeFrom = importCheckpoint(exported(verify, records.slice(0, 5), { expectedPrincipal }), {
      trust: 'storage',
      context: CONTEXT,
    });

    expect(() => verify(records.slice(5), { expectedPrincipal, resumeFrom })).not.toThrow();
    expect(() => verify(records.slice(5), { expectedPrincipal: 'another', resumeFrom })).toThrow(AmcpUsageError);
  });
});

describe('what an earlier piece sealed and a later piece reads, carried through a kept checkpoint', () => {
  const going = (verify: Verify, records: SealedRecord[], options: VerifyLedgerOptions) => {
    const first = verify(records.slice(0, 1), options).checkpoint as VerifyCheckpoint;
    return withoutCheckpoint(verify(records.slice(1), { ...options, resumeFrom: kept(first) }));
  };

  it('tells an outcome of an attempt sealed before the cut from a refusal, leaving its signer_seq gap unaccounted', () => {
    const records = chain([
      signed(makeAttempt(eventIdAt(1)), 0),
      signed(makeAttempt(eventIdAt(1), { outcome: 'aborted', reason: 'host-rejected' }), 2),
    ]);
    const options: VerifyLedgerOptions = { signatureChecker: () => true };
    const whole = withoutCheckpoint(verifyChain(records, options));

    expect(whole.issues.length).toBeGreaterThan(0);
    expect(going(verifyChain, records, options)).toEqual(whole);
  });

  it('counts the origin of an outcome of a read attempted before the cut', () => {
    const records = chain([
      makeAttempt(eventIdAt(7), { session_id: READ_SESSION, origin: SESSION }),
      makeAttempt(eventIdAt(7), { session_id: READ_SESSION, origin: OTHER_SESSION, outcome: 'success' }),
    ]);
    const whole = withoutCheckpoint(verifyLedger(records, {}));

    expect(whole.issues.map((issue) => issue.kind)).toContain('replay-detected');
    expect(going(verifyLedger, records, {})).toEqual(whole);
  });
});

describe('a checkpoint refused on export or import', () => {
  const records = eventful();
  const serialized = exported(verifyChain, records.slice(0, 5));
  const refused =
    (text: string, options = { trust: 'storage' as const, context: CONTEXT }) =>
    () =>
      importCheckpoint(text, options);

  it('is exported only when a verification returned it, under a context', () => {
    const checkpoint = verifyChain(records).checkpoint as VerifyCheckpoint;

    expect(() => exportCheckpoint({ count: 1, computedDigest: '0'.repeat(64) }, { context: CONTEXT })).toThrow(
      CheckpointRefused,
    );
    expect(() => exportCheckpoint(checkpoint, { context: '' })).toThrow(CheckpointRefused);
  });

  it('is not exported with an expected principal JSON cannot carry', () => {
    const checkpoint = verifyChain(records, { expectedPrincipal: Symbol('principal') }).checkpoint as VerifyCheckpoint;

    expect(() => exportCheckpoint(checkpoint, { context: CONTEXT })).toThrow(CheckpointRefused);
  });

  it('is imported only when the caller trusts its storage, under the context it was exported under', () => {
    expect(refused(serialized, { context: CONTEXT } as never)).toThrow(CheckpointRefused);
    expect(refused(serialized, { trust: 'storage', context: 'tenant-a/conversation-2' })).toThrow(CheckpointRefused);
    expect(refused(serialized, { trust: 'storage', context: '' })).toThrow(CheckpointRefused);
  });

  it.each([
    ['another format', (w: Record<string, unknown>) => (w.format = 'auditable-mcp-checkpoint/2')],
    ['another SDK version', (w: Record<string, unknown>) => (w.sdk = 'auditable-mcp-sdk-ts@0.5.1')],
    ['another language', (w: Record<string, unknown>) => (w.sdk = `auditable-mcp-sdk-python@${VERSION}`)],
    ['another kind', (w: Record<string, unknown>) => (w.kind = 'ledger')],
    ['a count its state does not hold', (w: Record<string, unknown>) => (w.count = 4)],
    ['a digest its state does not hold', (w: Record<string, unknown>) => (w.computedDigest = 'f'.repeat(64))],
    ['a state missing a field', (w: Record<string, unknown>) => delete (w.state as { chain?: object }).chain],
    [
      'a principal of no form it writes',
      (w: Record<string, unknown>) => ((w.inputs as Record<string, unknown>).expectedPrincipal = { type: 'symbol' }),
    ],
  ])('is refused when it carries %s', (_name, change) => {
    expect(refused(rewritten(serialized, change))).toThrow(CheckpointRefused);
  });

  it('is refused when it is not JSON, and the refusal is a usage error', () => {
    expect(refused('{"format":')).toThrow(CheckpointRefused);
    expect(refused('{"format":')).toThrow(AmcpUsageError);
  });
});

describe('a ledger cut back past a kept checkpoint', () => {
  it('is reported as digest-mismatch when the whole chain is verified with its digest as the anchor (§8.3)', () => {
    const records = eventful();
    const checkpoint = importCheckpoint(exported(verifyChain, records), { trust: 'storage', context: CONTEXT });
    const cut = verifyChain(records.slice(0, records.length - 3), { anchoredDigest: checkpoint.computedDigest });

    expect(cut.issues.map((issue) => issue.kind)).toContain('digest-mismatch');
  });
});

describe('what a kept checkpoint carries from records that did not canonicalize', () => {
  it('goes on from a chain holding a record whose seq is not a number, however it is cut', () => {
    const records = eventful();
    records[2] = { ...(records[2] as SealedRecord), seq: 'two' as unknown as number };
    const whole = withoutCheckpoint(verifyChain(records));

    for (let cut = 0; cut <= records.length; cut += 1) {
      const first = verifyChain(records.slice(0, cut)).checkpoint as VerifyCheckpoint;
      expect(withoutCheckpoint(verifyChain(records.slice(cut), { resumeFrom: kept(first) })), `cut ${cut}`).toEqual(
        whole,
      );
    }
  });
});

describe('a text that is not one this SDK wrote', () => {
  it('is refused as CheckpointRefused, however deep it nests', () => {
    const serialized = exported(verifyChain, eventful().slice(0, 5));
    const digest = (JSON.parse(serialized) as { computedDigest: string }).computedDigest;
    const deep = `${'['.repeat(100_000)}"x"${']'.repeat(100_000)}`;

    expect(() =>
      importCheckpoint(serialized.replaceAll(JSON.stringify(digest), deep), { trust: 'storage', context: CONTEXT }),
    ).toThrow(CheckpointRefused);
  });

  it('is refused when its computed digest is missing from the state', () => {
    const serialized = exported(verifyChain, eventful().slice(0, 5));
    const missing = rewritten(serialized, (w) => {
      delete (w as { computedDigest?: unknown }).computedDigest;
      delete (w.state as { chain: { prevRecomputed?: unknown } }).chain.prevRecomputed;
    });

    expect(() => importCheckpoint(missing, { trust: 'storage', context: CONTEXT })).toThrow(CheckpointRefused);
  });
});

describe('the version a checkpoint is written under', () => {
  it('is the package version, so an upgrade sets every kept checkpoint aside', () => {
    expect(VERSION).toBe(packageJson.version);
  });
});
