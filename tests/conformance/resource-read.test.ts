/**
 * Conformance: the bytes and entries of served content (§6.6), and read sessions decided step by step and checked
 * against what they delivered (§6.3, §7.1 step 4a, §7.7) (`resource-read.json`).
 */

import { bytesToHex } from '@noble/hashes/utils';
import { describe, expect, it } from 'vitest';
import { type ContentItem, contentEntries, itemBytes } from '../../src/content';
import { AuditHost } from '../../src/host';
import { MonotonicClock } from '../helpers';
import { resourceReadVector } from '../vectors';

// The session a read vector uses when none of its steps names one.
const READ_SESSION = '0198f3a2-5c1e-7000-8000-00000000abc3';

describe('resource-read.json: content items', () => {
  it.each(resourceReadVector.contents)('$name has exactly the pinned bytes and entry', (vector) => {
    expect(bytesToHex(itemBytes(vector.item as ContentItem))).toBe(vector.bytes_hex);
    expect(contentEntries([vector.item as ContentItem])).toEqual([vector.entry]);
  });
});

describe('resource-read.json: read sessions', () => {
  it.each(resourceReadVector.sessions)('$name decides and checks content as pinned', async (vector) => {
    const host = new AuditHost('read', {}, { clock: new MonotonicClock() });
    const sessionId = vector.steps[0] !== undefined ? String(vector.steps[0].event.session_id) : READ_SESSION;
    host.openSession(sessionId, vector.origin !== null ? { origin: vector.origin } : {});
    for (const step of vector.steps) {
      const anomaliesBefore = host.anomalies().length;
      const recordsBefore = host.records().length;
      if (step.channel === 'attempt') {
        const response = await host.handleAttempt(step.event, sessionId);
        expect(response.status, step.name).toBe(step.expect.status);
        if (step.expect.reason !== undefined && response.status === 'reject') {
          expect(response.reason, step.name).toBe(step.expect.reason);
        }
      } else {
        await host.handleOutcome(step.event, sessionId);
        expect(host.records().length > recordsBefore, step.name).toBe(step.expect.sealed);
      }
      expect(
        host
          .anomalies()
          .slice(anomaliesBefore)
          .map((anomaly) => anomaly.kind),
        step.name,
      ).toEqual(step.expect.anomalies);
    }
    const beforeClose = host.anomalies().length;
    await host.closeSession(sessionId, vector.served as ContentItem[]);
    expect(
      host
        .anomalies()
        .slice(beforeClose)
        .map((anomaly) => anomaly.kind),
    ).toEqual(vector.close_anomalies);
  });
});
