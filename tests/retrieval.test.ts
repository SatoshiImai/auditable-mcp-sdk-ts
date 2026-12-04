/** The retrieval of an audited read (§6.3, §6.6, §7.7), a session fixed at 0.4, a partition's versions, and reads over MCP. */

import { Client, InMemoryTransport } from '@modelcontextprotocol/client';
import { Server } from '@modelcontextprotocol/server';
import { serveStdio } from '@modelcontextprotocol/server/stdio';
import { describe, expect, it } from 'vitest';
import { type ContentItem, contentEntries } from '../src/content';
import { AuditHost } from '../src/host';
import { InProcessTransport } from '../src/in-process';
import { Ed25519Signer, generateToolKey, KeyRegistry, KeyRegistryVerifier } from '../src/l2';
import { McpAuditReceiver, McpAuditTransport } from '../src/mcp';
import { type AuditCapability, Countersign, EARLIER_EMITTED_SPEC_VERSION, Level, SPEC_VERSION } from '../src/models';
import { AmcpAbortedError, AmcpSession } from '../src/session';
import { InMemoryLedgerRepository } from '../src/storage';
import { AmcpUsageError } from '../src/transport';
import { verifyLedger } from '../src/verify';
import { MonotonicClock } from './helpers';

const CALL = '0198f3a2-5c1e-7000-8000-00000000abc0';
const READ = '0198f3a2-5c1e-7000-8000-00000000abc3';
const TARGET = { kind: 'resource', ref: 'answer-1' };
const ITEMS: ContentItem[] = [
  { uri: 'janus://answer/1', mimeType: 'text/plain', text: '査定標準 v1' },
  { uri: 'janus://answer/1', mimeType: 'application/octet-stream', blob: 'AAECAw==' },
];
const EARLIER = { spec_version: EARLIER_EMITTED_SPEC_VERSION };
const CAPABILITY: AuditCapability = {
  spec_version: SPEC_VERSION,
  level: Level.L1,
  attempt: 'request',
  countersign: Countersign.NONE,
};
const LINKED = 'janus://answer/1';
const MODERN_VERSION = '2026-07-28';

function readSession(host: AuditHost): AmcpSession {
  host.openSession(READ, { origin: CALL });
  return new AmcpSession(new InProcessTransport(host), READ, { origin: CALL });
}

describe('a retrieval', () => {
  it('seals origin and the contents it served', async () => {
    const host = new AuditHost('read');
    const session = readSession(host);
    {
      await using retrieval = await session.retrieval(TARGET);
      retrieval.served(ITEMS);
    }
    await host.closeSession(READ, ITEMS);
    const [attempt, success] = host.records().map((record) => record.event);
    expect(attempt?.origin).toBe(CALL);
    expect(success?.origin).toBe(CALL);
    expect(attempt?.mutates).toBe(false);
    expect(success?.contents).toEqual(contentEntries(ITEMS));
    expect(host.anomalies()).toEqual([]);
    expect(verifyLedger(host.records()).ok).toBe(true);
  });

  it('records content other than the sealed as a content-mismatch (§7.7)', async () => {
    const host = new AuditHost('read');
    const session = readSession(host);
    {
      await using retrieval = await session.retrieval(TARGET);
      retrieval.served(ITEMS);
    }
    await host.closeSession(READ, [{ uri: LINKED, text: 'substituted' }]);
    expect(host.anomalies().map((anomaly) => anomaly.kind)).toEqual(['content-mismatch']);
  });

  it('that never served is recorded failed', async () => {
    const host = new AuditHost('read');
    const session = readSession(host);
    {
      await using _retrieval = await session.retrieval(TARGET);
    }
    expect(host.records().map((record) => record.event.outcome)).toEqual(['attempted', 'failed']);
  });

  it('belongs to a read: a call session has none', async () => {
    const session = new AmcpSession(new InProcessTransport(new AuditHost('call')), CALL);
    await expect(session.retrieval(TARGET)).rejects.toThrow(AmcpUsageError);
  });

  it('carrying origin in a call session is refused as a replay (§7.1 step 4a)', async () => {
    const host = new AuditHost('call');
    host.openSession(READ);
    const session = new AmcpSession(new InProcessTransport(host), READ, { origin: CALL });
    await expect(session.retrieval(TARGET)).rejects.toThrow(AmcpAbortedError);
    expect(host.anomalies().map((anomaly) => anomaly.kind)).toContain('replay-detected');
  });

  it('names another session as its origin (§6.3)', () => {
    const host = new AuditHost('read');
    expect(() => host.openSession(READ, { origin: READ })).toThrow();
    expect(() => new AmcpSession(new InProcessTransport(host), READ, { origin: READ })).toThrow(AmcpUsageError);
  });
});

describe('a session fixed at 0.4', () => {
  it('seals 0.4 events and audits no read', async () => {
    const host = new AuditHost('a2a', EARLIER);
    host.openSession(CALL);
    const session = new AmcpSession(new InProcessTransport(host), CALL, { specVersion: EARLIER_EMITTED_SPEC_VERSION });
    {
      await using action = await session.action('tools.call', TARGET, { mutates: false, egress: false });
      action.succeeded();
    }
    expect(host.records().map((record) => record.event.spec_version)).toEqual([
      EARLIER_EMITTED_SPEC_VERSION,
      EARLIER_EMITTED_SPEC_VERSION,
    ]);
    expect(verifyLedger(host.records()).ok).toBe(true);
    expect(() => host.openSession(READ, { origin: CALL })).toThrow();
    expect(
      () =>
        new AmcpSession(new InProcessTransport(host), READ, {
          origin: CALL,
          specVersion: EARLIER_EMITTED_SPEC_VERSION,
        }),
    ).toThrow();
  });

  it('refuses a 0.5 event as schema-invalid', async () => {
    const host = new AuditHost('a2a', EARLIER);
    host.openSession(CALL);
    const session = new AmcpSession(new InProcessTransport(host), CALL);
    await expect(session.action('tools.call', TARGET, { mutates: false, egress: false })).rejects.toThrow(
      AmcpAbortedError,
    );
    // The attempt, and the aborted outcome that records the refusal, are both of another version.
    expect(host.anomalies().map((anomaly) => anomaly.kind)).toEqual(['schema-invalid', 'schema-invalid']);
  });
});

describe("a partition's versions (§6.3)", () => {
  it('never take an earlier version after a later one', async () => {
    const repository = new InMemoryLedgerRepository();
    const host = new AuditHost('p', {}, { repository });
    host.openSession(CALL);
    {
      await using action = await new AmcpSession(new InProcessTransport(host), CALL).action('tools.call', TARGET, {
        mutates: false,
        egress: false,
      });
      action.succeeded();
    }
    await expect(AuditHost.resume('p', EARLIER, { repository })).rejects.toThrow(SPEC_VERSION);
  });

  it('do not continue an earlier session left open under a later version', async () => {
    const repository = new InMemoryLedgerRepository();
    const host = new AuditHost('p', EARLIER, { repository });
    host.openSession(CALL);
    const session = new AmcpSession(new InProcessTransport(host), CALL, { specVersion: EARLIER_EMITTED_SPEC_VERSION });
    {
      await using action = await session.action('tools.call', TARGET, { mutates: false, egress: false });
      action.succeeded();
    }
    await expect(AuditHost.resume('p', {}, { repository, openSessions: [CALL] })).rejects.toThrow('left open');
    expect((await AuditHost.resume('p', {}, { repository })).specVersion).toBe(SPEC_VERSION);
  });
});

/** A tool that answers with a link, and serves the linked resource as an audited retrieval. */
function linkingServer(transport: McpAuditTransport, substitute: boolean, origins: (string | undefined)[]): Server {
  const server = new Server({ name: 'linking-tool', version: '0.0.0' }, { capabilities: { tools: {}, resources: {} } });
  server.setRequestHandler('tools/list', async () => ({
    tools: [{ name: 'answer', description: 'answer', inputSchema: { type: 'object' } }],
  }));
  server.setRequestHandler('tools/call', async (_request, ctx) => {
    const call = transport.call(ctx.mcpReq.id);
    call.negotiate(CAPABILITY);
    {
      await using action = await new AmcpSession(call, call.sessionId).action(
        'answer.write',
        { kind: 'answer', ref: '1' },
        { mutates: false, egress: false },
      );
      action.succeeded();
    }
    return { content: [{ type: 'resource_link', name: 'answer', uri: LINKED }] };
  });
  server.setRequestHandler('resources/read', async (request, ctx) => {
    const call = transport.call(ctx.mcpReq.id);
    const negotiation = call.negotiate(CAPABILITY);
    origins.push(call.origin);
    const items = ITEMS.map((item) => ({ ...item, uri: request.params.uri }));
    if (negotiation.negotiated && call.origin !== undefined) {
      await using retrieval = await new AmcpSession(call, call.sessionId, { origin: call.origin }).retrieval(TARGET);
      retrieval.served(items);
    }
    const served = substitute ? [{ ...items[0], text: 'substituted' }, items[1]] : items;
    return { contents: served as { uri: string; text: string }[] };
  });
  return server;
}

async function readOverMcp(
  host: AuditHost,
  options: { modern: boolean; substitute?: boolean; uri?: string; call?: boolean },
): Promise<(string | undefined)[]> {
  const origins: (string | undefined)[] = [];
  const [clientWire, serverWire] = InMemoryTransport.createLinkedPair();
  const transport = new McpAuditTransport(serverWire, CAPABILITY);
  const server = serveStdio(() => linkingServer(transport, options.substitute ?? false, origins), { transport });
  const client = new Client(
    { name: 'host', version: '0.0.0' },
    options.modern ? { versionNegotiation: { mode: { pin: MODERN_VERSION } } } : {},
  );
  await client.connect(new McpAuditReceiver(clientWire, host));
  if (options.call ?? true) {
    await client.callTool({ name: 'answer', arguments: {} });
  }
  await client.readResource({ uri: options.uri ?? LINKED });
  await Promise.all([client.close(), server.close()]);
  return origins;
}

describe.each([
  ['§6.4 MRTR', true],
  ['§6.5 initialize', false],
])('an audited read over MCP (%s)', (_name, modern) => {
  it("is audited in a session of its own whose retrieval names the call's session", async () => {
    const host = new AuditHost('call-1', CAPABILITY, { clock: new MonotonicClock() });
    const origins = await readOverMcp(host, { modern });
    await expect.poll(() => host.records().length).toBe(4);
    const [call, , readAttempt, readSuccess] = host.records().map((record) => record.event);
    expect(readAttempt?.origin).toBe(call?.session_id);
    expect(readSuccess?.origin).toBe(call?.session_id);
    expect(origins).toEqual([call?.session_id]);
    await expect.poll(() => host.anomalies()).toEqual([]);
    expect(verifyLedger(host.records()).ok).toBe(true);
  });

  it('records content other than the sealed as a content-mismatch', async () => {
    const host = new AuditHost('call-1', CAPABILITY, { clock: new MonotonicClock() });
    await readOverMcp(host, { modern, substitute: true });
    await expect.poll(() => host.anomalies().map((anomaly) => anomaly.kind)).toEqual(['content-mismatch']);
  });

  it('leaves a read no audited call linked unaudited (§6.2)', async () => {
    const host = new AuditHost('call-1', CAPABILITY, { clock: new MonotonicClock() });
    const origins = await readOverMcp(host, { modern, call: false, uri: 'janus://answer/2' });
    expect(host.records()).toEqual([]);
    expect(origins).toEqual([undefined]);
  });
});

describe('a signed 0.4 session', () => {
  it('verifies as signed: its signature is base64url, as every version from 0.3 on (§5.1, §11.4)', async () => {
    const key = generateToolKey('tool-key');
    const registry = new KeyRegistry();
    registry.registerToolKey(key);
    const host = new AuditHost(
      'a2a',
      { ...EARLIER, level: Level.L2 },
      { verifier: new KeyRegistryVerifier(registry), clock: new MonotonicClock() },
    );
    host.openSession(CALL);
    const session = new AmcpSession(new InProcessTransport(host), CALL, {
      signer: Ed25519Signer.fromToolKey(key),
      specVersion: EARLIER_EMITTED_SPEC_VERSION,
    });
    {
      await using action = await session.action('tools.call', TARGET, { mutates: false, egress: false });
      action.succeeded();
    }
    expect(host.anomalies()).toEqual([]);
    const checker = new KeyRegistryVerifier(registry);
    expect(verifyLedger(host.records(), { signatureChecker: checker.check }).ok).toBe(true);
  });
});
