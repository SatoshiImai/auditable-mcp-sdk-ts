/** The retrieval of an audited read (§6.3, §6.6, §7.7), a session fixed at 0.4, a partition's versions, and reads over MCP. */

import { Client, InMemoryTransport } from '@modelcontextprotocol/client';
import { Server } from '@modelcontextprotocol/server';
import { serveStdio } from '@modelcontextprotocol/server/stdio';
import { describe, expect, it } from 'vitest';
import { type ContentItem, contentEntries } from '../src/content';
import { AuditHost } from '../src/host';
import { InProcessTransport } from '../src/in-process';
import { Ed25519Signer, generateToolKey, KeyRegistry, KeyRegistryVerifier } from '../src/l2';
import { auditExtension, McpAuditReceiver, McpAuditTransport } from '../src/mcp';
import {
  type AuditCapability,
  Countersign,
  EARLIER_EMITTED_SPEC_VERSION,
  EXTENSION_ID,
  Level,
  SPEC_VERSION,
} from '../src/models';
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

interface Seen {
  origins: (string | undefined)[];
  negotiated: boolean[];
  served: number;
}

function seen(): Seen {
  return { origins: [], negotiated: [], served: 0 };
}

/** A tool that answers with a link, and serves the linked resource as an audited retrieval. */
function linkingServer(
  transport: McpAuditTransport,
  substitute: boolean,
  record: Seen,
  declares: AuditCapability = CAPABILITY,
): Server {
  const server = new Server({ name: 'linking-tool', version: '0.0.0' }, { capabilities: { tools: {}, resources: {} } });
  server.setRequestHandler('tools/list', async () => ({
    tools: [{ name: 'answer', description: 'answer', inputSchema: { type: 'object' } }],
  }));
  server.setRequestHandler('tools/call', async (_request, ctx) => {
    const call = transport.call(ctx.mcpReq.id);
    if (!call.negotiate(declares).negotiated) {
      return { content: [{ type: 'resource_link', name: 'answer', uri: LINKED }] };
    }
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
    const negotiation = call.negotiate(declares);
    record.origins.push(call.origin);
    record.negotiated.push(negotiation.negotiated);
    const items = ITEMS.map((item) => ({ ...item, uri: request.params.uri }));
    if (negotiation.negotiated && call.origin !== undefined) {
      await using retrieval = await new AmcpSession(call, call.sessionId, { origin: call.origin }).retrieval(TARGET);
      retrieval.served(items);
      record.served += 1;
    }
    const served = substitute ? [{ ...items[0], text: 'substituted' }, items[1]] : items;
    return { contents: served as { uri: string; text: string }[] };
  });
  return server;
}

async function readOverMcp(
  host: AuditHost,
  options: { modern: boolean; substitute?: boolean; uri?: string; call?: boolean; declares?: AuditCapability },
): Promise<(string | undefined)[]> {
  const record = seen();
  const declares = options.declares ?? CAPABILITY;
  const [clientWire, serverWire] = InMemoryTransport.createLinkedPair();
  const transport = new McpAuditTransport(serverWire, declares);
  const server = serveStdio(() => linkingServer(transport, options.substitute ?? false, record, declares), {
    transport,
  });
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
  return record.origins;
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

describe('regressions of the binding (§6.2, §6.3, §6.4)', () => {
  it('a host audits no read of a link from a call it did not audit', async () => {
    const host = new AuditHost('call-1', CAPABILITY, { clock: new MonotonicClock() });
    const declares = { ...CAPABILITY, spec_version: EARLIER_EMITTED_SPEC_VERSION };
    const origins = await readOverMcp(host, { modern: false, declares });
    expect(origins).toEqual([undefined]);
    expect(host.records()).toEqual([]);
    expect(host.anomalies()).toEqual([]);
  });

  /** A tool on a bare wire, and a request to it carrying `_meta[EXTENSION_ID]`. */
  async function bareTool(
    record: Seen,
  ): Promise<{ send: (frame: unknown) => Promise<void>; frames: unknown[]; close: () => Promise<void> }> {
    const [peerWire, toolWire] = InMemoryTransport.createLinkedPair();
    const transport = new McpAuditTransport(toolWire, CAPABILITY);
    const frames: unknown[] = [];
    peerWire.onmessage = (message) => {
      frames.push(message);
    };
    await peerWire.start();
    const server = serveStdio(() => linkingServer(transport, false, record), { transport });
    return { send: (frame) => peerWire.send(frame as never), frames, close: () => server.close() };
  }

  function request(id: number, method: string, audit: Record<string, unknown>, extra: Record<string, unknown> = {}) {
    const meta = {
      'io.modelcontextprotocol/protocolVersion': MODERN_VERSION,
      'io.modelcontextprotocol/clientCapabilities': { extensions: auditExtension(CAPABILITY) },
      'io.modelcontextprotocol/clientInfo': { name: 'host', version: '0.0.0' },
      [EXTENSION_ID]: audit,
    };
    const params = method === 'resources/read' ? { uri: LINKED } : { name: 'answer', arguments: {} };
    return { jsonrpc: '2.0', id, method, params: { ...params, ...extra, _meta: meta } };
  }

  it('a read without an origin, and a call with one, are not audit-negotiated', async () => {
    const record = seen();
    const tool = await bareTool(record);
    await tool.send(request(1, 'resources/read', { session_id: READ }));
    await expect.poll(() => record.negotiated).toEqual([false]);
    expect(record.served).toBe(0);
    await tool.send(request(2, 'tools/call', { session_id: CALL, origin: READ }));
    await expect.poll(() => tool.frames.length).toBe(2);
    expect(JSON.stringify(tool.frames[1])).not.toContain('input_required');
    await tool.close();
  });

  it("a retry that does not carry the read's origin answers none of its attempts", async () => {
    const record = seen();
    const tool = await bareTool(record);
    await tool.send(request(1, 'resources/read', { session_id: READ, origin: CALL }));
    await expect.poll(() => tool.frames.length).toBe(1);
    const round = (tool.frames[0] as { result: Record<string, unknown> }).result;
    const events = ((round._meta as Record<string, unknown>)[EXTENSION_ID] as { events: { id: string }[] }).events;
    const accept = {
      status: 'accept',
      seq: 0,
      record_hash: 'a'.repeat(64),
      host_ts: '2026-07-15T00:00:01.000Z',
      previous_hash: '0'.repeat(64),
    };
    const responses = { [events[0]?.id as string]: accept };
    await tool.send(
      request(
        2,
        'resources/read',
        { session_id: READ, origin: READ.replace('abc3', 'abc9'), responses },
        { requestState: round.requestState },
      ),
    );
    await expect.poll(() => tool.frames.length).toBe(2);
    expect(record.served).toBe(0);
    await tool.close();
  });
});

describe('regressions of the retrieval (§6.3, §6.6)', () => {
  it('succeeds only by served', async () => {
    const host = new AuditHost('read');
    const retrieval = await readSession(host).retrieval(TARGET);
    expect(() => retrieval.succeeded()).toThrow(AmcpUsageError);
    await retrieval[Symbol.asyncDispose]();
    expect(host.records().map((record) => record.event.outcome)).toEqual(['attempted', 'failed']);
  });

  it('is one per read', async () => {
    const session = readSession(new AuditHost('read'));
    {
      await using retrieval = await session.retrieval(TARGET);
      retrieval.served(ITEMS);
    }
    await expect(session.retrieval(TARGET)).rejects.toThrow(AmcpUsageError);
  });

  it('of a read left open across a restart is still checked against its origin and its content', async () => {
    const repository = new InMemoryLedgerRepository();
    const host = new AuditHost('read', {}, { repository });
    host.openSession(READ, { origin: CALL });
    const base = {
      id: '00000000-0000-4000-8000-000000000001',
      spec_version: SPEC_VERSION,
      ts: '2026-07-15T00:00:01.000Z',
      session_id: READ,
      origin: CALL,
      action_type: 'resources.read',
      mutates: false,
      egress: false,
      target_resource: TARGET,
    };
    expect((await host.handleAttempt({ ...base, outcome: 'attempted' }, READ)).status).toBe('accept');
    const resumed = await AuditHost.resume('read', {}, { repository, openSessions: [READ] });
    await resumed.handleOutcome({ ...base, outcome: 'success', contents: contentEntries(ITEMS) }, READ);
    await resumed.closeSession(READ, ITEMS);
    expect(resumed.anomalies()).toEqual([]);
    // The resumed host holds what it sealed since the restart: the retrieval's success.
    expect(resumed.records().map((record) => record.event.outcome)).toEqual(['success']);
  });
});
