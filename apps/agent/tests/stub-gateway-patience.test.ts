import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import dnsPacket from 'dns-packet';
import { DnsStubServer } from '../src/dns-stub.js';
import type { DnsStubConfig } from '../src/dns-stub.js';
import { LocalEventQueue } from '../src/local-queue.js';
import { MockPlatformAdapter } from '../src/platform/mock-adapter.js';

const GATEWAY = 'http://127.0.0.1:8053/dns-query';

const query = () =>
    Buffer.from(dnsPacket.encode({ type: 'query', id: 4242, flags: dnsPacket.RECURSION_DESIRED, questions: [{ type: 'A', name: 'example.org' }] }));

/** A fetch that answers after delayMs (or never, when null) and honours the abort signal, like a real one. */
const fetchAnsweringAfter = (delayMs: number | null): typeof fetch =>
    ((_url: string | URL | Request, init?: RequestInit) =>
        new Promise<Response>((resolve, reject) => {
            const signal = init!.signal as AbortSignal;
            const timer =
                delayMs === null
                    ? undefined
                    : setTimeout(() => {
                          const echo = Buffer.from(init!.body as Buffer);
                          echo[2] = (echo[2] ?? 0) | 0x80; // mark the echoed query as a response
                          resolve(new Response(echo, { status: 200, headers: { 'content-type': 'application/dns-message' } }));
                      }, delayMs);
            signal.addEventListener('abort', () => {
                if (timer !== undefined) clearTimeout(timer);
                reject(new Error('aborted'));
            });
        })) as typeof fetch;

describe('how long the stub waits for the gateway', () => {
    let dir: string;

    beforeEach(() => {
        dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wd-patience-'));
        vi.useFakeTimers();
        vi.spyOn(console, 'error').mockImplementation(() => {});
    });

    afterEach(() => {
        vi.useRealTimers();
        vi.restoreAllMocks();
        fs.rmSync(dir, { recursive: true, force: true });
    });

    const make = (fetchImpl: typeof fetch, extra: Partial<DnsStubConfig> = {}) =>
        new DnsStubServer(
            { loopbackPort: 0, gatewayUrl: GATEWAY, deviceToken: 'tok', fetchImpl, ...extra },
            new MockPlatformAdapter(),
            new LocalEventQueue({ filePath: path.join(dir, 'q.jsonl') })
        );

    it('waits for a gateway that answers after 3 seconds, as happens after an idle period, and stays online', async () => {
        const stub = make(fetchAnsweringAfter(3000));
        const pending = stub.handleQuery(query());
        await vi.advanceTimersByTimeAsync(3000);
        const response = await pending;
        expect(stub.getState()).toBe('ONLINE');
        expect(((response[2] ?? 0) & 0x80) !== 0).toBe(true);
    });

    it('still declares a gateway that never answers down, at exactly 6 seconds', async () => {
        const stub = make(fetchAnsweringAfter(null));
        const pending = stub.handleQuery(query());
        await vi.advanceTimersByTimeAsync(5999);
        expect(stub.getState()).toBe('ONLINE');
        await vi.advanceTimersByTimeAsync(1);
        expect(stub.getState()).toBe('FAIL_OPEN_ACTIVE');
        await vi.advanceTimersByTimeAsync(6000); // the fallback request also gives up
        const response = await pending;
        expect(response.length).toBeGreaterThanOrEqual(12);
    });

    it('lets an explicit timeout override the default', async () => {
        const stub = make(fetchAnsweringAfter(null), { gatewayTimeoutMs: 1000 });
        const pending = stub.handleQuery(query());
        await vi.advanceTimersByTimeAsync(999);
        expect(stub.getState()).toBe('ONLINE');
        await vi.advanceTimersByTimeAsync(1);
        expect(stub.getState()).toBe('FAIL_OPEN_ACTIVE');
        await vi.advanceTimersByTimeAsync(1000);
        await pending;
    });
});
