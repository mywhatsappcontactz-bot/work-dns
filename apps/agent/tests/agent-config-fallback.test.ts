import { describe, it, expect } from 'vitest';
import { isIP } from 'node:net';
import { loadAgentConfig } from '../src/config.js';

const base = { AGENT_GATEWAY_URL: 'https://gw.example.com/dns-query', AGENT_DEVICE_TOKEN_FILE: '/tmp/token' };

describe('the fallback resolver must be an IP address', () => {
    it('defaults to an https IP-based resolver', () => {
        const url = new URL(loadAgentConfig(base).fallbackDohUrl);
        expect(url.protocol).toBe('https:');
        expect(isIP(url.hostname.replace(/^\[|\]$/g, ''))).not.toBe(0);
    });

    it('accepts IPv4 and IPv6 literals', () => {
        expect(loadAgentConfig({ ...base, AGENT_FALLBACK_DOH: 'https://9.9.9.9/dns-query' }).fallbackDohUrl).toBe('https://9.9.9.9/dns-query');
        const v6 = 'https://[2606:4700:4700::1111]/dns-query';
        expect(loadAgentConfig({ ...base, AGENT_FALLBACK_DOH: v6 }).fallbackDohUrl).toBe(v6);
    });

    it('rejects a host name and explains why', () => {
        expect(() => loadAgentConfig({ ...base, AGENT_FALLBACK_DOH: 'https://cloudflare-dns.com/dns-query' })).toThrow(
            /AGENT_FALLBACK_DOH must use an IP address/
        );
    });

    it('still rejects plain http, with a single message', () => {
        let message = '';
        try {
            loadAgentConfig({ ...base, AGENT_FALLBACK_DOH: 'http://1.0.0.1/dns-query' });
        } catch (err) {
            message = (err as Error).message;
        }
        expect(message).toMatch(/AGENT_FALLBACK_DOH must use https/);
        expect(message).not.toMatch(/IP address/);
    });

    it('rejects a value that is not a URL', () => {
        expect(() => loadAgentConfig({ ...base, AGENT_FALLBACK_DOH: 'not a url' })).toThrow(/AGENT_FALLBACK_DOH is not a valid URL/);
    });
});
