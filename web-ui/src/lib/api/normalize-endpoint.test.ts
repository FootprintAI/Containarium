import { describe, it, expect, beforeEach } from 'vitest';
import {
  normalizeEndpoint,
  isLoopbackEndpoint,
  schemeDefaultHint,
  PLAINTEXT_OPT_IN_KEY,
} from './client';

describe('normalizeEndpoint secure default (#4051)', () => {
  beforeEach(() => localStorage.removeItem(PLAINTEXT_OPT_IN_KEY));

  it('uses https:// for a scheme-less non-loopback endpoint', () => {
    expect(normalizeEndpoint('203.0.113.7:8080')).toBe('https://203.0.113.7:8080');
    expect(normalizeEndpoint('localhost.example.com/')).toBe('https://localhost.example.com');
  });

  it('uses http:// when the operator opted out', () => {
    localStorage.setItem(PLAINTEXT_OPT_IN_KEY, '1');
    expect(normalizeEndpoint('203.0.113.7:8080')).toBe('http://203.0.113.7:8080');
  });

  it.each([
    ['localhost:8080', 'http://localhost:8080'],
    ['127.0.0.1:8080', 'http://127.0.0.1:8080'],
    ['[::1]:8080', 'http://[::1]:8080'],
    ['https://example.com', 'https://example.com'],
    ['http://203.0.113.7:8080', 'http://203.0.113.7:8080'],
  ])('maps %s to %s', (input, want) => {
    expect(normalizeEndpoint(input)).toBe(want);
  });

  it('names what to set only when https:// was chosen for the user', () => {
    const hint = schemeDefaultHint('203.0.113.7:8080');
    expect(hint).toContain('http://203.0.113.7:8080');
    expect(hint).toContain(PLAINTEXT_OPT_IN_KEY);
    expect(schemeDefaultHint('https://example.com')).toBe('');
    expect(schemeDefaultHint('localhost:8080')).toBe('');
  });

  it('isLoopbackEndpoint rejects lookalikes', () => {
    expect(isLoopbackEndpoint('localhost.example.com:80')).toBe(false);
    expect(isLoopbackEndpoint('localhost:80')).toBe(true);
  });
});
