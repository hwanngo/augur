import { describe, it, expect } from 'vitest';
import { dedupKey } from '../dedup';

describe('dedupKey', () => {
  it('sorts a copy of the hosts and joins them after the scenario id', () => {
    expect(dedupKey('SCEN-WIN-001', ['b', 'a'])).toBe('SCEN-WIN-001|a,b');
  });

  it('handles a single host', () => {
    expect(dedupKey('SCEN-LNX-001', ['only'])).toBe('SCEN-LNX-001|only');
  });

  it('handles empty hosts (trailing pipe, empty host list)', () => {
    expect(dedupKey('SCEN-MAC-001', [])).toBe('SCEN-MAC-001|');
  });

  it('does not mutate the input array', () => {
    const hosts = ['c', 'a', 'b'];
    dedupKey('SCEN-WIN-002', hosts);
    expect(hosts).toEqual(['c', 'a', 'b']);
  });
});
