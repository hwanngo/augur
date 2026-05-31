import { describe, it, expect } from 'vitest';
import { formatCriteria, formatTemporal } from '../nextStep';

describe('formatCriteria', () => {
  it('renders a literal field', () => {
    expect(formatCriteria({ Node_Type: 'Process', ProcessName: 'rundll32.exe' }))
      .toContain('ProcessName = rundll32.exe');
  });
  it('renders an {in} operator as a list', () => {
    expect(formatCriteria({ Node_Type: 'Process', ProcessName: { in: ['a.exe', 'b.exe'] } }))
      .toContain('ProcessName in [a.exe, b.exe]');
  });
  it('renders regex / exists operators and skips Node_Type', () => {
    const out = formatCriteria({ Node_Type: 'File', Path: { regex: '\\\\Temp\\\\' }, IsSigned: { exists: false } });
    expect(out).not.toContain('Node_Type');
    expect(out).toContain('Path ~ ');
    expect(out).toContain('IsSigned');
  });
  it('returns empty string for undefined criteria', () => {
    expect(formatCriteria(undefined)).toBe('');
  });
});

describe('formatTemporal', () => {
  it('returns null for a null temporal', () => {
    expect(formatTemporal(null)).toBeNull();
  });
  it('renders window + same-host scope', () => {
    expect(formatTemporal({ previous_step: 1, link_scope: 'same_host',
      min_time_delta_seconds: 0, max_time_delta_seconds: 120 }))
      .toMatch(/within .*120s.*same host/i);
  });
});
