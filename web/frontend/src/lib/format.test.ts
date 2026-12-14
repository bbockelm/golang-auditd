import { describe, expect, it } from 'vitest';
import { networkLabel } from './format';

describe('networkLabel', () => {
  it('names the AS numbers, the holder and its country', () => {
    expect(networkLabel('64496', 'Example Networks, Inc.', 'US')).toBe('AS64496 Example Networks, Inc. (US)');
    expect(networkLabel('64497,64498', 'Other GmbH')).toBe('AS64497, AS64498 Other GmbH');
    expect(networkLabel('64499')).toBe('AS64499');
  });
  it('is empty without AS numbers', () => {
    expect(networkLabel('', 'Org', 'US')).toBe('');
    expect(networkLabel(undefined)).toBe('');
  });
});
