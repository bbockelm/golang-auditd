import { describe, expect, it } from 'vitest';
import { decodeNames, networkLabel } from './format';

describe('decodeNames', () => {
  it('splits and unescapes', () => {
    expect(decodeNames('Other GmbH;Quux%3B Ltd;50%25 off')).toEqual(['Other GmbH', 'Quux; Ltd', '50% off']);
    expect(decodeNames(';x')).toEqual(['', 'x']);
    expect(decodeNames('%253B')).toEqual(['%3B']);
    expect(decodeNames('')).toEqual([]);
  });
});

describe('networkLabel', () => {
  it('names the AS numbers, the holder and its country', () => {
    expect(networkLabel('64496', ['Example Networks, Inc.'], ['US'])).toBe('AS64496 Example Networks, Inc. (US)');
    expect(networkLabel('64497,64498', ['Other GmbH', 'Quux; Ltd'], ['DE', 'FR'])).toBe(
      'AS64497 Other GmbH (DE), AS64498 Quux; Ltd (FR)',
    );
    expect(networkLabel('64497,64498', ['', 'Quux; Ltd'])).toBe('AS64497, AS64498 Quux; Ltd');
    expect(networkLabel('64499')).toBe('AS64499');
    expect(networkLabel('64497,64498', 'Other GmbH;Quux%3B Ltd', 'DE;FR')).toBe(
      'AS64497 Other GmbH (DE), AS64498 Quux; Ltd (FR)',
    );
  });
  it('is empty without AS numbers', () => {
    expect(networkLabel('', ['Org'], ['US'])).toBe('');
    expect(networkLabel(undefined)).toBe('');
  });
});
