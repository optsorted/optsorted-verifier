import { describe, expect, it } from 'vitest';
import { jcs } from './jcs.js';
import { expected, inputs } from './jcs.vectors.js';

describe('jcs', () => {
  it('produces the RFC 8785 canonical text for every vector', () => {
    expect(inputs.map((v) => jcs(v))).toEqual(expected);
  });

  it('refuses what JSON cannot carry', () => {
    for (const bad of [Number.NaN, Infinity, '\ud800', undefined, [undefined], 1n, new Date()]) {
      expect(() => jcs(bad)).toThrow();
    }
  });
});
