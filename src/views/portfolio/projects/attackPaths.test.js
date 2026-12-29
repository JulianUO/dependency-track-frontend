import { describe, expect, it } from 'vitest';
import {
  attackTechniqueUrl,
  countBySeverity,
  filterChains,
} from './attackPaths';

const chains = [
  { combined_severity: 'CRITICAL' },
  { combined_severity: 'HIGH' },
  { combined_severity: 'CRITICAL' },
];

describe('attackPaths', () => {
  it('filters chains by severity', () => {
    expect(filterChains(chains, 'HIGH')).toEqual([chains[1]]);
    expect(filterChains(chains, null)).toEqual(chains);
  });

  it('counts chains per severity', () => {
    expect(countBySeverity(chains)).toEqual({
      CRITICAL: 2,
      HIGH: 1,
      MEDIUM: 0,
    });
  });

  it('links sub-techniques', () => {
    expect(attackTechniqueUrl('T1574.010')).toBe(
      'https://attack.mitre.org/techniques/T1574/010/',
    );
  });
});
