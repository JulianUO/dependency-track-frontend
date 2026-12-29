export const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM'];

export function filterChains(chains, severity) {
  return severity
    ? chains.filter((chain) => chain.combined_severity === severity)
    : chains;
}

export function countBySeverity(chains) {
  return Object.fromEntries(
    SEVERITIES.map((severity) => [
      severity,
      filterChains(chains, severity).length,
    ]),
  );
}

// T1574.010 lives at /techniques/T1574/010/.
export function attackTechniqueUrl(id) {
  return `https://attack.mitre.org/techniques/${id.replace('.', '/')}/`;
}

export function capecUrl(id) {
  return `https://capec.mitre.org/data/definitions/${id}.html`;
}
