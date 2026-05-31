/**
 * Reconstruct an alert's `dedup_key` from a Dashboard detection's
 * `scenario_id` + `affected_hosts`, mirroring the Python evaluator's
 * `f"{scenario_id}|{','.join(sorted(hosts))}"` exactly.
 *
 * Sorts a COPY of `hosts` (never mutates the caller's array). JS default
 * string sort matches Python's `sorted()` for the ASCII/lowercase hostnames
 * used in the topology + fixtures.
 */
export function dedupKey(scenarioId: string, hosts: string[]): string {
  return `${scenarioId}|${[...hosts].sort().join(',')}`;
}
