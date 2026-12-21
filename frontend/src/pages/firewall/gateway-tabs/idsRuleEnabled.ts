/** An IDS rule's state as OPNsense reports it: "1"/"0" strings, so "0" is truthy
 * and a disabled rule used to read as on. Unknown shapes give undefined. */
export function idsRuleEnabled(value: unknown): boolean | undefined {
  if (value === true || value === 1 || value === '1') return true;
  if (value === false || value === 0 || value === '0') return false;
  return undefined;
}
