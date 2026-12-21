import { describe, expect, it } from 'vitest';
import { idsServiceState } from '../idsServiceState';

describe('IDS service state', () => {
  it.each([
    [{ status: 'running' }, 'running'],
    [{ status: 'stopped' }, 'stopped'],
    [{ status: 'disabled' }, 'disabled'],
    [{ running: true }, 'running'],
    [{ running: false }, 'stopped'],
  ])('reads %j as %s', (status, state) => {
    expect(idsServiceState(status)).toBe(state);
  });

  it.each([undefined, null, {}, { status: 'unknown' }, { running: 'true' }, 'running'])(
    'says nothing for %j (a failed read is not "stopped")',
    (status) => {
      expect(idsServiceState(status)).toBeNull();
    },
  );
});
