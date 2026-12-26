// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * "Distribute to limbs" answers 200 when some limb devices refused: limbs that took the VLANs keep them. The page
 * said "Distribution complete" whatever the reply counted (verify row 47). It now reads the reply: complete,
 * partial (some took them) or failed (none did), with the reasons, and a retry of just the failed limbs when the
 * reply names them (failed_devices, sent back as device_ids).
 */
import { useEffect } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { ToastProvider } from '@/components/ui/toast';
import { useToast } from '@/hooks/use-toast';
import { readBrainImport, readLimbDistribution } from '../limbDistribution';

describe('readLimbDistribution', () => {
  it('is complete when nothing failed', () => {
    expect(readLimbDistribution({ data: { distributed: 3, skipped: 1, failed: 0, details: [], errors: [] } }))
      .toMatchObject({ kind: 'complete', distributed: 3, failed: 0 });
  });

  it('is partial when some limbs took the VLANs and others failed, with the reasons', () => {
    expect(readLimbDistribution({
      data: { distributed: 2, skipped: 0, failed: 1, details: [], errors: ['sw-idf3: VLAN 40 refused (port profile in use)'] },
    })).toEqual({
      kind: 'partial', distributed: 2, failed: 1, unresolved: 0,
      errors: ['sw-idf3: VLAN 40 refused (port profile in use)'], failedDevices: null,
    });
  });

  it('takes the reason of each refusal from the details, once, and counts the writes that were never sent', () => {
    const outcome = readLimbDistribution({
      distributed: 0, skipped: 3, failed: 0, partial_failure: true, failed_devices: ['a', 'b'],
      errors: ['A limb refused the preflight, so no VLAN was created'],
      details: [
        { device_id: 'a', vlan_id: 10, action: 'not_applied', error: 'the controller did not answer (ConnectTimeout)' },
        { device_id: 'a', vlan_id: 20, action: 'not_applied', error: 'the controller did not answer (ConnectTimeout)' },
        { device_id: 'b', vlan_id: 10, action: 'not_applied', error: 'not applied: the preflight of another device refused (a:10: ...)' },
      ],
    });
    expect(outcome).toMatchObject({
      kind: 'failed', failed: 3,
      errors: ['A limb refused the preflight, so no VLAN was created', 'the controller did not answer (ConnectTimeout)'],
    });
  });

  it('is failed when no limb took them', () => {
    expect(readLimbDistribution({ data: { distributed: 0, failed: 2, errors: ['a', 'b'] } }).kind).toBe('failed');
  });

  it('names the failed limbs for a retry once the reply carries them', () => {
    const outcome = readLimbDistribution({
      data: { distributed: 1, failed: 1, errors: ['x'], partial_failure: true, failed_devices: ['dev-sw-2'] },
    });
    expect(outcome.kind).toBe('partial');
    expect(outcome.failedDevices).toEqual(['dev-sw-2']);
  });

  it('counts a write whose answer was lost as unresolved, not failed, and never retries it (row 47)', () => {
    const outcome = readLimbDistribution({
      data: {
        distributed: 1, skipped: 0, failed: 2, partial_failure: true, failed_devices: ['dev-sw-2'],
        errors: ['1 limb(s) may have the VLAN: check them and discard their pending changes before retrying them'],
        details: [
          { device_id: 'dev-sw-1', vlan_id: 40, action: 'created' },
          { device_id: 'dev-sw-2', vlan_id: 40, action: 'failed', error: 'refused' },
          { device_id: 'dev-sw-3', vlan_id: 40, action: 'failed', error: 'outcome unknown: read timed out' },
        ],
      },
    });
    expect(outcome).toMatchObject({ kind: 'partial', distributed: 1, failed: 1, unresolved: 1, failedDevices: ['dev-sw-2'] });
  });

  it('keeps a refused write failed when the same limb also has a lost answer (review 2026-12-19)', () => {
    // The backend drops a limb from failed_devices once any of its writes is unresolved.
    const outcome = readLimbDistribution({
      data: {
        distributed: 0, skipped: 0, failed: 2, partial_failure: true, failed_devices: [],
        errors: ['1 limb(s) may have the VLAN: check them and discard their pending changes before retrying them'],
        details: [
          { device_id: 'dev-sw-2', vlan_id: 10, action: 'failed', error: 'refused' },
          { device_id: 'dev-sw-2', vlan_id: 20, action: 'failed', error: 'outcome unknown: read timed out; check the device' },
        ],
      },
    });
    expect(outcome).toMatchObject({ kind: 'partial', failed: 1, unresolved: 1 });
  });

  it('falls back to the limb list for a failed write without error text', () => {
    const outcome = readLimbDistribution({
      distributed: 0, failed: 2, partial_failure: true, failed_devices: ['dev-sw-2'], errors: [],
      details: [
        { device_id: 'dev-sw-2', action: 'failed' },
        { device_id: 'dev-sw-3', action: 'failed' },
      ],
    });
    expect(outcome).toMatchObject({ failed: 1, unresolved: 1 });
  });

  it('does not say none took when the only writes are unresolved', () => {
    const outcome = readLimbDistribution({
      distributed: 0, failed: 1, partial_failure: true, failed_devices: [], errors: ['x'],
      details: [{ device_id: 'dev-sw-3', action: 'failed', error: 'outcome unknown' }],
    });
    expect(outcome).toMatchObject({ kind: 'partial', failed: 0, unresolved: 1, failedDevices: null });
  });

  it('says none took when every limb was skipped (read-only refusal)', () => {
    const outcome = readLimbDistribution({
      distributed: 0, skipped: 2, failed: 0, partial_failure: true, failed_devices: ['a', 'b'], errors: ['read-only'],
      details: [{ device_id: 'a', action: 'not_applied' }, { device_id: 'b', action: 'not_applied' }],
    });
    expect(outcome).toMatchObject({ kind: 'failed', unresolved: 0, failedDevices: ['a', 'b'] });
  });

  it('treats partial_failure alone as incomplete', () => {
    expect(readLimbDistribution({ distributed: 2, failed: 0, errors: [], partial_failure: true }).kind).toBe('partial');
  });

  it('is not complete when the reply only carries errors (nothing was sent)', () => {
    expect(readLimbDistribution({ distributed: 0, skipped: 0, failed: 0, errors: ['No limb devices assigned'], failed_devices: [] }).kind)
      .toBe('nothingSent');
  });

  it('is partial when errors stand beside writes that landed', () => {
    expect(readLimbDistribution({ distributed: 2, failed: 0, errors: ['x'], failed_devices: [] }).kind).toBe('partial');
  });
});

describe('readBrainImport', () => {
  it('tells an import that did nothing, one that did part and one that did it all apart', () => {
    expect(readBrainImport({ data: { created: 0, updated: 0, unchanged: 0, errors: ['No brain device assigned to this site'] } }).kind).toBe('failed');
    expect(readBrainImport({ data: { created: 1, updated: 0, unchanged: 0, errors: ['x'] } }).kind).toBe('partial');
    expect(readBrainImport({ data: { created: 1, updated: 2, unchanged: 3, errors: [] } }))
      .toEqual({ kind: 'complete', created: 1, updated: 2, unchanged: 3, errors: [], notOnBrain: [] });
  });

  it('names the VLANs of the site that the brain does not have', () => {
    const orphaned = [
      { canonical_vlan_uuid: 'v-40', vlan_id: 40, name: 'Guests', subnet: null, reason: 'exists in canonical state but not on brain' },
      { canonical_vlan_uuid: 'v-50', vlan_id: 50, name: 'VLAN 50', subnet: '10.0.50.0/24', reason: 'exists in canonical state but not on brain' },
      { name: 'no number' },
    ];
    expect(readBrainImport({ data: { created: 0, updated: 0, unchanged: 1, errors: [], orphaned } }).notOnBrain).toEqual(['40 (Guests)', '50']);
  });
});

function Fire({ onRetry }: { onRetry: () => void }) {
  const { toast } = useToast();
  useEffect(() => {
    toast({ title: 'Distribution incomplete', variant: 'destructive', action: { label: 'Retry failed devices', onClick: onRetry } });
  }, [toast, onRetry]);
  return null;
}

describe('useToast', () => {
  it('passes an action through to the toast', async () => {
    const onRetry = vi.fn();
    render(<ToastProvider><Fire onRetry={onRetry} /></ToastProvider>);
    await userEvent.setup().click(await screen.findByRole('button', { name: 'Retry failed devices' }));
    expect(onRetry).toHaveBeenCalledTimes(1);
  });
});
