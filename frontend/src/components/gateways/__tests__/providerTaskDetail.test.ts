// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A Proxmox provider task's outcome code says what it means. Until 2026-12-08 only seven codes had their own text;
 * every other one, among them a verified upload, a verified volume deletion and a finished task stop, read "Review
 * the task on Proxmox ... may have made partial changes" in warning colour. A code the UI does not know must still
 * read as that warning.
 */
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { providerTaskDetail } from '../providerTaskDetail';

const en = JSON.parse(readFileSync(resolve(process.cwd(), 'public/locales/en/common.json'), 'utf8'));
const text = (key: string) => key.split('.').reduce((node, part) => node?.[part], en);

describe('providerTaskDetail', () => {
  it.each([
    ['storage_upload_inventory_verified', 'verified'],
    ['storage_volume_absence_verified', 'verified'],
    ['task_no_longer_running_effects_unverified', 'verified'],
    ['backup_job_configuration_verified', 'verified'],
    ['guest_creation_verified', 'verified'],
    ['firewall_configuration_verified_effective_policy_unverified', 'verified'],
    ['task_stop_requested_worker_still_running', 'waiting'],
    ['ha_configuration_awaiting_readback', 'waiting'],
    ['configuration_pending_restart', 'waiting'],
    ['node_power_requires_manual_verification', 'warning'],
    ['storage_verified_with_warnings', 'warning'],
    ['certificate_not_verified', 'warning'],
    ['backup_job_configuration_not_verified', 'warning'],
    ['a_code_from_a_newer_backend', 'warning'],
  ])('%s reads as %s, with its own text', (code, tone) => {
    const detail = providerTaskDetail(code);
    expect(detail.tone).toBe(tone);
    expect(typeof text(detail.key)).toBe('string');
  });

  it('an unknown code keeps the cautious text', () => {
    expect(providerTaskDetail('a_code_from_a_newer_backend').key).toBe('PendingChangesDrawer.provider.verify');
  });

  it('a verified outcome still says what it does not prove', () => {
    expect(text(providerTaskDetail('task_no_longer_running_effects_unverified').key)).toMatch(/not verified/);
    expect(text(providerTaskDetail('storage_volume_absence_verified').key)).toMatch(/does not certify/);
  });
});
