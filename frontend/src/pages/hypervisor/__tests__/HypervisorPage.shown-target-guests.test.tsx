// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Two clusters with the same guests: each menu, window and question of a guest acts on the cluster that was shown when it was opened. */
import { demoIds } from '@/demo/identity';
import { windowsKeepTheirTarget, type Press } from '@/test-utils/shownTarget';
import { HypervisorPage } from '../HypervisorPage';

const VM = 'Actions for dc-auth-01';
const CT = 'Actions for ct-grafana';
const several = { tick: /dc-auth-01/ };
const windows: Record<string, Press[][]> = {
  vms: [
    ['Actions for hq-print-01', 'Start'],
    [/^Open pending changes panel/, /^Apply /, 'Apply'],
    [/^Open pending changes panel/, /^Discard /, 'Discard'],
    [VM, 'Shutdown', 'Shutdown'],
    [VM, 'Reboot', 'Reboot'],
    [VM, 'Suspend', 'Suspend'],
    [VM, 'Create snapshot', 'Create snapshot'],
    [VM, 'Clone', 'Clone'],
    [VM, 'Resize disk', 'Resize'],
    [VM, 'Edit config', 'Start on boot', 'Save changes'],
    [VM, 'Back up now', /^(Start|Back ?up|Run)/],
    ['Actions for hq-print-01', 'Delete', 'Submit deletion'],
    ['dc-auth-01', 'Cloud-Init', 'Regenerate drive', 'Regenerate drive'],
    [{ tick: /hq-print-01/ }, 'Start', 'Start'],
    [several, 'Shutdown', 'Shutdown'],
    [several, 'Migrate', /^Migrate 1/],
    [several, 'Delete', 'Submit deletion'],
  ],
  containers: [
    ['Actions for ct-docs', 'Start'],
    [CT, 'Force stop', 'Force-stop'],
    [CT, 'Snapshots', /^Delete /, 'Delete snapshot'],
    [CT, 'Snapshots', /^Rollback: /, 'Rollback'],
    [CT, 'Migrate', 'Migrate'],
  ],
};

const answers = {
  [`post /hypervisor/controllers/${demoIds.proxmox}/bulk-action`]: [],
  [`post /hypervisor/controllers/${demoIds.proxmox}/bulk-migrate`]: [],
};
for (const [tab, presses] of Object.entries(windows)) {
  windowsKeepTheirTarget({ path: `/hypervisor/${tab}`, route: '/hypervisor/:tab', page: <HypervisorPage /> }, [demoIds.proxmox], presses, answers);
}
