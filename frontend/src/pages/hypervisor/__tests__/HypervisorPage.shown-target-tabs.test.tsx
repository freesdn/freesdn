// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Two clusters with the same nodes and stores: each window of the other tabs acts on the cluster that was shown when it was opened. */
import { demoIds } from '@/demo/identity';
import { windowsKeepTheirTarget, type Press } from '@/test-utils/shownTarget';
import { HypervisorPage } from '../HypervisorPage';

const windows: Record<string, Press[][]> = {
  nodes: [
    ['Actions for pve-node-01', /^Reboot/, 'Submit reviewed operation'],
    ['Actions for pve-node-01', /^Shut ?down/, 'Submit reviewed operation'],
  ],
  tasks: [
    [/^Stop: /, 'Review running task'],
  ],
  backup: [
    ['Create job', 'Review backup schedule'],
    ['Edit backup-lab-monthly', 'Review backup schedule'],
    ['Delete backup-lab-monthly', 'Review backup schedule'],
  ],
  firewall: [
    ['Review firewall enable', 'Review firewall change'],
  ],
  ha: [
    ['Add resource', 'Review impact', 'Submit reviewed operation'],
    ['Add group', 'Review impact', 'Submit reviewed operation'],
  ],
  pbs: [
    ['Prune backups', 'Prune now'],
  ],
  certificates: [
    ['Renew: pveproxy-ssl.pem, pve-node-01', 'Validate and review'],
  ],
  templates: [
    ['Deploy: tmpl-ubuntu2404-cloud', 'Deploy'],
  ],
};

const answers = {
  [`post /hypervisor/controllers/${demoIds.proxmox}/backup/jobs/review`]: { expected_digest: '', snapshot: { action: 'create', job_id: '', desired: null } },
};
for (const [tab, presses] of Object.entries(windows)) {
  windowsKeepTheirTarget({ path: `/hypervisor/${tab}`, route: '/hypervisor/:tab', page: <HypervisorPage /> }, [demoIds.proxmox], presses, answers);
}
