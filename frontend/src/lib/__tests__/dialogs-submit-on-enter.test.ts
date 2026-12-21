// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

/**
 * A dialog with text fields submits on Enter when its fields and footer sit in a form whose primary button is
 * `type="submit"` (see the VoIP, gateway or MikroTik dialogs: `<form className="contents" noValidate ...>`).
 * The dialogs below are left without one on purpose: destructive confirms (Enter must not act), review-then-submit
 * steps, results views and one-button notices. A new dialog with text fields needs a form, or a reason here.
 */
const SRC = resolve(process.cwd(), 'src');
const ALLOWED: Record<string, number> = {
  'components/agent/RunScanDialog.tsx': 1,
  'components/layout/TopBar.tsx': 2,
  'components/ui/destructive-confirm-dialog.tsx': 1,
  'pages/agents/AgentsPage.tsx': 1,
  'pages/alerts/AlertsPage.tsx': 1,
  'pages/backups/BackupsPage.tsx': 1,
  'pages/backups/VaultExportDialog.tsx': 1,
  'pages/enterprise/bulk-ops/BulkOperationsPage.tsx': 1,
  'pages/firewall/mikrotik-tabs/MikroTikBackupTab.tsx': 1,
  'pages/firewall/mikrotik-tabs/MikroTikFirmwareTab.tsx': 1,
  'pages/firmware/FirmwarePage.tsx': 1,
  'pages/hypervisor/HypervisorPage.tsx': 4,
  'pages/hypervisor/components/PBSTab.tsx': 1,
  'pages/hypervisor/components/dialogs/BackupJobDialog.tsx': 1,
  'pages/hypervisor/components/dialogs/CertificateOperationDialog.tsx': 1,
  'pages/hypervisor/components/dialogs/ClusterOperationDialog.tsx': 1,
  'pages/hypervisor/components/dialogs/CreateGuestDialog.tsx': 1,
  'pages/hypervisor/components/dialogs/DeleteGuestDialog.tsx': 1,
  'pages/hypervisor/components/dialogs/FirewallOperationDialog.tsx': 1,
  'pages/hypervisor/components/dialogs/StorageOperationDialog.tsx': 1,
  'pages/hypervisor/components/dialogs/TaskStopDialog.tsx': 1,
  'pages/integrations/IntegrationsPage.tsx': 1,
  'pages/settings/APIKeysTab.tsx': 1,
  'pages/settings/OAuth2AppsTab.tsx': 1,
  'pages/voip/PhonesListPage.tsx': 1,
};

function files(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) return ['__tests__', 'demo', 'generated'].includes(name) ? [] : files(p);
    return /\.tsx$/.test(name) && !/\.test\.|\.stories\./.test(name) ? [p] : [];
  });
}

const TEXT_INPUT = /<(?:Input|input)\b(?![^>]*type="(?:checkbox|radio|file|hidden)")/;

describe('Enter submits dialogs', () => {
  it('no new dialog with text fields lacks a form', () => {
    const found: Record<string, number> = {};
    for (const p of files(SRC)) {
      const text = readFileSync(p, 'utf-8');
      const rel = p.slice(SRC.length + 1).replace(/\\/g, '/');
      let from = 0;
      for (;;) {
        const start = text.indexOf('<DialogContent', from);
        if (start < 0) break;
        const end = text.indexOf('</DialogContent>', start);
        if (end < 0) break;
        from = end;
        const body = text.slice(start + 1, end);
        if (body.includes('<DialogContent') || !TEXT_INPUT.test(body)) continue;
        if (/<form|<Form|onKeyDown|FormDialog/.test(body)) continue;
        found[rel] = (found[rel] ?? 0) + 1;
      }
    }
    const over = Object.entries(found).filter(([f, n]) => n > (ALLOWED[f] ?? 0)).map(([f, n]) => `${f}: ${n}`);
    expect(over).toEqual([]);
  });
});
