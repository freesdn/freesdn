// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * In read-only mode the reviewed Proxmox writes are disabled. Four dialogs said so ("Device writes are disabled in
 * read-only mode."); until 2026-12-08 the backup job, firewall, storage and task stop dialogs, the firewall panel and
 * the storage delete button only went grey. Every Hypervisor control that reads the read-only flag now says why.
 */
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import { useUIStore } from '@/stores';
import { renderWithProviders } from '@/test-utils';
import { FirewallPanel } from '../FirewallPanel';

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, hypervisorApi: { getClusterFirewallRules: vi.fn().mockResolvedValue({ data: [] }) } };
});

afterEach(() => useUIStore.setState({ readOnlyMode: false }));

it('the firewall panel says why its writes are disabled', async () => {
  useUIStore.setState({ readOnlyMode: true });
  renderWithProviders(<FirewallPanel controllerId="c1" />);
  expect(await screen.findByText('Device writes are disabled in read-only mode.')).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Review new rule' })).toBeDisabled();
});

it('every Hypervisor file that reads the read-only flag says why it disables', () => {
  const root = join(__dirname, '..', '..');
  const silent: string[] = [];
  const walk = (dir: string) => {
    for (const name of readdirSync(dir)) {
      const p = join(dir, name);
      if (statSync(p).isDirectory()) {
        if (name !== '__tests__') walk(p);
      } else if (name.endsWith('.tsx')) {
        const source = readFileSync(p, 'utf8');
        if (source.includes('s.readOnlyMode') && !source.includes("t('DeleteGuestDialog.readOnly')")) silent.push(p.slice(root.length));
      }
    }
  };
  walk(root);
  expect(silent).toEqual([]);
});
