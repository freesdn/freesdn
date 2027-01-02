// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Since 5849b2be3 (project decision [6]) a Proxmox node reboot or shutdown is watched from the cluster for up to 15
 * minutes. Its new detail codes fell back to the generic "review the task on Proxmox" warning. Each now has its own
 * text: a waiting row says it cannot be discarded while FreeSDN checks, a verified one says what it does not prove,
 * and the cases nobody can watch keep the "refuses further writes" hold.
 */
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { expect, it } from 'vitest';
import { providerTaskDetail } from '../providerTaskDetail';

const load = (lng: string, ns: string) => JSON.parse(readFileSync(resolve(process.cwd(), `public/locales/${lng}/${ns}.json`), 'utf8'));
const at = (tree: unknown, key: string): unknown =>
  key.split('.').reduce<unknown>((node, part) => (node as Record<string, unknown> | undefined)?.[part], tree);

const WAITING = ['node_power_awaiting_readback', 'node_reboot_not_observed_yet', 'node_reboot_awaiting_return', 'node_shutdown_awaiting_report'];
const VERIFIED = ['node_back_with_new_boot_time', 'node_reported_offline_by_cluster'];
const MANUAL = ['single_node_shutdown_requires_manual_verification', 'connected_node_shutdown_requires_manual_verification'];

it('every node power code has its own text and tone, in every language', () => {
  const keys = new Set<string>();
  for (const [codes, tone] of [[WAITING, 'waiting'], [VERIFIED, 'verified'], [MANUAL, 'warning']] as const) {
    for (const code of codes) {
      const d = providerTaskDetail(code);
      expect(d.tone, code).toBe(tone);
      expect(d.key, code).not.toBe('PendingChangesDrawer.provider.verify');
      keys.add(d.key);
      for (const lng of ['en', 'es', 'zh']) expect(typeof at(load(lng, 'common'), d.key), `${lng} ${code}`).toBe('string');
    }
  }
  expect(keys.size).toBe(WAITING.length + VERIFIED.length + MANUAL.length);
});

it('a waiting row says it cannot be discarded; a shutdown nobody can watch holds later writes', () => {
  const discard = { en: 'cannot be discarded', es: 'no se puede descartar', zh: '无法放弃' };
  const hold = { en: 'refuses further changes to this Proxmox controller', es: 'rechaza más cambios en este controlador Proxmox', zh: '拒绝对此 Proxmox 控制器的更多更改' };
  for (const lng of ['en', 'es', 'zh'] as const) {
    const common = load(lng, 'common');
    for (const code of WAITING) expect(at(common, providerTaskDetail(code).key), `${lng} ${code}`).toContain(discard[lng]);
    for (const code of MANUAL) expect(at(common, providerTaskDetail(code).key), `${lng} ${code}`).toContain(hold[lng]);
  }
  expect(at(load('en', 'common'), providerTaskDetail('node_reported_offline_by_cluster').key)).toMatch(/does not prove/);
});
