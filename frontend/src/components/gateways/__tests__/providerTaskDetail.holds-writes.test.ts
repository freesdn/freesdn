// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A node power change, and a certificate change on a node FreeSDN does not connect to, always end unverified, and
 * until the row is marked resolved every later write to that Proxmox controller is refused (409, main agent's lab
 * runs 2026-12-08). Until then neither the Pending Changes text nor the node power review said so, and the
 * certificate case fell back to the generic "activation is not fully verified" text.
 */
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { expect, it } from 'vitest';
import { providerTaskDetail } from '../providerTaskDetail';

const load = (lng: string, ns: string) => JSON.parse(readFileSync(resolve(process.cwd(), `public/locales/${lng}/${ns}.json`), 'utf8'));
const at = (tree: unknown, key: string): unknown =>
  key.split('.').reduce<unknown>((node, part) => (node as Record<string, unknown> | undefined)?.[part], tree);

it('both manual-verification outcomes say later writes are refused until resolved, in every language', () => {
  const cert = providerTaskDetail('certificate_endpoint_requires_manual_verification');
  expect(cert).toEqual({ key: 'PendingChangesDrawer.provider.certificateManual', tone: 'warning' });
  const power = providerTaskDetail('node_power_requires_manual_verification');
  for (const lng of ['en', 'es', 'zh']) {
    const common = load(lng, 'common');
    const hold = { en: 'refuses further changes to this Proxmox controller', es: 'rechaza más cambios en este controlador Proxmox', zh: '拒绝对此 Proxmox 控制器的更多更改' }[lng]!;
    expect(at(common, cert.key)).toContain(hold);
    expect(at(common, power.key)).toContain(hold);
    expect(at(load(lng, 'hypervisor'), 'ClusterOperationDialog.manual')).toContain(hold);
  }
});
