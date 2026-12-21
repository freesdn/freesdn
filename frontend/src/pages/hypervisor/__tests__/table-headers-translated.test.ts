// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A table header written as a literal reads the same in every language. Until 2026-12-08 the Proxmox backup jobs
 * table said "VMs" in Spanish and Chinese too. On the priority pages a literal header may only be an acronym
 * (ID, VMID, MAC, …) or "#", which is the same in every language; anything else goes through i18n.
 */
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { expect, it } from 'vitest';

it('a literal table header on a priority page is an acronym', () => {
  const root = join(__dirname, '..', '..', '..');
  const hits: string[] = [];
  const walk = (dir: string) => {
    for (const name of readdirSync(dir)) {
      const p = join(dir, name);
      if (statSync(p).isDirectory()) {
        if (name !== '__tests__' && name !== 'demo') walk(p);
      } else if (name.endsWith('.tsx')) {
        for (const m of readFileSync(p, 'utf8').matchAll(/<TableHead\b[^>]*>\s*([^<{]*?)\s*<\/TableHead>/g)) {
          if (m[1] && !/^([A-Z0-9]+|#)$/.test(m[1])) hits.push(`${p.slice(root.length)}: ${m[1]}`);
        }
      }
    }
  };
  for (const dir of ['pages/firewall', 'pages/voip', 'pages/cameras', 'pages/storage', 'pages/hypervisor', 'components/cameras', 'components/gateways']) {
    walk(join(root, dir));
  }
  expect(hits).toEqual([]);
});
