// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { expect, it } from 'vitest';
import i18n from '@/lib/i18n';
import { taskText } from '../taskText';

const task = (type: string, id: string) => ({ type, upid: `UPID:pve1:0004A311:0F3D7A55:6860B412:${type}:${id}:demo@pve:` });

it.each([
  ['qmstart', '160', 'Start · VM 160'],
  ['qmigrate', '170', 'Migrate · VM 170'],
  ['vzshutdown', '101', 'Shut down · CT 101'],
  ['vzdump', '110', 'Backup · 110'],
  ['vzdump', '', 'Backup'],
  ['aptupdate', '', 'Update package list'],
  ['srvrestart', 'pveproxy', 'Restart service · pveproxy'],
  // Without a text: Proxmox's own word, and what it was for.
  ['cephcreateosd', 'osd.17', 'cephcreateosd · osd.17'],
  ['qmnewthing', '9', 'qmnewthing · VM 9'],
])('%s of %s reads "%s"', (type, id, text) => {
  expect(taskText(i18n.getFixedT('en', 'hypervisor'), task(type, id))).toBe(text);
});
