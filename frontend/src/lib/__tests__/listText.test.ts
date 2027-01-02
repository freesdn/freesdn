// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { expect, it } from 'vitest';
import { mailAddresses, splitList, splitMails } from '../listText';

it.each([
  ['commas', '192.0.2.1, 192.0.2.2', ['192.0.2.1', '192.0.2.2']],
  ['a table with semicolons', '192.0.2.1;192.0.2.2;\r\n198.51.100.0/24;;\r\n', ['192.0.2.1', '192.0.2.2', '198.51.100.0/24']],
  ['a column with tabs and quotes', '\ufeff"192.0.2.1"\t"192.0.2.2"\n', ['192.0.2.1', '192.0.2.2']],
  ['blanks', ' 192.0.2.1  192.0.2.2 ', ['192.0.2.1', '192.0.2.2']],
  ['a range with blanks', '192.0.2.10 - 192.0.2.20, 192.0.2.30 – 40', ['192.0.2.10-192.0.2.20', '192.0.2.30-40']],
  ['a range', '192.0.2.10-20', ['192.0.2.10-20']],
  ['Chinese signs', '192.0.2.1，192.0.2.2；192.0.2.3、192.0.2.4', ['192.0.2.1', '192.0.2.2', '192.0.2.3', '192.0.2.4']],
  ['mails', 'a@example.test; b-1@example.test', ['a@example.test', 'b-1@example.test']],
  ['IPv6 and names', '2001:db8::1 host-1.example.test', ['2001:db8::1', 'host-1.example.test']],
  ['nothing', ' ,; \n', []],
  // Two entries were the address 10.0.0.0 alone and one that is no address, and the list let neither the network in nor said so.
  ['a network with its mask', '10.0.0.0 255.255.255.0, 192.0.2.7\n198.51.100.0\t255.255.255.128', ['10.0.0.0/24', '192.0.2.7', '198.51.100.0/25']],
  ['a network with a mask the other way round', '10.0.0.0 0.0.0.255', ['10.0.0.0/24']],
  ['a mask that is none goes to the server in one piece, which refuses it', '10.0.0.0 255.0.255.0', ['10.0.0.0/255.0.255.0']],
  ['never the whole internet', '192.0.2.1 0.0.0.0', ['192.0.2.1', '0.0.0.0']],
])('%s', (_name, text, entries) => { expect(splitList(text)).toEqual(entries); });

it.each([
  ['a name in front', 'Max Muster <max@example.test>, ops@example.test', ['Max Muster <max@example.test>', 'ops@example.test']],
  ['a name with a comma', '"Muster, Max" <max@example.test>; ops@example.test', ['"Muster, Max" <max@example.test>', 'ops@example.test']],
  ['a name behind a plain one', 'ops@example.test 王伟 <wei@example.test>', ['ops@example.test', '王伟 <wei@example.test>']],
  ['a cell in quotes', '"Max Muster <max@example.test>"\n"ops@example.test"', ['Max Muster <max@example.test>', 'ops@example.test']],
  ['plain ones', ' a@example.test b@example.test;\r\nc@example.test，d@example.test', ['a@example.test', 'b@example.test', 'c@example.test', 'd@example.test']],
  ['nothing', ' ,; \n', []],
])('recipients: %s', (_name, text, entries) => {
  expect(splitMails(text)).toEqual(entries);
  // Opened and saved again without a change.
  expect(splitMails(entries.join(', '))).toEqual(entries);
});

it('the addresses alone, for a place that takes no names', () => {
  expect(mailAddresses('"Muster, Max" <max@example.test>, ops@example.test')).toEqual(['max@example.test', 'ops@example.test']);
});

it('every box for recipients keeps the names', () => {
  const src = join(__dirname, '..', '..');
  const wrong = (readdirSync(src, { recursive: true }) as string[]).filter((name) => /\.tsx?$/.test(name) && !/__tests__/.test(name))
    .filter((name) => /splitList\([^)]*(mail|recipient)/i.test(readFileSync(join(src, name), 'utf8')));
  expect(wrong).toEqual([]);
});

// Eight boxes had a splitter each, and each missed another of these: the semicolon, the tab or the blank.
it('is the one reader of the boxes for addresses and mails', () => {
  const src = join(__dirname, '..', '..');
  const own = (readdirSync(src, { recursive: true }) as string[]).map((name) => name.split('\\').join('/'))
    .filter((name) => /\.tsx?$/.test(name) && !/__tests__|^demo\//.test(name))
    .filter((name) => /\.split\(\/\[[^\]]*[,;]/.test(readFileSync(join(src, name), 'utf8')));
  // `netInput` checks one box as its page sends it, and the helper reads the tags of a virtual machine.
  expect(own.sort()).toEqual(['lib/listText.ts', 'lib/netInput.ts', 'pages/hypervisor/components/helpers.ts']);
});
