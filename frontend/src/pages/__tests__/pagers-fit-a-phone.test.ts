// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * On a phone 360 px wide the pager of the log list stood on one row: "Page 1 of 2" took three lines between its
 * buttons. A pager with a count, a page and two buttons wraps as a row, and its page stays on one line.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { expect, it } from 'vitest';

const PAGERS: [string, string][] = [
  ['logs/LogsPage.tsx', 'LogsPage.allLogs.pagination.pageOf'],
  ['enterprise/health/components/DeviceHealthTable.tsx', 'DeviceHealthTable.pagination.pageOf'],
  ['security/SecurityPage.tsx', 'DataTable.pagination.pageOf'],
];

it.each(PAGERS)('%s', (file, key) => {
  const source = readFileSync(join(__dirname, '..', file), 'utf8');
  const before = source.slice(0, source.indexOf(`t('${key}'`));
  expect(before.slice(before.lastIndexOf('<span'))).toContain('whitespace-nowrap');
  expect(before.slice(before.lastIndexOf('justify-between') - 60)).toContain('flex-wrap');
});
