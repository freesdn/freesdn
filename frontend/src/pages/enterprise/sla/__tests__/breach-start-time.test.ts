// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * At 1440 wide, beside the open menu, the pinned button column covered the end of the column before it: the start of
 * an SLA breach ("11:52:13", with "PM" on a fourth line) and the number of users of a role ("1" for 14). Both tables fit now.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

const page = (path: string) => readFileSync(join(__dirname, '..', '..', '..', path), 'utf8');

describe('the column beside the pinned buttons', () => {
  it('shows the start of an SLA breach as a date and a time, each whole', () => {
    expect(page('enterprise/sla/SLAPage.tsx')).toMatch(/cell: \(row\) => <DateTimeText value=\{new Date\(row\.started_at\)\}/);
  });

  it('leaves room for the users of a role: the wide description waits for a wide screen', () => {
    expect(page('roles/RolesPage.tsx')).toContain('max-w-sm 2xl:max-w-md');
  });
});
