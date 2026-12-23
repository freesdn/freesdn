// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The Users page offers a role only when it is below the caller's own, by its own copy of the server's role levels.
 * A copy that drifts would offer a role the server refuses, or hide one it allows. Read from the backend source; the
 * published frontend alone has no backend folder beside it.
 */
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { expect, it } from 'vitest';
import { ASSIGNABLE_ROLES, ROLE_LEVELS } from '../roleLevels';

const DEPENDENCIES = resolve(process.cwd(), '../backend/app/core/dependencies.py');
const absent = !existsSync(DEPENDENCIES);

it.skipIf(absent)(
  `role levels equal ROLE_HIERARCHY${absent ? ' (skipped: ../backend/app/core/dependencies.py is not in this checkout)' : ''}`,
  () => {
    const source = readFileSync(DEPENDENCIES, 'utf8');
    const block = /^ROLE_HIERARCHY = \{\r?\n([\s\S]*?)^\}/m.exec(source);
    expect(block, 'ROLE_HIERARCHY in dependencies.py').not.toBeNull();
    const server = Object.fromEntries([...block![1].matchAll(/^\s*"(\w+)": (\d+),/gm)].map((m) => [m[1], Number(m[2])]));
    expect(Object.keys(server).length).toBeGreaterThan(4);
    expect(ROLE_LEVELS).toEqual(server);
  },
);

it('the offered roles go down from org admin, never include super admin, and end with viewer', () => {
  expect(ASSIGNABLE_ROLES).toEqual(['org_admin', 'site_admin', 'operator', 'viewer']);
});
