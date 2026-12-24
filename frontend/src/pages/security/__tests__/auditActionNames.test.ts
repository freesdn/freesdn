// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The audit log's "Create", "Update" and "Delete" filters, and the export with them, found "create" and "user.create"
 * only. A new API key, controller, credential, role, site or SSO provider was left out without a word (2026-12-23).
 */
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { expect, it } from 'vitest';
import { KINDS_IN_FRONT, actionNames } from '../auditActionNames';

const server = resolve(process.cwd(), '../backend/app');
const files = (dir: string): string[] => readdirSync(dir).flatMap((name) => {
  const path = join(dir, name);
  return statSync(path).isDirectory() ? files(path) : name.endsWith('.py') ? [path] : [];
});

it('knows every kind that the server puts in front of create, update or delete', () => {
  // As a named argument, or in place in one of the functions that write the record.
  const recorded = /(?:\baction=\(?f?|\b_\w*(?:audit|record)\w*\([^"()]*)"([a-z_]+(?:\.[a-z_]+)*)\.(?:create|update|delete|\{action\})"/g;
  const found = new Set(['api', 'modules', 'services'].flatMap((part) => files(join(server, part)))
    .flatMap((path) => [...readFileSync(path, 'utf8').matchAll(recorded)].map((m) => m[1])));
  expect(found.size).toBeGreaterThan(8); // the search still finds them
  expect([...found].filter((kind) => !KINDS_IN_FRONT.includes(kind))).toEqual([]);
});

it('stays below the 64 names the server takes, and leaves other actions alone', () => {
  expect(actionNames('create').length).toBeLessThan(64);
  expect(actionNames('login')).toEqual(['login']);
});
