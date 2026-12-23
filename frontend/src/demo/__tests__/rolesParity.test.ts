// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The demo's built-in roles must be the backend's: the Roles page and the
 * permission matrix show what each role can do, and a demo that grants a role
 * more (or less) than the product does misstates the product.
 */
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { systemRoleSource } from '../systemRoles';

const read = (p: string) => readFileSync(resolve(process.cwd(), p), 'utf8').replace(/\r\n/g, '\n');

function block(src: string, head: string): string {
  const start = src.indexOf(head);
  expect(start, head).toBeGreaterThan(-1);
  const body = src.slice(start, src.indexOf('\n}\n', start));
  return body
    .split('\n')
    .map((l) => l.replace(/^\s*#.*$/, '').replace(/\s+#.*$/, ''))
    .join('\n');
}

function scalars(src: string, head: string): Record<string, string | number> {
  const out: Record<string, string | number> = {};
  // A long text stands in parentheses on lines of its own, and Python joins the strings it is made of.
  for (const m of block(src, head).matchAll(/^ {4}"([a-z_]+)": (?:\(?\s*((?:"(?:[^"\\]|\\.)*"\s*)+)\)?|(\d+)),$/gm)) {
    out[m[1]] = m[2] ? [...m[2].matchAll(/"((?:[^"\\]|\\.)*)"/g)].map((s) => s[1]).join('') : Number(m[3]);
  }
  return out;
}

const deps = read('../backend/app/core/dependencies.py');
const roles = read('../backend/app/api/v1/endpoints/roles.py');

const hierarchy = scalars(deps, 'ROLE_HIERARCHY = {');
const names = scalars(roles, '_ROLE_DISPLAY_NAMES: dict[str, str] = {');
const descriptions = scalars(roles, '_ROLE_DESCRIPTIONS: dict[str, str] = {');
const permissions: Record<string, string[]> = {};
for (const m of block(deps, 'DEFAULT_ROLE_PERMISSIONS: dict[str, list[str]] = {').matchAll(/^ {4}"([a-z_]+)": \[([\s\S]*?)\]/gm)) {
  permissions[m[1]] = [...m[2].matchAll(/"([^"]+)"/g)].map((x) => x[1]);
}

const roleId = (slug: string) => {
  const h = createHash('md5').update(`freesdn-role-${slug}`).digest('hex');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20, 32)}`;
};

describe('demo built-in roles match the backend', () => {
  it('has exactly the backend role slugs, in hierarchy order', () => {
    expect(systemRoleSource.map((r) => r.slug)).toEqual(Object.keys(hierarchy));
  });

  it.each(Object.keys(hierarchy))('%s: id, name, description, level and permissions', (slug) => {
    const r = systemRoleSource.find((x) => x.slug === slug);
    expect(r).toBeDefined();
    expect(r?.id).toBe(roleId(slug));
    expect(r?.name).toBe(names[slug]);
    expect(r?.description).toBe(descriptions[slug]);
    expect(r?.level).toBe(hierarchy[slug]);
    expect(r?.permissions).toEqual(permissions[slug]);
  });
});
