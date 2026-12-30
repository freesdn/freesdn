// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The rights, menu entries and device types of the demo's modules are those of the server's manifests. */
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { expect, it } from 'vitest';
import { modules } from '../fixtures';
import { moduleDeclarations } from '../moduleDeclarations';

const all = (text: string, re: RegExp) => [...text.matchAll(re)].map((match) => match[1]);

it.each(modules.map((module) => module.id))('%s declares what its manifest does', (id) => {
  const source = readFileSync(resolve(process.cwd(), `../backend/app/modules/${id}/module.py`), 'utf8').replace(/\r\n/g, '\n');
  const declared = moduleDeclarations[id];
  expect(declared.permissions.map((p) => p.code)).toEqual(all(source, /ModulePermission\(\s*code="([^"]+)"/g));
  expect(declared.permissions.map((p) => p.name)).toEqual(all(source, /ModulePermission\(\s*code="[^"]+",\s*name="([^"]+)"/g));
  expect(declared.nav_items.map((item) => item.path)).toEqual(all(source, /ModuleNavItem\(\s*path="([^"]+)"/g));
  expect(declared.device_types).toEqual(all(source.match(/ device_types=\[([^\]]*)\]/)?.[1] ?? '', /"([^"]+)"/g));
});
