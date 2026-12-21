// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Review of 2026-12-19 (demo shape audit): a Proxmox node's sensor rows that the page builds itself (CPU
 * temperature, load averages, CPU cores, kernel, ...) had English names in every language, and the node summary
 * picked its load and kernel cards by those English names. The rows carry a key now and a translated name, and the
 * labels exist in en, es and zh.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { expect, it } from 'vitest';

const src = readFileSync(join(__dirname, '..', 'HypervisorPage.tsx'), 'utf8');
const locale = (lng: string) =>
  JSON.parse(readFileSync(join(__dirname, '../../../../public/locales', lng, 'hypervisor.json'), 'utf8'))
    .HypervisorPage.nodeDetail.sensorLabels as Record<string, string>;

it('builds sensor rows with a key and a translated name, never an English literal', () => {
  const block = src.slice(src.indexOf('const nodeSensors = useMemo'), src.indexOf('}, [nodeSensorsRaw'));
  expect(block.length).toBeGreaterThan(200);
  expect(block).not.toMatch(/name: '/);
  const keys = [...block.matchAll(/key: '([a-zA-Z0-9]+)', name: L\('\1'\)/g)].map((m) => m[1]);
  expect(keys).toHaveLength(10);
  for (const lng of ['en', 'es', 'zh']) for (const k of keys) expect(locale(lng)[k], `${lng}.${k}`).toBeTruthy();
});

it('the node summary picks its cards by key', () => {
  expect(src).toContain("['load1', 'load5', 'load15', 'kernel'].includes(s.key)");
  expect(src).not.toMatch(/includes\(s\.name\)/);
});
