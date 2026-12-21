// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The enterprise demo fixtures may only use values the backend accepts:
 * template scopes, bulk operations and their statuses, SLA scopes, statuses,
 * threshold keys and breach severities. Read from the backend source.
 */
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { bulkOperations, configTemplates, slaBreaches, slaPolicies, slaSummary } from '../enterpriseFixtures';

const read = (p: string) => readFileSync(resolve(process.cwd(), p), 'utf8').replace(/\r\n/g, '\n');
const models = read('../backend/app/models/enterprise.py');
const schemas = read('../backend/app/schemas/enterprise.py');
const slaModels = read('../backend/app/models/sla.py');
const slaSchemas = read('../backend/app/schemas/sla.py');

/** Values of a `class X(StrEnum):` block. */
const enumValues = (src: string, name: string) => {
  const start = src.indexOf(`class ${name}(StrEnum):`);
  expect(start, name).toBeGreaterThan(-1);
  const body = src.slice(start).split('\n\n\n')[0];
  return new Set([...body.matchAll(/^ {4}[A-Z_]+ = "([a-z_]+)"/gm)].map((m) => m[1]));
};

describe('enterprise demo values are ones the backend accepts', () => {
  it('template scopes', () => {
    const scopes = enumValues(models, 'TemplateScope');
    for (const t of configTemplates) expect(scopes.has(t.scope), t.name).toBe(true);
  });

  it('bulk operations and statuses', () => {
    const ops = new Set(schemas.match(/pattern=r"\^\((push_config[^)]*)\)\$"/)?.[1].split('|') ?? []);
    expect(ops.size).toBeGreaterThan(0);
    const statuses = enumValues(models, 'BulkOperationStatus');
    for (const b of bulkOperations) {
      expect(ops.has(b.operation), b.job_id).toBe(true);
      expect(statuses.has(b.status), b.job_id).toBe(true);
    }
  });

  it('SLA policies: scope, status and threshold keys', () => {
    const scopes = enumValues(slaModels, 'SLAPolicyScope');
    const statuses = enumValues(slaModels, 'SLAPolicyStatus');
    const block = slaSchemas.slice(slaSchemas.indexOf('class SLAThresholds'), slaSchemas.indexOf('class SLAPolicyCreate'));
    const keys = new Set([...block.matchAll(/^ {4}([a-z_]+): float/gm)].map((m) => m[1]));
    expect(keys.size).toBeGreaterThan(3);
    for (const p of slaPolicies) {
      expect(scopes.has(p.scope), p.name).toBe(true);
      expect(statuses.has(p.status), p.name).toBe(true);
      for (const k of Object.keys(p.thresholds)) expect(keys.has(k), `${p.name}: ${k}`).toBe(true);
    }
    for (const b of slaBreaches) {
      const policy = slaPolicies.find((p) => p.id === b.policy_id);
      expect(policy, b.id).toBeDefined();
      expect(Object.keys(policy!.thresholds), b.id).toContain(b.violated_metric);
    }
  });

  it('SLA breaches: severity and status', () => {
    const severities = enumValues(slaModels, 'SLABreachSeverity');
    const statuses = enumValues(slaModels, 'SLABreachStatus');
    for (const b of slaBreaches) {
      expect(severities.has(b.severity), b.id).toBe(true);
      expect(statuses.has(b.status), b.id).toBe(true);
    }
  });

  it('the SLA summary agrees with the lists', () => {
    const s = slaSummary();
    expect(s.active_policies).toBe(slaPolicies.filter((p) => p.status === 'active').length);
    expect(s.active_breaches).toBe(slaBreaches.filter((b) => b.status === 'active' || b.status === 'acknowledged').length);
  });
});
