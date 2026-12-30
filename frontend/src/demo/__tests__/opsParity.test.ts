// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Automation and drivers in the demo must claim no more than the product does:
 * demo rules may only use trigger types with a live driver and action types
 * with a registered handler, config backups only the vendors the capture
 * service exports, and the driver list is the backend registry itself.
 */
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { automationActionTypes, automationRules, automationTriggerTypes, configBackupDiff, configBackupTargets, configBackupVersions, demoDrivers } from '../opsFixtures';

const read = (p: string) => readFileSync(resolve(process.cwd(), p), 'utf8').replace(/\r\n/g, '\n');
const automation = read('../backend/app/services/automation.py');
const automationLlm = read('../backend/app/services/automation_llm.py');
const discovery = read('../backend/app/api/v1/endpoints/discovery.py');
const backup = read('../backend/app/services/device_config_backup.py');

const enumValues: Record<string, string> = {};
for (const m of automation.matchAll(/^ {4}([A-Z_]+) = "([a-z_.]+)"/gm)) enumValues[m[1]] ??= m[2];

const handled = new Set(
  [...(automation + automationLlm).matchAll(/register_action_handler\(\s*ActionType\.([A-Z_]+)/g)].map((m) => enumValues[m[1]]),
);
const implementedTriggers = new Set(
  [...(automation.match(/IMPLEMENTED_TRIGGER_TYPES[^{]*\{([^}]*)\}/)?.[1] ?? '').matchAll(/TriggerType\.([A-Z_]+)/g)].map((m) => m[1].toLowerCase()),
);

it('a version of a saved configuration counts the lines that its comparison shows', () => {
  for (const { id, latest_version } of configBackupTargets) {
    const version = configBackupVersions(id)[0];
    const diff = configBackupDiff(id, latest_version!);
    expect(version.summary).toEqual({ added: diff.added, removed: diff.removed });
    expect(diff.lines.filter((l) => /^\+(?!\+\+ )/.test(l))).toHaveLength(diff.added);
    expect(diff.lines.filter((l) => /^-(?!-- )/.test(l))).toHaveLength(diff.removed);
  }
});

describe('demo automation only claims what the engine runs', () => {
  it('read the backend lists', () => {
    expect(handled.size).toBeGreaterThan(5);
    expect(implementedTriggers.size).toBeGreaterThan(0);
  });

  it('offers exactly the action types that have a registered handler', () => {
    expect(automationActionTypes.map((a) => a.value).sort()).toEqual([...handled].sort());
  });

  it('demo rules use implemented triggers and offered actions', () => {
    const offered = new Set(automationActionTypes.map((a) => a.value));
    for (const r of automationRules) {
      expect(implementedTriggers.has(r.trigger_type), r.name).toBe(true);
      for (const a of r.actions) expect(offered.has(a.action_type), `${r.name}: ${a.action_type}`).toBe(true);
    }
    expect(automationTriggerTypes.map((t) => t.value).sort()).toEqual([...implementedTriggers].sort());
  });
});

describe('demo config backups and drivers match the backend', () => {
  it('backs up only vendors the capture service can export', () => {
    const formats = backup.match(/^GATEWAY_FORMATS = \{([^}]*)\}/m)?.[1] ?? '';
    const vendors = new Set([...formats.matchAll(/"([a-z]+)":/g)].map((m) => m[1]));
    expect(vendors.size).toBeGreaterThan(0);
    for (const t of configBackupTargets) expect(vendors.has(t.vendor), t.display_name).toBe(true);
  });

  it('lists exactly the backend DRIVER_REGISTRY ids', () => {
    const start = discovery.indexOf('DRIVER_REGISTRY: list[dict[str, Any]] = [');
    const block = discovery.slice(start, discovery.indexOf('\n]\n', start));
    const ids = [...block.matchAll(/^ {8}"id": "([^"]+)"/gm)].map((m) => m[1]);
    expect(demoDrivers.map((d) => d.id)).toEqual(ids);
  });
});
