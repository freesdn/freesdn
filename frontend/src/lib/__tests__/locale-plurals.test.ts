// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Counted strings use the locale's plural forms, not "(s)". 43 English strings ("Delete {{count}} camera(s)?",
 * "{{n}} disk(s) healthy") and their Spanish twins ("{{count}} cámara(s) eliminada(s)") wrote both forms at once;
 * they are now `_one` / `_other` keys that i18next picks by `count`. A label with no number ("Host(s)") may keep it.
 */
import { describe, expect, it } from 'vitest';

const files = import.meta.glob('/public/locales/*/*.json', { import: 'default', eager: true }) as Record<string, unknown>;

function* strings(node: unknown, path: string[] = []): Generator<[string, string]> {
  if (typeof node === 'string') yield [path.join('.'), node];
  else if (node && typeof node === 'object') {
    for (const [k, v] of Object.entries(node)) yield* strings(v, [...path, k]);
  }
}

const LAZY = /\p{L}\((s|es|as|os)\)/u;

describe('locale plurals', () => {
  it('found the locale files', () => {
    expect(Object.keys(files).length).toBeGreaterThan(30);
  });

  it('no counted string writes "(s)"', () => {
    const lazy: string[] = [];
    for (const [file, json] of Object.entries(files)) {
      for (const [key, value] of strings(json)) {
        if (value.includes('{{') && LAZY.test(value)) lazy.push(`${file}: ${key}`);
      }
    }
    expect(lazy).toEqual([]);
  });

  // "{{count}} devices" with no singular read "1 devices" (113 English strings and their Spanish twins had none).
  // `{{n}}` and `{{total}}` count too: their call sites also pass `count` so i18next can pick the form (53 strings).
  // Keys named as one branch of a pair the code picks between (xOne / xMany, .one / .other, _plural) are exempt.
  it('an English count followed by a plural noun has a singular form', () => {
    const PLURAL_NOUN = /\{\{(?:count|n|total)\}\}\s+(?:[A-Za-z/-]+\s+){0,2}[A-Za-z/-]+s\b/;
    const BRANCH = /(One|one|Singular|singular|Many|many|Other|other|Plural|plural)$/;
    const NEVER_ONE = new Set([
      'GatewayDiagnosticsTab.connections.truncated', // shown only when count > shown >= 1
      'PoEPage.stats.switches.description', // "{{count}} with faults": the noun is not counted
      'FabricPage.dialog.stepParams', // "Step {{n}} parameters": an ordinal, not a count
      // Shown only when the total is over a limit of 50 or more:
      'SdnDependencies.displayLimit',
      'SdnDependencies.nestedDisplayLimit',
      'SecurityPage.export.truncatedDescription',
      'GatewayVpnTab.mesh.shownOf', // the backend lists 500 peers at most (mesh_status.py MAX_PEERS)
    ]);
    const missing: string[] = [];
    for (const [file, json] of Object.entries(files)) {
      if (!file.includes('/en/')) continue;
      const all = [...strings(json)];
      const keys = new Set(all.map(([k]) => k));
      for (const [key, value] of all) {
        if (/_(one|other|zero)$/.test(key) || BRANCH.test(key) || NEVER_ONE.has(key)) continue;
        if (PLURAL_NOUN.test(value) && !keys.has(`${key}_one`)) missing.push(`${file}: ${key}`);
      }
    }
    expect(missing).toEqual([]);
  });

  // "{{events}} events / {{errors}} errors" can pick one plural form for one count only: "1 events / 0 errors". Two
  // counted nouns are parts (`common:Counted.*`) the string joins: "{{events}} / {{errors}}".
  it('no English string counts two nouns with placeholders', () => {
    const COUNTED = /\{\{(\w+)\}\}\s+(?:[A-Za-z-]+\s+)?[A-Za-z-]*[a-z]s\b/g;
    const NOT_COUNTS = new Set(['name', 'names', 'ip', 'id', 'field', 'resource', 'channel', 'status', 'type', 'protocol', 'min', 'max', 'watts']);
    // "{{fps}} fps · {{kbps}} kbps", "{{latency}} ms": units, not nouns
    const UNITS = new Set(['CamerasPage.card.healthTitle', 'VPNPage.wsEvents.healthDegradedNamed']);
    const twice: string[] = [];
    for (const [file, json] of Object.entries(files)) {
      if (!file.includes('/en/')) continue;
      for (const [key, value] of strings(json)) {
        const counted = [...value.matchAll(COUNTED)].filter((m) => !NOT_COUNTS.has(m[1]));
        if (counted.length >= 2 && !UNITS.has(key)) twice.push(`${file}: ${key}`);
      }
    }
    expect(twice).toEqual([]);
  });

  it('every _one key has a plural form (its _other, or the bare key i18next falls back to)', () => {
    const missing: string[] = [];
    for (const [file, json] of Object.entries(files)) {
      const keys = new Set([...strings(json)].map(([k]) => k));
      for (const k of keys) {
        const base = k.replace(/_one$/, '');
        if (k.endsWith('_one') && !keys.has(`${base}_other`) && !keys.has(base)) missing.push(`${file}: ${k}`);
      }
    }
    expect(missing).toEqual([]);
  });
});
