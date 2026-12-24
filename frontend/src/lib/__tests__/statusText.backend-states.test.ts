// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Every state the backend defines has a text in all three languages. statusText() shows a value without one in
 * English, so a gateway read "Never" and a plugin "Quarantined" in the Spanish and Chinese interface, unnoticed.
 */
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { expect, it } from 'vitest';

const APP = resolve(process.cwd(), '../backend/app');
const LOCALES = resolve(process.cwd(), 'public/locales');

/** Enums that no page passes to statusText: they have texts of their own, or no page shows them. */
const OWN_TEXTS = new Set([
  'CallStatus', 'CameraAccessLevel', 'ChannelState', 'DoorStatus', 'ExtensionState', 'GatewayStatus', 'InterfaceStatus',
  'IPsecPhase', 'ModuleState', 'Risk', 'VPNReconnectStatus',
  // Its steps, on the adoption page and in the phone's life cycle.
  'AdoptionJobStatus', 'PhoneLifecycleState', 'PhoneStatus', 'RegistrationStatus', 'SSOProviderStatus',
]);

const files = (dir: string): string[] =>
  readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory() ? files(join(dir, e.name)) : e.name.endsWith('.py') ? [join(dir, e.name)] : []);

function backendStates(): [string, string[]][] {
  const found: [string, string[]][] = [];
  for (const file of files(APP)) {
    const source = readFileSync(file, 'utf-8');
    if (!source.includes('Enum):')) continue;
    let values: string[] | null = null;
    for (const line of source.split(/\r?\n/)) {
      const head = /^class (\w+)\(.*Enum\):/.exec(line);
      if (head) {
        values = /Status|State|Severity|Outcome|Result|Health|Phase|Verdict/.test(head[1]) && !OWN_TEXTS.has(head[1]) ? [] : null;
        if (values) found.push([head[1], values]);
      } else if (/^\S/.test(line)) values = null;
      else {
        const value = values && /^ {4}[A-Z_0-9]+ *= *["']([^"']+)["']/.exec(line);
        if (value) values!.push(value[1]);
      }
    }
  }
  return found;
}

// A checkout of frontend/ alone has no backend to compare with; the monorepo and the public repository both do.
it.skipIf(!existsSync(APP))('every backend state has a text in each language', { timeout: 60_000 }, () => {
  const states = backendStates();
  expect(states.length).toBeGreaterThan(20);
  for (const lang of ['en', 'es', 'zh']) {
    const texts = JSON.parse(readFileSync(join(LOCALES, lang, 'common.json'), 'utf-8')).statusValues as Record<string, string>;
    const missing = states.flatMap(([name, values]) => values.filter((v) => !texts[v.toLowerCase()]).map((v) => `${lang} ${name}.${v}`));
    expect(missing).toEqual([]);
  }
});
