// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The VoIP pages colour states (phone, lifecycle, provisioning, scan and call status, trunk and extension dots,
 * discovery progress, voicemail urgency) with the theme tokens, which carry a per-theme shade. Category colours stay:
 * call direction (inbound / outbound), the PBX and phone vendor marks, and the fleet model chart palette.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { describe, expect, it } from 'vitest';

const VOIP = join(__dirname, '..');
const files = (dir: string): string[] =>
  readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = join(dir, e.name);
    if (e.isDirectory()) return e.name === '__tests__' ? [] : files(p);
    return /\.tsx$/.test(e.name) ? [p] : [];
  });
const RAW = /\b(?:text|bg|border|ring|fill|stroke|shadow)-(?:red|rose|green|emerald|amber|yellow|orange|blue)-\d{2,3}\b/;
const CATEGORY = /^\s*(?:inbound|outbound|freepbx|asterisk|'3cx'):|^\s*'?[a-z0-9]+'?: 'text-[a-z]+-500',|^\s*'bg-[a-z]+-500', 'bg-/;

describe('VoIP pages colour states with theme tokens', () => {
  it('no raw palette status colour outside the category maps', () => {
    const offenders = files(VOIP).flatMap((p) =>
      readFileSync(p, 'utf8').split('\n')
        .map((line, i) => ({ line, n: i + 1 }))
        .filter(({ line }) => RAW.test(line) && !CATEGORY.test(line))
        .map(({ n }) => `${relative(VOIP, p).replace(/\\/g, '/')}:${n}`));
    expect(offenders).toEqual([]);
  });
});
