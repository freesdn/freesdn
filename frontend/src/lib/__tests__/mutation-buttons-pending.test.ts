// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

/**
 * A button or menu item that fires a mutation must say when it is in flight (`disabled={m.isPending}`),
 * or a second click sends the request again: a second reboot, a second provision, a second incident
 * update. Dialog confirm buttons close on click and are not checked.
 */
const SRC = resolve(process.cwd(), 'src');
const TAG = /<(Button|DropdownMenuItem)\b((?:=>|[^>])*)>/gs;
const FIRES = /onClick=\{[^}]*?\w+\.(?:mutate|mutateAsync)\(/s;
const GUARDED = /\bdisabled\b|isPending|isLoading|loading=/;
// Its enclosing <fieldset> is disabled while the suggestion runs.
const FIELDSET_GUARDED = new Set(['pages/hypervisor/components/dialogs/CreateGuestDialog.tsx']);

function files(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) return ['__tests__', 'demo', 'generated'].includes(name) ? [] : files(p);
    return /\.tsx$/.test(name) && !/\.test\.|\.stories\./.test(name) ? [p] : [];
  });
}

describe('mutation buttons show their pending state', () => {
  it('every button that fires a mutation is disabled while it runs', () => {
    const over: string[] = [];
    for (const p of files(SRC)) {
      const rel = p.slice(SRC.length + 1).replace(/\\/g, '/');
      if (FIELDSET_GUARDED.has(rel)) continue;
      const text = readFileSync(p, 'utf-8');
      let count = 0;
      for (const m of text.matchAll(TAG)) {
        if (FIRES.test(m[2]) && !GUARDED.test(m[2])) count += 1;
      }
      if (count > 0) over.push(`${rel}: ${count}`);
    }
    expect(over).toEqual([]);
  });
});
