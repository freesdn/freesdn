// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Spanish strings keep their accents. firmware.json was written without them ("Ultima version", "Aun no hay
 * trabajos de actualizacion"), and a few more strings elsewhere. Singular words ending in -cion/-sion/-xion always
 * take an accent in Spanish, as do the fixed words below. Slugs and identifiers ("tu-organizacion") are exempt.
 */
import { describe, expect, it } from 'vitest';

const bundles = import.meta.glob('/public/locales/es/*.json', { import: 'default', eager: true }) as Record<string, unknown>;

const ALWAYS_ACCENTED = new Set([
  'version', 'actualizacion', 'automatica', 'automatico', 'automaticamente', 'ultima', 'ultimo', 'politica', 'pagina',
  'numero', 'tambien', 'aqui', 'dias', 'codigo', 'metodo', 'catalogo', 'despues', 'estan', 'exito',
]);
const EXEMPT_WORDS = new Set(['hikvision']);

function strings(value: unknown, path: string, out: Array<[string, string]>) {
  if (typeof value === 'string') out.push([path, value]);
  else if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) strings(v, path ? `${path}.${k}` : k, out);
  }
}

describe('Spanish locale accents', () => {
  it('has no unaccented -cion/-sion words or other always-accented words', () => {
    const bad: string[] = [];
    for (const [file, json] of Object.entries(bundles)) {
      const all: Array<[string, string]> = [];
      strings(json, '', all);
      for (const [key, text] of all) {
        const prose = text.replace(/\{\{[^}]*\}\}/g, ' ').replace(/\b[\w.-]*-[\w.-]*\b/g, ' ');
        for (const word of prose.match(/[A-Za-zÁÉÍÓÚáéíóúÑñÜü]+/g) ?? []) {
          const w = word.toLowerCase();
          if (EXEMPT_WORDS.has(w)) continue;
          if (ALWAYS_ACCENTED.has(w) || /^[a-zñü]+[cxs]ion$/.test(w)) bad.push(`${file.split('/').pop()}: ${key} (${word})`);
        }
      }
    }
    expect(bad).toEqual([]);
  });
});
