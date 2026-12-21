// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { describe, expect, it } from 'vitest';

/**
 * A clickable card, row or tile is reachable by keyboard: it takes `pressable()` (focus, Enter and Space) or is
 * a real control. 22 were mouse-only: notification items, discovery scan types and drivers, gateway vendor cards,
 * phone cards, Proxmox node, disk and storage rows, the security audit table, role permission tiles and others.
 */
const sources = import.meta.glob(
  ['/src/**/*.tsx', '!/src/**/__tests__/**', '!/src/**/*.test.*', '!/src/**/*.stories.*', '!/src/demo/**'],
  { query: '?raw', import: 'default', eager: true },
) as Record<string, string>;

const TAG =
  /<(div|tr|li|span|td|Card|CardContent|CardHeader|TableRow|TableCell|img|g|circle|rect|path|text)\b((?:[^<>{}]|\{(?:[^{}]|\{(?:[^{}]|\{[^{}]*\})*\})*\})*?)\/?>/g;

// A backdrop closes a menu that has its own close button; a checkbox inside the tile already takes the keys.
const ALLOWED = ['SetupPage.tsx: () => setMobileMenuOpen(false)', 'ModulesStep.tsx: () => handleToggle(module.id)'];

describe('keyboard reach', () => {
  it('every clickable element can be reached and pressed by keyboard', () => {
    const offenders = Object.entries(sources).flatMap(([file, text]) =>
      [...text.matchAll(TAG)]
        .map((m) => m[2])
        .filter((a) => /\bonClick=/.test(a))
        .filter((a) => !/tabIndex|role=|pressable|onKeyDown|aria-hidden/.test(a))
        .filter((a) => !/onClick=\{\(?\w*\)?\s*=>\s*\w+\.stopPropagation\(\)\}/.test(a))
        .map((a) => `${file.split('/').pop()}: ${/onClick=\{([^}]*)\}/.exec(a)?.[1].trim()}`)
        .filter((entry) => !ALLOWED.includes(entry)),
    );
    expect(offenders).toEqual([]);
  });
});
