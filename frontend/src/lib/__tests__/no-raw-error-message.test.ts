// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

/**
 * A failed request is an axios Error whose own message is "Request failed with status code 500". Showing
 * `error instanceof Error ? error.message : fallback` or `(error as Error)?.message || fallback` put that
 * English, technical line on the page and skipped the server's own message. getApiErrorMessage(error,
 * fallback) reads the server's message, says offline or timeout in the app language, and keeps the message
 * of an Error the app threw itself.
 */
const SRC = resolve(process.cwd(), 'src');
const BAD = new RegExp(
  [
    /\b(\w+) instanceof Error \? \1\.message\b/.source,
    /as Error\)\??\.message\b/.source,
    /description: (?:err|error|e)\??\.message\b/.source,
    /\$\{(?:err|error|e|\w+\.error)\??\.message\}/.source,
    /\bString\((?:err|error|e|\w+Error)\)/.source,
    /\b\w+Query\.error\??\.message\b/.source,
  ].join('|'),
);

function files(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) return ['__tests__', 'demo', 'generated'].includes(name) ? [] : files(p);
    return /\.(ts|tsx)$/.test(name) && !/\.test\.|\.stories\./.test(name) ? [p] : [];
  });
}

describe('request failures are shown through getApiErrorMessage', () => {
  it('no page shows a raw Error message', () => {
    const hits = files(SRC).flatMap((p) =>
      readFileSync(p, 'utf-8')
        .split('\n')
        .map((line, i) => (BAD.test(line) ? `${p.slice(SRC.length + 1)}:${i + 1}` : ''))
        .filter(Boolean),
    );
    expect(hits).toEqual([]);
  });
});
