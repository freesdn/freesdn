// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Error and log messages were cut to one line (`truncate`), with the rest only in a mouse-hover title: a sync error,
 * a distribution failure, a gateway log line or a switch event could not be read by keyboard or touch, and the part
 * that says what went wrong is usually the end. They now wrap (logs in full, errors up to three lines with the full
 * text in the title). This keeps any new one from cutting an error or message to one line.
 */
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { describe, expect, it } from 'vitest';

const SRC = join(__dirname, '..', '..');

// One line on purpose: the row opens to the full message (LogsPage), a passing progress line (PBX sync, batch
// progress), a status badge sized to its column (phone provisioning).
const ALLOWED = new Set([
  'pages/logs/LogsPage.tsx',
  'pages/voip/PBXDetailPage.tsx',
  'pages/voip/PhonesListPage.tsx',
  'components/ui/batch-progress-dialog.tsx',
]);

function files(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) return name === '__tests__' ? [] : files(path);
    return path.endsWith('.tsx') && !path.endsWith('.stories.tsx') ? [path] : [];
  });
}

describe('error and log messages', () => {
  it('are not cut to one line', () => {
    const hits: string[] = [];
    for (const file of files(SRC)) {
      const rel = relative(SRC, file).replace(/\\/g, '/');
      if (ALLOWED.has(rel)) continue;
      readFileSync(file, 'utf8').split('\n').forEach((line, i) => {
        if (/\btruncate\b/.test(line) && /\{[\w.?]*\.(?:error|error_message|last_error|message)(?: \|\| undefined)?\}/.test(line)) hits.push(`${rel}:${i + 1}`);
      });
    }
    expect(hits).toEqual([]);
  });
});
