// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Until 2026-12-08 no camera video had an accessible name: the live view, the wall, multi-playback and NVR playback
 * each rendered a bare <video>, which a screen reader reads as "video" with no camera. Every <video> on the camera
 * pages now carries `aria-label`, and every use of the shared players passes the `label` it becomes.
 */
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { expect, it } from 'vitest';

const SRC = join(__dirname, '..', '..', '..');

function tags(source: string, name: string): string[] {
  const out: string[] = [];
  const re = new RegExp(`<${name}(?=[^A-Za-z0-9_])`, 'g');
  for (let m = re.exec(source); m; m = re.exec(source)) {
    // A tag ends at the first ">" outside braces (attribute expressions may contain ">").
    let depth = 0;
    let i = m.index + 1;
    for (; i < source.length; i++) {
      const c = source[i];
      if (c === '{') depth++;
      else if (c === '}') depth--;
      else if (c === '>' && depth === 0) break;
    }
    out.push(source.slice(m.index, i + 1));
  }
  return out;
}

/**
 * Comments mention "<video>" in prose. Strip JSX comments, comment lines and trailing " // " comments only: a general
 * block-comment pattern also starts at a "/*" inside a string (a MIME type) and swallows real tags.
 */
function stripComments(source: string): string {
  return source
    .replace(/\{\/\*[\s\S]*?\*\/\}/g, '')
    .replace(/^\s*\/\*[\s\S]*?\*\//gm, '')
    .replace(/^\s*\/\/.*$/gm, '')
    .replace(/\s\/\/\s.*$/gm, '');
}

function files(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) return name === '__tests__' ? [] : files(p);
    return /\.tsx$/.test(name) && !/\.test\.tsx$/.test(name) ? [p] : [];
  });
}

it('every camera video has an accessible name', () => {
  const missing: string[] = [];
  for (const dir of ['components/cameras', 'pages/cameras']) {
    for (const file of files(join(SRC, dir))) {
      const source = stripComments(readFileSync(file, 'utf8'));
      for (const tag of tags(source, 'video')) if (!/aria-label=/.test(tag)) missing.push(`${file.slice(SRC.length)}: ${tag.slice(0, 60)}`);
      for (const player of ['MseLivePlayer', 'HLSPlayer', 'RecordedHlsPlayer']) {
        for (const tag of tags(source, player)) if (!/\blabel=/.test(tag)) missing.push(`${file.slice(SRC.length)}: <${player}> without label`);
      }
    }
  }
  expect(missing).toEqual([]);
});
