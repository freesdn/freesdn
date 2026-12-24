// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Live and recorded camera video play from a `blob:` address (a MediaSource). The page's security header did not name
 * media, so `default-src 'self'` held and the browser refused every such video: recorded footage never played on an
 * installation. The development server sends no such header, so it worked there.
 */
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { expect, it } from 'vitest';

it.each(['Caddyfile', 'nginx.conf', 'nginx/http-only.conf', 'nginx/ssl.conf'])('%s lets the page play camera video', (file) => {
  const text = readFileSync(resolve(process.cwd(), file), 'utf8');
  const headers = [...text.matchAll(/^\s*(?:add_header )?Content-Security-Policy "(default-src 'self'[^"]*)"/gm)].map((m) => m[1]);
  expect(headers).toHaveLength(1);
  const allowed = Object.fromEntries(headers[0].split(';').map((part) => part.trim().split(/\s+/)).map(([name, ...from]) => [name, from]));
  expect(allowed['media-src']).toEqual(["'self'", 'blob:']);
  // Scripts, and with them workers, stay limited to our own files.
  expect(allowed['script-src']).toEqual(["'self'"]);
  expect(allowed).not.toHaveProperty('worker-src');
});
