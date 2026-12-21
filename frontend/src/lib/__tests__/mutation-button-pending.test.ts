// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A button on the gateway, Hypervisor, Storage, VoIP and camera pages that starts a write (`x.mutate(...)` in its
 * click handler) is disabled while a write can still be running. Without it a second click, or a second confirm
 * after the first, stages the same change twice (2026-12-07: ten buttons, among them the PBX, ring group, voicemail
 * and snapshot deletes and a phone's decommission).
 */
import { describe, expect, it } from 'vitest';

const sources = import.meta.glob(
  [
    '/src/pages/hypervisor/**/*.tsx',
    '/src/pages/storage/**/*.tsx',
    '/src/pages/voip/**/*.tsx',
    '/src/pages/cameras/**/*.tsx',
    '/src/components/cameras/**/*.tsx',
    '/src/pages/firewall/**/*.tsx',
    '/src/pages/gateway/**/*.tsx',
    '!**/__tests__/**',
  ],
  { query: '?raw', import: 'default', eager: true },
) as Record<string, string>;

/** The opening tag of each `<Button`, read up to the `>` outside braces. */
function buttonTags(src: string): { line: number; tag: string }[] {
  const tags: { line: number; tag: string }[] = [];
  for (const match of src.matchAll(/<Button\b/g)) {
    let depth = 0;
    let i = match.index + match[0].length;
    for (; i < src.length; i += 1) {
      const c = src[i];
      if (c === '{') depth += 1;
      else if (c === '}') depth -= 1;
      else if (c === '>' && depth === 0) break;
    }
    tags.push({ line: src.slice(0, match.index).split('\n').length, tag: src.slice(match.index, i) });
  }
  return tags;
}

describe('write buttons on the gateway, Hypervisor, Storage, VoIP and camera pages', () => {
  it('are disabled while their write is running', () => {
    const offenders = Object.entries(sources).flatMap(([path, src]) =>
      buttonTags(src)
        .filter(({ tag }) => /\w+\.mutate(?:Async)?\(/.test(tag) && !/\bdisabled\b/.test(tag))
        .map(({ line }) => `${path}:${line}`),
    );
    expect(offenders).toEqual([]);
  });
});
