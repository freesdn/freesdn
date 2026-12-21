// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * An icon-only button on the gateway, Hypervisor, Storage, VoIP and camera pages shows its name on hover: a `title`
 * beside its `aria-label`, or a tooltip around it. The aria-label alone names it for a screen reader, but a mouse user
 * saw only the icon (2026-12-07: 128 buttons, among them row menus, deletes, PTZ controls and the camera wall tools).
 * UniFi and Omada pages wait for their own week.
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
    '!**/*[Uu]ni[Ff]i*/**',
    '!**/*[Uu]ni[Ff]i*.tsx',
    '!**/*[Oo]mada*/**',
    '!**/*[Oo]mada*.tsx',
  ],
  { query: '?raw', import: 'default', eager: true },
) as Record<string, string>;

/** Each `<Button ...>children</Button>`: the opening tag read up to the `>` outside braces, then its children. */
function buttons(src: string): { line: number; tag: string; children: string; before: string }[] {
  const found: { line: number; tag: string; children: string; before: string }[] = [];
  for (const match of src.matchAll(/<Button\b/g)) {
    let depth = 0;
    let i = match.index + match[0].length;
    for (; i < src.length; i += 1) {
      const c = src[i];
      if (c === '{') depth += 1;
      else if (c === '}') depth -= 1;
      else if (c === '>' && depth === 0) break;
    }
    const tag = src.slice(match.index, i);
    if (tag.endsWith('/')) continue;
    const end = src.indexOf('</Button>', i);
    found.push({
      line: src.slice(0, match.index).split('\n').length,
      tag,
      children: src.slice(i + 1, end),
      before: src.slice(Math.max(0, match.index - 160), match.index),
    });
  }
  return found;
}

const iconOnly = (children: string) =>
  children.replace(/<[A-Z]\w*[^<>]*\/>/g, '').replace(/\{\/\*[\s\S]*?\*\/\}/g, '').trim() === '';

describe('icon-only buttons on the gateway, Hypervisor, Storage, VoIP and camera pages', () => {
  it('show their name on hover', () => {
    const offenders = Object.entries(sources).flatMap(([path, src]) =>
      buttons(src)
        .filter(({ tag, children, before }) =>
          /aria-label=/.test(tag) && !/\btitle=/.test(tag) && !before.includes('TooltipTrigger') && iconOnly(children))
        .map(({ line }) => `${path}:${line}`),
    );
    expect(offenders).toEqual([]);
  });
});
