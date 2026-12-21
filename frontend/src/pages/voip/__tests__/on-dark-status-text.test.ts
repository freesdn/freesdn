// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Video and terminal surfaces (.on-dark) are black in both themes. In light mode their status text took the light
 * shades, written for white, so the VoIP discovery scan log showed green, blue and red at 2-3:1 on black, and its
 * timestamps (zinc-600) at 2.6:1. `.on-dark` now carries the dark-theme text shades; each must reach 4.5:1 on the
 * log's zinc-950, and the log's greys must too.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

type RGB = [number, number, number];

function hslToRgb(h: number, s: number, l: number): RGB {
  s /= 100;
  l /= 100;
  const k = (n: number) => (n + h / 30) % 12;
  const a = s * Math.min(l, 1 - l);
  const f = (n: number) => l - a * Math.max(-1, Math.min(k(n) - 3, Math.min(9 - k(n), 1)));
  return [f(0) * 255, f(8) * 255, f(4) * 255];
}

function luminance([r, g, b]: RGB): number {
  const c = (v: number) => {
    const x = v / 255;
    return x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * c(r) + 0.7152 * c(g) + 0.0722 * c(b);
}

function contrast(a: RGB, b: RGB): number {
  const [x, y] = [luminance(a), luminance(b)].sort((p, q) => q - p);
  return (x + 0.05) / (y + 0.05);
}

const zinc950: RGB = [9, 9, 11];
const css = readFileSync(join(__dirname, '..', '..', '..', 'index.css'), 'utf-8');

function onDarkTokens(): Record<string, RGB> {
  const block = /\n\.on-dark\s*\{([^}]*)\}/.exec(css)?.[1] ?? '';
  const out: Record<string, RGB> = {};
  for (const m of block.matchAll(/--([a-z-]+-text):\s*([\d.]+)\s+([\d.]+)%\s+([\d.]+)%/g)) {
    out[m[1]] = hslToRgb(Number(m[2]), Number(m[3]), Number(m[4]));
  }
  return out;
}

describe('status text on always-dark surfaces', () => {
  it('declares every status text shade for .on-dark at 4.5:1 or better on black', () => {
    const tokens = onDarkTokens();
    for (const name of ['success-text', 'warning-text', 'info-text', 'destructive-text', 'degraded-text']) {
      expect(tokens[name], name).toBeDefined();
      expect(contrast(tokens[name], zinc950), name).toBeGreaterThanOrEqual(4.5);
    }
  });

  it('the scan log greys read at 4.5:1 on its background', () => {
    const page = readFileSync(join(__dirname, '..', 'DiscoveryPage.tsx'), 'utf-8');
    expect(page).not.toMatch(/text-zinc-(5|6|7|8|9)00/);
    // zinc-400, the log's dimmest grey now.
    expect(contrast([161, 161, 170], zinc950)).toBeGreaterThanOrEqual(4.5);
  });
});
