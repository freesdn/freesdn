// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A colour in the UI comes from the theme tokens (hsl(var(--success)), hsl(var(--chart-3))...), so it follows light
 * and dark mode. The graphs and the Analytics charts drew in fixed hex colours until 2026-12-07.
 *
 * Allowed: the camera overlays and region editor draw on top of video (their colours are picked against the
 * picture, not the page), camera group colours are the operator's own choice, and module manifests carry an accent
 * colour the UI does not draw.
 */
import { describe, expect, it } from 'vitest';

const sources = import.meta.glob(
  ['/src/**/*.ts', '/src/**/*.tsx', '!**/__tests__/**', '!/src/demo/**', '!/src/lib/api/generated/**'],
  { query: '?raw', import: 'default', eager: true },
) as Record<string, string>;

const ALLOWED = [
  /^\/src\/components\/cameras\/CameraCanvasOverlay\.tsx$/,
  /^\/src\/components\/cameras\/RegionEditor\.tsx$/,
  /^\/src\/pages\/cameras\/CamerasPage\.tsx$/,
  /^\/src\/modules\/[^/]+\/manifest\.ts$/,
];

const HEX = /['"`]#[0-9a-fA-F]{3,8}['"`]/;

describe('UI colours', () => {
  it('scans the sources', () => {
    expect(Object.keys(sources).length).toBeGreaterThan(300);
  });

  it('use no hex colour outside the allowed files', () => {
    const offenders = Object.entries(sources)
      .filter(([path]) => !ALLOWED.some((re) => re.test(path)))
      .filter(([, src]) => HEX.test(src))
      .map(([path]) => path);
    expect(offenders).toEqual([]);
  });
});
