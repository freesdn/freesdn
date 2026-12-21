// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Graph nodes and edge labels follow the theme. The MikroTik topology drew
 * its neighbors as near-white boxes and its own router as a fixed dark box,
 * and the VPN topology put every tunnel label on a white plate, so one of the
 * two themes always had a box that did not belong (light boxes in dark mode,
 * the default), and the discovery graph wrote its link labels in a fixed
 * slate. Every React Flow graph now colours nodes and label plates
 * from the theme tokens (hsl(var(--card)) and friends).
 */
import { describe, expect, it } from 'vitest';

const sources = import.meta.glob(['/src/pages/**/*.tsx', '/src/components/**/*.tsx', '!**/__tests__/**'], {
  query: '?raw',
  import: 'default',
  eager: true,
}) as Record<string, string>;

const FIXED_SURFACE = /\b(background|fill)\s*:\s*['"](#[0-9a-fA-F]{3,8}|white|black)['"]/;

describe('React Flow graphs', () => {
  const graphs = Object.entries(sources).filter(([, src]) => src.includes("from '@xyflow/react'"));

  it('are found', () => {
    expect(graphs.length).toBeGreaterThanOrEqual(5);
  });

  it.each(graphs.map(([path, src]) => [path, src]))('%s paints no fixed-colour node or label plate', (_path, src) => {
    expect(src).not.toMatch(FIXED_SURFACE);
  });

  // Edges, markers, minimap and legend swatches too: the MikroTik, network, VPN and discovery topologies and the
  // fabric flow drew them in fixed hex colours (2026-12-07). A colour in a graph comes from the theme tokens.
  it.each(graphs.map(([path, src]) => [path, src]))('%s uses no hex colour', (_path, src) => {
    expect(src).not.toMatch(/['"`]#[0-9a-fA-F]{3,8}['"`]/);
  });
});
