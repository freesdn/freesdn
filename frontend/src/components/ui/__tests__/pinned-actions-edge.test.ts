// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The actions column pinned to the right of a table that scrolls sideways had its edge as a box-shadow, which a cell
 * in a collapsed-border table never paints: the column looked like part of the row and the text under it read as
 * cut off. The edge is a pseudo-element; this keeps it one.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

const css = readFileSync(join(__dirname, '..', '..', '..', 'index.css'), 'utf8').replace(/\r\n/g, '\n');

describe('pinned actions column edge', () => {
  it('is drawn by a ::before with a border-coloured line, not a cell box-shadow', () => {
    const edge = /\.ui-actions-col::before,\n[^{]*:last-child::before \{([^}]*)\}/.exec(css);
    expect(edge).not.toBeNull();
    expect(edge?.[1]).toContain('border-right: 1px solid var(--color-border)');
    const pinned = /\[data-x-overflow\] > table > :is\(thead, tbody\) > tr > \.ui-actions-col,\n[^{]*\{([^}]*)\}/.exec(css);
    expect(pinned?.[1]).toContain('position: sticky');
    expect(pinned?.[1]).not.toContain('box-shadow');
  });

  // The dark theme's shade (0.18) stood on white as a grey band beside the buttons.
  it('has a fainter shade in light than in dark', () => {
    const shade = (rule: string) => Number(new RegExp(`\\n${rule} \\{\\s*--pinned-shade: rgb\\(0 0 0 / ([\\d.]+)\\)`).exec(css)?.[1]);
    expect(shade('\\[data-x-overflow\\]')).toBeLessThanOrEqual(0.08);
    expect(shade('\\.dark \\[data-x-overflow\\]')).toBeGreaterThan(0.1);
    expect(css).toContain('linear-gradient(to left, var(--pinned-shade), transparent)');
  });
});

// /backups stacks its three buttons on a phone. Two in a row made that column twice as wide, over the last success.
it('two buttons in a row on a phone, but not where the row stacks them itself', () => {
  const rule = /> div:has\(> :nth-child\(3\)\)(\S*) \{\s*flex-wrap: wrap;/.exec(css);
  expect(rule?.[1]).toBe(":not([class*='flex-col'])");
  const page = readFileSync(join(__dirname, '..', '..', '..', 'pages', 'backups', 'DeviceConfigBackupsSection.tsx'), 'utf8');
  expect(page).toContain('gap-1 max-lg:flex-col max-lg:items-end');
});
