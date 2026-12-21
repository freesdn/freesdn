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
});
