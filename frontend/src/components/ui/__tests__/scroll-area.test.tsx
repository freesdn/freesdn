// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { readFileSync, readdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { ScrollArea } from '../scroll-area';

/**
 * Radix lays the content of a scroll area out as a table, which grows with a long name instead of cutting it. The areas
 * scroll up and down only, so the state or the button behind the name was out of reach (list of cameras in playback).
 */
describe('ScrollArea', () => {
  it('makes its content as wide as the area, not as wide as its longest line', () => {
    render(<ScrollArea><p>Loading dock</p></ScrollArea>);
    const content = screen.getByText('Loading dock').parentElement!;
    expect(content.parentElement).toHaveAttribute('data-radix-scroll-area-viewport');
    expect(content.parentElement!.className).toContain('[&>div]:block!');
  });

  it('is used without a sideways scrollbar, which would need the wide content', () => {
    const src = resolve(process.cwd(), 'src');
    const files = (readdirSync(src, { recursive: true }) as string[]).filter((f) => f.endsWith('.tsx') && !/__tests__|scroll-area/.test(f));
    expect(files.length).toBeGreaterThan(300);
    expect(files.filter((f) => /<ScrollBar\b/.test(readFileSync(join(src, f), 'utf8')))).toEqual([]);
  });
});
