// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import { TabCount } from '../tabs';

/**
 * A tab's count is a TabCount pill ("Policies 4"), as PageTabs draws it. Ten pages wrote it into the label in
 * brackets ("Policies (4)") instead.
 */
const sources = import.meta.glob(['/src/**/*.tsx', '!/src/**/__tests__/**', '!/src/**/*.test.*', '!/src/**/*.stories.*'], {
  query: '?raw',
  import: 'default',
  eager: true,
}) as Record<string, string>;

describe('TabCount', () => {
  it('renders the count as a pill', () => {
    render(<TabCount>4</TabCount>);
    expect(screen.getByText('4')).toHaveClass('rounded-full');
  });

  it('no tab writes its count into the label', () => {
    // A described count such as Fabric's "(3 sources, 5 operations)" is text, not a count, and stays.
    const trigger = /<TabsTrigger\s+value=[^>]*>([\s\S]*?)<\/TabsTrigger>/g;
    const offenders = Object.entries(sources).flatMap(([file, text]) =>
      [...text.matchAll(trigger)]
        .filter((m) => /\{t\('[^':]+', \{ (?:count|n): |\(\$?\{[\w.?]+\}\)/.test(m[1]))
        .map((m) => `${file}: ${m[1].trim().slice(0, 80)}`),
    );
    expect(offenders).toEqual([]);
  });
});
