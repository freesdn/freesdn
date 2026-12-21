// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A long stat value (an address, a "288 / 520" ratio) steps down a size so
 * it fits a quarter-width card, and the full value, title and description are
 * on hover. The gateway overview's WAN IP read "203.0.113...." at 1440 px and
 * the switches page's port ratio "288 / ..." at 390 px, with no way to see
 * the rest. Titles and descriptions wrap to a second line before they are
 * cut ("Total Controll..." at 390 px). At 1024 px with the sidebar open a
 * quarter-width card left the value 66 px beside its icon ("Online" cut), so
 * the layout follows the card's width (container query), not the screen's, and
 * a very long value ("RouterOS 7.16.2") steps down once more.
 */
import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import { Globe, Server } from 'lucide-react';
import { StatsGrid } from '../stats-grid';

describe('StatsGrid long values', () => {
  it('uses the smaller size and keeps the full value on hover', () => {
    render(
      <StatsGrid
        columns={4}
        stats={[
          { title: 'WAN IP', value: '203.0.113.10', icon: Globe, description: 'Latency: 9.4 ms, Loss: 0%' },
          { title: 'Switches', value: 31, icon: Server },
          { title: 'Version', value: 'RouterOS 7.16.2', icon: Server },
        ]}
      />,
    );
    const long = screen.getByText('203.0.113.10');
    expect(long.className).toMatch(/(^|\s)text-lg(\s|$)/);
    expect(long.className).toContain('@[13rem]:text-2xl');
    expect(long).toHaveAttribute('title', '203.0.113.10');
    expect(screen.getByText('Latency: 9.4 ms, Loss: 0%')).toHaveAttribute('title', 'Latency: 9.4 ms, Loss: 0%');
    expect(screen.getByText('WAN IP')).toHaveAttribute('title', 'WAN IP');
    // Title and description wrap to two lines before an ellipsis.
    expect(screen.getByText('WAN IP').className).toMatch(/\bline-clamp-2\b/);
    expect(screen.getByText('Latency: 9.4 ms, Loss: 0%').className).toMatch(/\bline-clamp-2\b/);
    // In a narrow card the icon sits above the value, so the value has the
    // card's full width; a card at least 13rem wide puts it beside.
    const body = screen.getAllByTestId('stat-card-body')[0];
    expect(body.parentElement?.className).toMatch(/(^|\s)@container(\s|$)/);
    expect(body.className).toMatch(/(^|\s)flex-col(\s|$)/);
    expect(body.className).toContain('@[13rem]:flex-row');
    const short = screen.getByText('31');
    expect(short.className).toMatch(/(^|\s)text-2xl(\s|$)/);
    expect(short.className).not.toMatch(/(^|\s)text-lg(\s|$)/);
    const veryLong = screen.getByText('RouterOS 7.16.2');
    expect(veryLong.className).toMatch(/(^|\s)text-base(\s|$)/);
    // A very long value wraps to two lines instead of an ellipsis.
    expect(veryLong.className).toMatch(/(^|\s)line-clamp-2(\s|$)/);
    expect(veryLong.className).not.toMatch(/(^|\s)truncate(\s|$)/);
    expect(long.className).toMatch(/(^|\s)truncate(\s|$)/);
  });
});
