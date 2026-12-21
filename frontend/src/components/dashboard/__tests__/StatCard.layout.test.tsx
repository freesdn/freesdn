// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The dashboard stat card follows its own width, not the screen's. At 1024 px
 * with the sidebar open a quarter-width card left the value 62 px beside the
 * icon and cut "64/69"; a narrow card now puts the icon above the text, and
 * the full value is on hover.
 */
import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import { Wifi } from 'lucide-react';
import { StatCard } from '../StatCard';

describe('dashboard StatCard layout', () => {
  it('stacks in a narrow card and keeps the value on hover', () => {
    const { container } = render(<StatCard title="Devices" value="64/69" subtitle="Online / total" icon={Wifi} />);
    const card = container.firstElementChild as HTMLElement;
    expect(card.className).toMatch(/(^|\s)@container(\s|$)/);
    const row = card.firstElementChild as HTMLElement;
    expect(row.className).toMatch(/(^|\s)flex-col-reverse(\s|$)/);
    expect(row.className).toContain('@[13rem]:flex-row');
    const value = screen.getByText('64/69');
    expect(value).toHaveAttribute('title', '64/69');
    expect(value.className).toContain('@[13rem]:text-3xl');
  });

  it('shows a number with locale grouping, on hover too', () => {
    render(<StatCard title="Events" value={24305} icon={Wifi} />);
    expect(screen.getByText('24,305')).toHaveAttribute('title', '24,305');
  });
});
