// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** On a 1440 px screen the last of the PBX page's eleven tabs was outside the bar and nothing said so. */
import { fireEvent, render, screen } from '@testing-library/react';
import { Phone } from 'lucide-react';
import { expect, it, vi } from 'vitest';
import { PBXTabBar } from '../pbx-tabs/PBXTabBar';

const tabs = [{ id: 'overview', label: 'Overview', icon: Phone }, { id: 'settings', label: 'Settings', icon: Phone }];

it('shows an arrow on the side where tabs are hidden', () => {
  render(<PBXTabBar tabs={tabs} active="overview" onChange={vi.fn()} />);
  expect(screen.queryByRole('button', { name: 'Scroll tabs right' })).not.toBeInTheDocument();

  const strip = screen.getByRole('tablist');
  Object.defineProperties(strip, { clientWidth: { value: 1136 }, scrollWidth: { value: 1235 } });
  strip.scrollBy = vi.fn();
  fireEvent.scroll(strip);

  expect(screen.queryByRole('button', { name: 'Scroll tabs left' })).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole('button', { name: 'Scroll tabs right' }));
  expect(strip.scrollBy).toHaveBeenCalledWith(expect.objectContaining({ left: 1136 * 0.8 }));

  strip.scrollLeft = 99;
  fireEvent.scroll(strip);
  expect(screen.getByRole('button', { name: 'Scroll tabs left' })).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Scroll tabs right' })).not.toBeInTheDocument();
});
