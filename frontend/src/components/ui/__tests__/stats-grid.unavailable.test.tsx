// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** A failed read must not show as counts of zero: `unavailable` cards show "-" and say they could not be read. */
import { expect, it } from 'vitest';
import { screen } from '@testing-library/react';
import { Activity } from 'lucide-react';
import { StatsGrid } from '../stats-grid';
import { renderWithProviders } from '@/test-utils';

const stats = [
  { title: 'Total', value: 0, icon: Activity, description: 'All registered', trend: { value: 5, direction: 'up' as const } },
  { title: 'Online', value: 0, icon: Activity },
];

it('shows a dash and the reason on every card', () => {
  renderWithProviders(<StatsGrid columns={2} unavailable stats={stats} />);
  expect(screen.getAllByText('-')).toHaveLength(2);
  expect(screen.getAllByText('Could not be read')).toHaveLength(2);
  expect(screen.queryByText('0')).toBeNull();
  expect(screen.queryByText('All registered')).toBeNull();
});

it('shows the values when the read answered', () => {
  renderWithProviders(<StatsGrid columns={2} stats={stats} />);
  expect(screen.getAllByText('0')).toHaveLength(2);
});
