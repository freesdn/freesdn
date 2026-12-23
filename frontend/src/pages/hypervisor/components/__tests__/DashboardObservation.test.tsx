// SPDX-License-Identifier: AGPL-3.0-only
import { afterEach, describe, expect, it, vi } from 'vitest';
import { act, screen } from '@testing-library/react';
import { renderWithProviders } from '@/test-utils';
import { DashboardObservation } from '../DashboardObservation';
import { observationFreshness } from '../dashboardObservationState';
import { dashboard } from './dashboardFixture';

afterEach(() => vi.useRealTimers());

describe('dashboard observation freshness', () => {
  it('retains server observation age even with a small client clock difference', () => {
    const data = dashboard({ observation_age_seconds: 8 });
    expect(observationFreshness(data, Date.parse(data.served_at!) - 1000)).toEqual({ state: 'current', age: 8 });
  });
  it.each([null, -1, NaN, Infinity])('refuses invalid observation age %s', age => {
    expect(observationFreshness(dashboard({ observation_age_seconds: age }), Date.now()).state).toBe('unavailable');
  });
  it.each(['collection_started_at', 'observed_at', 'served_at'] as const)('refuses missing or invalid %s', key => {
    expect(observationFreshness(dashboard({ [key]: 'not-a-date' }), Date.now()).state).toBe('unavailable');
  });
  it('refuses impossible timestamp ordering and substantial clock drift', () => {
    const future = new Date(Date.now() + 30000).toISOString();
    expect(observationFreshness(dashboard({ served_at: future }), Date.now()).state).toBe('unavailable');
    expect(observationFreshness(dashboard({ collection_started_at: future }), Date.now()).state).toBe('unavailable');
  });
  it('expires an observation at the freshness boundary without a new fetch', () => {
    vi.useFakeTimers();
    const data = dashboard();
    renderWithProviders(<DashboardObservation data={data} />);
    expect(screen.getByText(/Up to date/)).toBeInTheDocument();
    act(() => vi.advanceTimersByTime(90000));
    expect(screen.getByText(/Out of date/)).toBeInTheDocument();
  });
  it('discloses visible scope, node filesystem semantics and registration aggregation', () => {
    renderWithProviders(<DashboardObservation data={dashboard()} fleet />);
    expect(screen.getByText(/only what the stored Proxmox account may see/)).toBeInTheDocument();
    expect(screen.getByText(/not the storages that hold virtual machines/)).toBeInTheDocument();
    expect(screen.getByText(/a cluster that was added twice is counted twice/)).toBeInTheDocument();
  });
  it('lists a metric only when something is missing from it', () => {
    const { unmount } = renderWithProviders(<DashboardObservation data={dashboard()} />);
    expect(screen.getByText(/Everything the stored account can see was read/)).toBeInTheDocument();
    expect(screen.queryByRole('list')).not.toBeInTheDocument();
    unmount();
    const data = dashboard({ coverage: 'partial' });
    data.metric_coverage.cpu = { status: 'partial', expected_nodes: 2, observed_nodes: 1, reasons: ['node_not_online'] };
    renderWithProviders(<DashboardObservation data={data} />);
    expect(screen.getAllByRole('listitem')).toHaveLength(1);
    expect(screen.getByRole('listitem')).toHaveTextContent('CPU usage: Partly read · 1 of 2 known nodes · node not online');
  });
});
