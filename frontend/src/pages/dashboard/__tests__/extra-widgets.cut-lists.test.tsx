// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The vendor widget worked out its shares from the six vendors it lists, so they added up to 100% on a fleet with
 * more. The site widget stopped at six sites without a word.
 */
import { expect, it } from 'vitest';
import { screen } from '@testing-library/react';
import type { EnterpriseAnalytics } from '@/lib/api/types';
import { renderWithProviders } from '@/test-utils';
import { ManufacturerMixWidget, PortStatusWidget, SiteHealthWidget } from '../extra-widgets';

const analytics = (total: number, vendors: number[]) => ({
  fleet: { total, by_manufacturer: vendors.map((count, i) => ({ name: `Vendor ${i + 1}`, count })) },
}) as unknown as EnterpriseAnalytics;

it('gives each vendor its share of the whole fleet, and one bar to the others', () => {
  renderWithProviders(<ManufacturerMixWidget analytics={analytics(100, [30, 20, 10, 5, 5, 5, 4])} />);
  expect(screen.getByText('30 (30%)')).toBeInTheDocument();
  expect(screen.getByText('Other')).toBeInTheDocument();
  expect(screen.getByText('25 (25%)')).toBeInTheDocument();
});

it('has no such bar when every vendor is listed', () => {
  renderWithProviders(<ManufacturerMixWidget analytics={analytics(50, [30, 20])} />);
  expect(screen.getByText('30 (60%)')).toBeInTheDocument();
  expect(screen.queryByText('Other')).not.toBeInTheDocument();
});

it('says how many sites it leaves out', () => {
  const sites = Array.from({ length: 9 }, (_, i) => ({ site_id: `s${i}`, site_name: `Site ${i}`, device_count: 1, avg_health_score: 90 }));
  renderWithProviders(<SiteHealthWidget sites={sites as never} />);
  expect(screen.getByRole('link', { name: 'and 3 more' })).toHaveAttribute('href', '/health');
});

it('shows no number of port errors that nobody counted', () => {
  const ports = { total: 4, up: 3, down: 1, poe_ports: 0, total_poe_watts: 0, total_tx_bytes: 0, total_rx_bytes: 0, total_errors: null };
  renderWithProviders(<PortStatusWidget analytics={{ ports } as unknown as EnterpriseAnalytics} />);
  expect(screen.getByText('Errors').previousElementSibling).toHaveTextContent('-');
});
