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
import { AuditActivityWidget, ManufacturerMixWidget, PoeBudgetWidget, PortStatusWidget, SiteHealthWidget } from '../extra-widgets';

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

it('writes large numbers as the rest of the page does, and the traffic in the unit it is counted in', () => {
  const ports = { total: 1200, up: 1100, down: 100, poe_ports: 300, total_poe_watts: 1284.5, total_tx_bytes: 1024 ** 4, total_rx_bytes: 1024 ** 4, total_errors: 1234567 };
  const audit = { total_events: 45678, by_level: { success: 45600, failure: 78 } };
  renderWithProviders(<><PortStatusWidget analytics={{ ports } as unknown as EnterpriseAnalytics} /><PoeBudgetWidget analytics={{ ports } as unknown as EnterpriseAnalytics} /><AuditActivityWidget analytics={{ audit } as unknown as EnterpriseAnalytics} /></>);
  for (const text of ['1,234,567', '1,284.5', '45,678', '45,600', /^1,100$/, '/1,200']) expect(screen.getAllByText(text).length).toBeGreaterThan(0);
  expect(screen.getByText(/2\.0 TiB/)).toBeInTheDocument();
});
