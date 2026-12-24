// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** What an agent says is wrong with it (E1142, E1199): both were known to the server and shown nowhere. */
import { screen } from '@testing-library/react';
import { expect, it } from 'vitest';
import { renderWithProviders } from '@/test-utils';
import { AgentTroubles } from '../AgentTroubles';

const show = (capabilities: unknown) => renderWithProviders(<AgentTroubles capabilities={capabilities} />);

it('says how far the clock is off, and in which direction', () => {
  show({ clock_offset_seconds: -7500 });
  expect(screen.getByRole('status')).toHaveTextContent(/2h 5m behind the server's/);
});

it('names each listener that does not run, with the reason', () => {
  show({ clock_offset_seconds: 600, listeners_down: [{ name: 'snmp_trap', reason: 'Port 162 is in use', since: '2026-12-23T10:00:00+00:00' }, { name: 'new_one', reason: '', since: null }] });
  expect(screen.getByRole('status')).toHaveTextContent(/10m ahead of the server's/);
  expect(screen.getByText(/The SNMP trap listener is not running/)).toHaveTextContent(/Port 162 is in use \(since /);
  expect(screen.getByText('The new_one listener is not running.')).toBeInTheDocument();
});

it.each([[undefined], [null], [{ scan_types: ['arp'] }], [{ listeners_down: 'x' }]])('says nothing for %j', (capabilities) => {
  show(capabilities);
  expect(screen.queryByRole('status')).toBeNull();
});
