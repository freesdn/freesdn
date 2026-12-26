// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The row cuts a long message. An opened syslog entry shows all of it; an opened SNMP trap did not. */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import LogExplorerPage from '../LogExplorerPage';

const oldAdapter = api.defaults.adapter;
const MESSAGE = 'linkDown: ifIndex 8 (Port 8), administratively up, operationally down, last change 41 days ago';

beforeEach(() => {
  const log = {
    id: 'l-1', source_type: 'snmp_trap', source_ip: '10.0.0.1', device_id: null, severity: 'warning', facility: null, hostname: 'sw-1',
    app_name: null, message: MESSAGE, enterprise_oid: '1.3.6.1.4.1', trap_type: 'linkDown', varbinds: null, timestamp: '2026-12-21T08:00:00Z',
  };
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => ({
    config, status: 200, statusText: '', headers: {},
    data: config.url === '/collector/logs' ? { logs: [log], total: 1, page: 1, size: 50, pages: 1 } : {},
  } as AxiosResponse);
});
afterEach(() => { api.defaults.adapter = oldAdapter; });

it('an opened SNMP trap shows its whole message', async () => {
  const user = userEvent.setup();
  renderWithProviders(<LogExplorerPage />);
  await user.click(await screen.findByText(MESSAGE));
  const details = screen.getByText('Trap type:').closest('tr')!;
  expect(within(details).getByText('Full message:')).toBeInTheDocument();
  expect(within(details).getByText(MESSAGE)).toBeInTheDocument();
});
