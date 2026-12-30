// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Ports the collector does not take. A port out of range snapped back to the stored one when Save was clicked, which
 * then sent the stored port and said "saved". What the server refuses (one port for two receivers) is shown in its own
 * words, with the panel open and the typed port kept.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { AxiosError } from 'axios';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { useAuthStore } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import CollectorPage from '../CollectorPage';

vi.setConfig({ testTimeout: 20_000 });

const oldAdapter = api.defaults.adapter;
const oldHasPermission = useAuthStore.getState().hasPermission;
let sent: Array<Record<string, unknown>>;
let refusal: { status: number; error: Record<string, unknown> } | null;
const config = {
  snmp_enabled: false, snmp_port: 162, snmp_community: '', snmp_community_set: false, syslog_enabled: true, syslog_port: 514,
  netflow_enabled: false, netflow_port: 2055, log_retention_days: 30, flow_retention_days: 7, allowed_source_ips: ['10.1.0.0/16'],
};

beforeEach(() => {
  sent = [];
  refusal = null;
  useAuthStore.setState({ hasPermission: () => true });
  api.defaults.adapter = async (c: InternalAxiosRequestConfig) => {
    const reply = (data: unknown, code = 200) => ({ config: c, data, status: code, statusText: '', headers: {} }) as AxiosResponse;
    if (c.method === 'put') {
      sent.push(JSON.parse(String(c.data)));
      if (refusal) throw new AxiosError('refused', 'ERR_BAD_REQUEST', c, null, reply({ error: { code: refusal.status, ...refusal.error } }, refusal.status));
      return reply({});
    }
    return /\/collector\/config$/.test(String(c.url)) ? reply(config) : demoAxiosAdapter(c);
  };
});
afterEach(() => {
  api.defaults.adapter = oldAdapter;
  useAuthStore.setState({ hasPermission: oldHasPermission });
});

/** Opens the settings and types the syslog port (the second of the three). */
async function typeSyslogPort(user: ReturnType<typeof userEvent.setup>, port: string) {
  renderWithProviders(<CollectorPage />);
  await screen.findByRole('switch', { name: 'Syslog receiver' });
  await user.click(screen.getByRole('button', { name: 'Configure' }));
  const field = screen.getByRole('spinbutton', { name: 'Port: Syslog' });
  await user.clear(field);
  await user.type(field, port);
  return field;
}

it.each(['70000', '65536'])('a port of %s is not saved: the text and its message stay', async (port) => {
  const user = userEvent.setup();
  const field = await typeSyslogPort(user, port);
  await user.click(screen.getByRole('button', { name: 'Save configuration' }));
  expect(field).toHaveValue(Number(port));
  expect(field).toBeInvalid();
  expect(sent).toEqual([]);
  expect(screen.queryByText('Collector settings saved')).not.toBeInTheDocument();
  await user.clear(field);
  await user.type(field, '1514');
  await user.click(screen.getByRole('button', { name: 'Save configuration' }));
  await waitFor(() => expect(sent).toEqual([{ syslog_port: 1514 }]));
});

it.each([
  ['one port for two receivers', { status: 400, error: { message: 'Two of the receivers have the same port; each needs its own.' } }, /each needs its own/],
  ['a port outside the range', { status: 422, error: { message: 'Validation error', details: [{ field: 'body.syslog_port', message: 'Input should be less than or equal to 65535', type: 'less_than_equal' }] } }, /less than or equal to 65535/],
])('says in words why the server refused %s, and keeps what was typed', async (_what, answer, words) => {
  refusal = answer;
  const user = userEvent.setup();
  const field = await typeSyslogPort(user, '2055');
  await user.click(screen.getByRole('button', { name: 'Save configuration' }));
  expect((await screen.findAllByText(words)).length).toBeGreaterThan(0);
  expect(sent).toEqual([{ syslog_port: 2055 }]);
  expect(field).toBeInTheDocument();
  expect(field).toHaveValue(2055);
  expect(screen.queryByText('Collector settings saved')).not.toBeInTheDocument();
});
