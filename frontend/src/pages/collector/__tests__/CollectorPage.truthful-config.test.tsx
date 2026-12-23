// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Page review of 2026-12-21. The allowed-sources box borrowed the login whitelist's words, "leave empty for no
 * restrictions", while an empty list refuses every device. Close kept the edits, showed the stored values again and
 * the next Save sent the unseen ones. Without the permission to read it, the collector looked switched off.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { useAuthStore } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import CollectorPage from '../CollectorPage';

// Whole pages and dialogs are filled in: more than the default 5 s on a busy machine.
vi.setConfig({ testTimeout: 20_000 });

const oldAdapter = api.defaults.adapter;
const oldHasPermission = useAuthStore.getState().hasPermission;
let answers: Array<[RegExp, unknown]>;
let sent: Array<Record<string, unknown>>;
let asked: string[];
const config = {
  snmp_enabled: false, snmp_port: 162, snmp_community: 'lab-community', syslog_enabled: true, syslog_port: 514,
  netflow_enabled: false, netflow_port: 2055, log_retention_days: 30, flow_retention_days: 7, allowed_source_ips: ['10.1.0.0/16'],
};
const status = { services: { snmp_trap: { running: false, port: null }, syslog: { running: true, port: 514, rejected: 0 }, netflow: { running: false, port: null } } };

beforeEach(() => {
  sent = [];
  asked = [];
  answers = [[/\/collector\/config$/, config], [/\/collector\/status$/, status]];
  useAuthStore.setState({ hasPermission: () => true });
  api.defaults.adapter = async (c: InternalAxiosRequestConfig) => {
    const make = (data: unknown, code = 200) => ({ config: c, data, status: code, statusText: '', headers: {} }) as AxiosResponse;
    asked.push(String(c.url));
    if (c.method === 'put') {
      sent.push(JSON.parse(String(c.data)));
      return make({});
    }
    const hit = answers.find(([re]) => re.test(String(c.url)));
    if (typeof hit?.[1] === 'number') throw Object.assign(new Error('failed'), { isAxiosError: true, config: c, response: make({ detail: 'x' }, hit[1]) });
    return hit ? make(hit[1]) : demoAxiosAdapter(c);
  };
});
afterEach(() => {
  api.defaults.adapter = oldAdapter;
  useAuthStore.setState({ hasPermission: oldHasPermission });
});

const openConfigure = async (user: ReturnType<typeof userEvent.setup>) => {
  await screen.findByRole('switch', { name: 'Syslog receiver' });
  await user.click(screen.getByRole('button', { name: 'Configure' }));
};

it('says an empty list of allowed sources accepts nothing', async () => {
  const user = userEvent.setup();
  renderWithProviders(<CollectorPage />);
  await openConfigure(user);
  expect(screen.getByRole('textbox', { name: 'Allowed sources' })).toHaveValue('10.1.0.0/16');
  expect(screen.getByText(/Empty: nothing is accepted/)).toBeInTheDocument();
  expect(screen.queryByText(/no restrictions/i)).toBeNull();
});

it('warns while a receiver is on and no source is allowed, and shows the packets it refused', async () => {
  answers = [
    [/\/collector\/config$/, { ...config, allowed_source_ips: [] }],
    [/\/collector\/status$/, { services: { ...status.services, syslog: { running: true, port: 514, rejected: 12 } } }],
  ];
  renderWithProviders(<CollectorPage />);
  expect(await screen.findByText(/every packet is refused/)).toBeInTheDocument();
  expect(screen.getByText('12 packets refused')).toBeInTheDocument();
});

it('Close drops the edits: opened again it shows what is stored, and a save sends only what is on screen', async () => {
  const user = userEvent.setup();
  renderWithProviders(<CollectorPage />);
  await openConfigure(user);
  await user.clear(screen.getByRole('textbox', { name: 'Allowed sources' }));
  await user.type(screen.getByLabelText('Community'), 'typed-then-left');
  await user.click(screen.getByRole('button', { name: 'Close' }));
  await openConfigure(user);
  expect(screen.getByRole('textbox', { name: 'Allowed sources' })).toHaveValue('10.1.0.0/16');
  await user.clear(screen.getByRole('spinbutton', { name: 'Log retention (days)' }));
  await user.type(screen.getByRole('spinbutton', { name: 'Log retention (days)' }), '45');
  await user.click(screen.getByRole('button', { name: 'Save configuration' }));
  await waitFor(() => expect(sent).toHaveLength(1));
  expect(sent[0]).toEqual({ log_retention_days: 45 });
});

it('keeps the line breaks while typing, and sends a clean list', async () => {
  const user = userEvent.setup();
  renderWithProviders(<CollectorPage />);
  await openConfigure(user);
  const box = screen.getByRole('textbox', { name: 'Allowed sources' });
  await user.clear(box);
  await user.type(box, '10.2.0.0/16{Enter}{Enter}10.3.0.5, ');
  expect(box).toHaveValue('10.2.0.0/16\n\n10.3.0.5, ');
  await user.click(screen.getByRole('button', { name: 'Save configuration' }));
  await waitFor(() => expect(sent).toHaveLength(1));
  expect(sent[0]).toEqual({ allowed_source_ips: ['10.2.0.0/16', '10.3.0.5'] });
});

it('never puts the stored community in the page', async () => {
  const user = userEvent.setup();
  renderWithProviders(<CollectorPage />);
  await openConfigure(user);
  expect(screen.getByLabelText('Community')).toHaveValue('');
  expect(screen.getByText(/leave blank to keep/i)).toBeInTheDocument();
});

it.each([
  ['a stored one, masked', { snmp_community: '***', snmp_community_set: true }, 'Stored', /leave blank to keep/i],
  ['none', { snmp_community: '', snmp_community_set: false }, 'None', /accepted with any community/],
  ['a stored one, from an older server', { snmp_community: 'lab-community' }, 'Stored', /leave blank to keep/i],
])('says whether a community is stored: %s', async (_name, fields, placeholder, help) => {
  answers = [[/\/collector\/config$/, { ...config, ...fields }], [/\/collector\/status$/, status]];
  const user = userEvent.setup();
  renderWithProviders(<CollectorPage />);
  await openConfigure(user);
  const box = screen.getByLabelText('Community');
  expect(box).toHaveValue('');
  expect(box).toHaveAttribute('placeholder', placeholder);
  expect(screen.getByText(help)).toBeInTheDocument();
  await user.type(screen.getByRole('spinbutton', { name: 'Log retention (days)' }), '5');
  await user.click(screen.getByRole('button', { name: 'Save configuration' }));
  await waitFor(() => expect(sent).toHaveLength(1));
  expect(sent[0]).not.toHaveProperty('snmp_community');
});

it('without the permission: no switches, no Configure, no "Stopped", and no refused requests', async () => {
  useAuthStore.setState({ hasPermission: () => false });
  renderWithProviders(<CollectorPage />);
  expect(await screen.findByText(/permission to manage the collector/)).toBeInTheDocument();
  expect(screen.queryByRole('switch')).toBeNull();
  expect(screen.queryByText('Stopped')).toBeNull();
  expect(screen.queryByRole('button', { name: 'Configure' })).toBeNull();
  expect(asked.some((u) => /\/collector\/(config|status)$/.test(u))).toBe(false);
});

it('a status that could not be read is "Unknown", not "Stopped"', async () => {
  answers = [[/\/collector\/config$/, config], [/\/collector\/status$/, 503]];
  renderWithProviders(<CollectorPage />);
  expect(await screen.findAllByText('Unknown')).toHaveLength(3);
  expect(screen.queryByText('Stopped')).toBeNull();
});

it('a receiver that is on but not listening says so, and the empty list names its hour', async () => {
  answers = [
    [/\/collector\/config$/, { ...config, snmp_enabled: true }], [/\/collector\/status$/, status],
    [/\/collector\/logs$/, { logs: [], total: 0, page: 1, size: 50, pages: 0 }],
  ];
  renderWithProviders(<CollectorPage />);
  expect(await screen.findByText('On, but not listening')).toBeInTheDocument();
  expect(await screen.findByText('No events in the last hour')).toBeInTheDocument();
});
