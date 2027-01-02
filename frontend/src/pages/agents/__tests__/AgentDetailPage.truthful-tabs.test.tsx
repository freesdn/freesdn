// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Page review of 2026-12-21: saving "Offline alerts" deleted the agent's webhook, tabs whose read failed or had not
 * answered said there was nothing, the counts were the size of one page, and "All succeeded" stood over zero runs.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import { AgentDetailPage } from '../AgentDetailPage';

const oldAdapter = api.defaults.adapter;
const PENDING = Symbol('pending');
let answers: Array<[RegExp, unknown]>;
let sent: Array<Record<string, unknown>>;
let asked: Array<{ url: string; params: Record<string, unknown> }>;

beforeEach(() => {
  answers = [];
  sent = [];
  asked = [];
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const url = String(config.url);
    const make = (data: unknown, status = 200) => ({ config, data, status, statusText: '', headers: {} }) as AxiosResponse;
    asked.push({ url, params: (config.params ?? {}) as Record<string, unknown> });
    if (config.method === 'patch' || config.method === 'put') {
      sent.push(JSON.parse(String(config.data)));
      return make({});
    }
    const hit = answers.find(([re]) => re.test(url));
    if (hit?.[1] === PENDING) return new Promise(() => undefined);
    if (typeof hit?.[1] === 'number') throw Object.assign(new Error('failed'), { isAxiosError: true, config, response: make({ detail: 'x' }, hit[1]) });
    if (typeof hit?.[1] === 'function') return make((hit[1] as (old: unknown) => unknown)((await demoAxiosAdapter(config)).data));
    return hit ? make(hit[1]) : demoAxiosAdapter(config);
  };
});
afterEach(() => { api.defaults.adapter = oldAdapter; });

const open = (tab = '') =>
  renderWithProviders(<AgentDetailPage />, { initialPath: `/agents/agent-hq${tab && `/${tab}`}`, routePath: tab ? '/agents/:id/:tab' : '/agents/:id' });
const card = (title: string) => screen.getByText(title).closest('.rounded-xl, .rounded-lg') as HTMLElement;
const run = (i: number, minutesAgo: number, status = 'completed') => ({
  id: `r-${i}`, schedule_id: 's', schedule_name: 'Nightly', agent_id: 'agent-hq', status, device_count: 1, duration_seconds: 5, error_message: null,
  started_at: new Date(Date.now() - minutesAgo * 60_000).toISOString(), completed_at: null,
});

it.each([[500, 'This page could not be loaded'], [404, 'Agent not found.']])('an agent page that answers %s has a heading and a way back', async (status, heading) => {
  answers = [[/\/agents\/agent-hq$/, status]];
  open();
  expect(await screen.findByRole('heading', { level: 1, name: heading }, { timeout: 8000 })).toBeInTheDocument();
  expect(screen.getByRole('link', { name: 'Back to agents' })).toHaveAttribute('href', '/agents');
}, 15_000);

it('saving the offline alerts keeps the webhook', async () => {
  const webhook = { url: '********' };
  answers = [[/\/agents\/agent-hq$/, (agent: object) => ({ ...agent, notification_channels: { email: { to: ['ops@example.com'] }, webhook } })]];
  const user = userEvent.setup();
  open();
  await user.click(await screen.findByRole('button', { name: 'Configure offline alerts' }));
  const dialog = await screen.findByRole('dialog');
  await user.clear(within(dialog).getByRole('textbox', { name: /Email recipients/ }));
  await user.type(within(dialog).getByRole('textbox', { name: 'Slack channel' }), '#net');
  await user.click(within(dialog).getByRole('button', { name: 'Save' }));
  await waitFor(() => expect(sent).toHaveLength(1));
  expect(sent[0].notification_channels).toEqual({ webhook, slack: { channel: '#net' } });
});

it.each([
  ['schedules', /\/schedules$/, /No schedules target this agent/],
  ['runs', /\/runs$/, /No runs recorded/],
  ['discoveries', /\/discoveries$/, /hasn't contributed any/],
  ['topology', /\/topology-edges$/, /No LLDP\/CDP edges/],
])('the %s tab does not say "none" while it reads or when the read failed', async (tab, url, empty) => {
  answers = [[url, PENDING]];
  const { unmount } = open(tab);
  expect(await screen.findByRole('status', { name: 'Loading…' })).toBeInTheDocument();
  expect(screen.queryByText(empty)).toBeNull();
  unmount();
  answers = [[url, 503]];
  open(tab);
  expect(await screen.findByRole('alert')).toBeInTheDocument();
  expect(screen.queryByText(empty)).toBeNull();
});

it('cards of a failed read say so instead of 0 and "All succeeded"', async () => {
  answers = [[/\/(runs|schedules|discoveries)$/, 503]];
  open();
  await screen.findByText('Runs (24h)');
  await waitFor(() => expect(screen.getAllByText('Could not be read')).toHaveLength(3));
  expect(screen.queryByText('All succeeded')).toBeNull();
});

it('asks for all the server gives, and marks a count at that limit', async () => {
  answers = [[/\/runs$/, Array.from({ length: 500 }, (_, i) => run(i, i))]];
  open();
  await waitFor(() => expect(within(card('Runs (24h)')).getByText('500+')).toBeInTheDocument());
  expect(asked.find((a) => /\/runs$/.test(a.url))?.params.limit).toBe(500);
  expect(asked.find((a) => /\/discoveries$/.test(a.url))?.params.limit).toBe(1000);
  expect(asked.find((a) => /\/topology-edges$/.test(a.url))?.params.limit).toBe(1000);
});

it('no run in a day is not "All succeeded"', async () => {
  answers = [[/\/runs$/, [run(1, 60 * 30)]]];
  open();
  expect(await screen.findByText('No runs in 24 h')).toBeInTheDocument();
  expect(screen.queryByText('All succeeded')).toBeNull();
});

it('names the site, and names a run result for a screen reader', async () => {
  answers = [[/\/runs$/, [run(1, 5), run(2, 9, 'failed')]]];
  const { unmount } = open();
  expect(await screen.findByRole('link', { name: 'HQ Campus' })).toBeInTheDocument();
  unmount();
  open('runs');
  expect(await screen.findByRole('img', { name: 'Completed' })).toBeInTheDocument();
  expect(screen.getByRole('img', { name: 'Failed' })).toBeInTheDocument();
});

it('an agent that could not be read says why', async () => {
  const answer = api.defaults.adapter as (config: InternalAxiosRequestConfig) => Promise<AxiosResponse>;
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    if (!/\/agents\/agent-hq$/.test(String(config.url))) return answer(config);
    throw Object.assign(new Error('failed'), { isAxiosError: true, config, response: { status: 403, data: { detail: 'No access to this site' } } });
  };
  open();
  expect(await screen.findByText('No access to this site')).toBeInTheDocument();
});

it('says that the times of the schedules are UTC', async () => {
  open('schedules');
  expect(await screen.findByRole('columnheader', { name: 'Cron (UTC)' })).toBeInTheDocument();
});
