// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Recording templates, UI walk 2026-12-22: a new template always records all day, every day, whatever its name, and
 * nothing said so; and "Apply" replaced the schedules of all selected cameras at once, without a question.
 */
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { beforeEach, expect, it } from 'vitest';
import { makeTestQueryClient, renderWithProviders } from '@/test-utils';
import CamerasPage from '../CamerasPage';
import { templateToRecordingSchedule } from '../recordingTemplates';
import { settle, signIn, Status, stubApi } from './camerasApiStub';

const cameras = ['Front door', 'Yard'].map((name, i) => ({
  id: `11111111-0000-4000-8000-00000000000${i + 1}`, name, site_id: 'site-a', status: 'online', vendor: 'hikvision', ip_address: `198.51.100.${i + 7}`,
}));
const WEEK = ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun'];
const templates = [
  { id: 't1', name: 'Night watch', schedule: { type: 'continuous', days: WEEK, start: '00:00', end: '23:59' } },
  { id: 't2', name: 'Office', schedule: { type: 'motion', days: WEEK.slice(0, 5), start: '07:00', end: '19:00' } },
  { id: 't3', name: 'Doors', schedule: { days: [{ id: 6, time_blocks: [{ begin_time: '08:00', end_time: '12:00', record_type: 'alarm' }, { begin_time: '14:00', end_time: '18:00', record_type: 'alarm' }] }] } },
];
let stub: ReturnType<typeof stubApi>;
const puts = () => stub.sent.filter((s) => s.method === 'PUT');

beforeEach(() => {
  signIn();
  stub = stubApi({
    '/cameras': { items: cameras, total: cameras.length },
    '/cameras/recording-templates/': templates,
    '/cameras/health/fleet': { total_cameras: 2, cameras: [] },
  });
});

const show = () => renderWithProviders(<CamerasPage />, { initialPath: '/cameras?view=health', routePath: '/cameras' });
const row = async (name: string) => (await screen.findByText(name)).closest('div.flex') as HTMLElement;

it('each template says when it records, from the schedule it holds', async () => {
  show();
  expect(within(await row('Night watch')).getByText('Records continuously, every day, all day')).toBeInTheDocument();
  expect(within(await row('Office')).getByText('Records on motion, Monday to Friday, 07:00 to 19:00')).toBeInTheDocument();
  expect(within(await row('Doors')).getByText('Records on alarms, Sat, 08:00 to 12:00, 14:00 to 18:00')).toBeInTheDocument();
});

it('the dialog for a new template says what it will record, and that is what is stored', async () => {
  show();
  fireEvent.click(await screen.findByRole('button', { name: 'New template' }));
  const dialog = await screen.findByRole('dialog');
  expect(within(dialog).getByText(/^Records continuously, every day, all day\./)).toBeInTheDocument();
  fireEvent.change(within(dialog).getByRole('textbox', { name: 'Template name' }), { target: { value: 'Only at night' } });
  fireEvent.click(within(dialog).getByRole('button', { name: 'Create' }));
  await waitFor(() => expect(stub.sent.find((s) => s.method === 'POST' && s.url === '/cameras/recording-templates/')?.body).toMatchObject({
    name: 'Only at night', schedule: { type: 'continuous', days: WEEK, start: '00:00', end: '23:59' },
  }));
});

async function selectBothAndApply(template: string, queryClient = makeTestQueryClient()) {
  renderWithProviders(<CamerasPage />, { initialPath: '/cameras', routePath: '/cameras', queryClient });
  await screen.findAllByText('Front door');
  fireEvent.click(screen.getByRole('button', { name: 'Select' }));
  for (const c of cameras) fireEvent.click(await screen.findByRole('checkbox', { name: new RegExp(c.name) }));
  fireEvent.click(screen.getByRole('button', { name: 'Health' }));
  fireEvent.click(within(await row(template)).getByRole('button', { name: 'Apply to 2 selected' }));
}

it('asks before it replaces the schedules, and says what they become', async () => {
  await selectBothAndApply('Office');
  const dialog = await screen.findByRole('alertdialog');
  expect(puts()).toHaveLength(0);
  expect(dialog).toHaveTextContent('Records on motion, Monday to Friday, 07:00 to 19:00.');
  expect(dialog).toHaveTextContent('The other days keep the schedule they have.');
  expect(dialog).toHaveTextContent('Front door');
  expect(dialog).toHaveTextContent('Yard');
  fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
  await settle(50);
  expect(puts()).toHaveLength(0);

  fireEvent.click(screen.getAllByRole('button', { name: 'Apply to 2 selected' })[1]);
  fireEvent.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Replace schedules' }));
  await waitFor(() => expect(puts().map((p) => p.url).sort()).toEqual(cameras.map((c) => `/cameras/${c.id}/recording-schedule`)));
  expect(puts()[0].body).toMatchObject({ enabled: true, days: [1, 2, 3, 4, 5].map((id) => ({ id, time_blocks: [{ begin_time: '07:00', end_time: '19:00', record_type: 'motion' }] })) });
  expect((await screen.findAllByText('Schedule applied to 2 cameras')).length).toBeGreaterThan(0);
});

it('lets go of the schedules the cameras had: their own form showed them, and a save there brought them back', async () => {
  const queryClient = makeTestQueryClient();
  // As in the app, where a form that was closed keeps what it read for a while.
  queryClient.setDefaultOptions({ queries: { retry: false, gcTime: Infinity } });
  const keys = cameras.map((c) => ['cameras', c.id, 'recording-schedule']);
  keys.forEach((key) => queryClient.setQueryData(key, { data: { enabled: false, days: [] } }));
  await selectBothAndApply('Office', queryClient);
  const read = () => keys.map((key) => queryClient.getQueryState(key)?.isInvalidated);
  fireEvent.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Replace schedules' }));
  await screen.findAllByText('Schedule applied to 2 cameras');
  expect(read()).toEqual([true, true]);
});

it('says how many failed, and why', async () => {
  stub.answers[`PUT /cameras/${cameras[1].id}/recording-schedule`] = new Status(502, { detail: 'Failed to update recording schedule' });
  await selectBothAndApply('Office');
  fireEvent.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Replace schedules' }));
  expect((await screen.findAllByText('Schedule applied to 1 of 2 cameras, 1 failed')).length).toBeGreaterThan(0);
  expect(screen.getAllByText('Failed to update recording schedule').length).toBeGreaterThan(0);
});

it('sends the days as the API counts them: id from 1, day from 0, Monday first', () => {
  const blocks = [{ start: '08:00', end: '12:00', type: 'motion' }];
  const days = (schedule: Record<string, unknown>) => templateToRecordingSchedule(schedule).days.map((d) => d.id);
  expect(days({ days: [{ id: 1, blocks }, { id: 7, blocks }] })).toEqual([1, 7]);
  expect(days({ days: [{ day: 0, blocks }, { day: 6, blocks }] })).toEqual([1, 7]);
  expect(days({ days: ['sat', 'sun'] })).toEqual([6, 7]);
});
