// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Every way to the live wall of the Cameras page gets there. On the List tab
 * "Live wall", the bulk "Open in live wall" and a saved view changed only the
 * address; with the wall already open a saved view changed nothing; and "Save
 * view" of a wall that fills itself saved 0 cameras.
 */
import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';
import { Route, Routes, useLocation } from 'react-router-dom';
import { beforeEach, expect, it } from 'vitest';
import { renderWithProviders } from '@/test-utils';
import CamerasPage from '../CamerasPage';
import { signIn, stubApi } from './camerasApiStub';

const cameras = Array.from({ length: 21 }, (_, i) => ({
  id: `cam-${i + 1}`, name: `Camera ${String(i + 1).padStart(2, '0')}`, status: 'online', vendor: 'hikvision', model: 'DS-2CD', ip_address: `198.51.100.${i + 1}`, has_ptz: false, has_audio: false,
}));
const views = [
  { id: 'v1', name: 'Entrances', layout: '2x2', camera_ids: ['cam-3', 'cam-5'], is_owner: true, is_shared: false },
  { id: 'v2', name: 'Yard', layout: '3x3', camera_ids: ['cam-7'], is_owner: true, is_shared: false },
];
let stub: ReturnType<typeof stubApi>;

beforeEach(() => {
  signIn();
  stub = stubApi({
    '/cameras/': { items: cameras, total: 21 },
    '/cameras': { items: cameras, total: 21 },
    '/cameras/groups/': { items: [] },
    '/cameras/views/': { items: views },
    'POST /cameras/views/': { id: 'v3' },
  });
});

const Where = () => { const l = useLocation(); return <output data-testid="where">{l.pathname + l.search}</output>; };
const show = (path: string) => renderWithProviders(
  <><Where /><Routes><Route path="/cameras" element={<CamerasPage />} /><Route path="/cameras/list" element={<CamerasPage />} /></Routes></>,
  { initialPath: path },
);
const onWall = () => screen.queryAllByTitle(/^Camera \d\d$/).filter((el) => el.tagName === 'SPAN' && el.closest('[draggable]')).map((el) => el.textContent);
const loadView = async (name: string) => {
  const menu = await screen.findByRole('button', { name: /^Views/ });
  await act(async () => { fireEvent.keyDown(menu, { key: 'Enter' }); });
  await act(async () => { fireEvent.click(await screen.findByRole('menuitem', { name: new RegExp(name) })); });
};

it('Live wall opens the wall from the List tab', async () => {
  show('/cameras/list');
  await screen.findAllByRole('checkbox', { name: /^Select (?!all)/ });
  fireEvent.click(screen.getByRole('button', { name: 'Live wall' }));
  await waitFor(() => expect(onWall()).toHaveLength(16));
  expect(screen.getByTestId('where')).toHaveTextContent('/cameras?view=live');
});

it('the bulk action opens the wall with the picked cameras', async () => {
  show('/cameras/list');
  const boxes = await screen.findAllByRole('checkbox', { name: /^Select (?!all)/ });
  fireEvent.click(boxes[1]);
  fireEvent.click(boxes[3]);
  fireEvent.click(await screen.findByRole('button', { name: /Open in live wall/i }));
  await waitFor(() => expect(onWall()).toEqual(['Camera 02', 'Camera 04']));
  expect(screen.getByTestId('where')).toHaveTextContent('/cameras?view=live&cameras=cam-2%2Ccam-4');
});

it('a saved view opens from the List tab, and another one replaces it on the open wall', async () => {
  show('/cameras/list');
  await screen.findAllByRole('checkbox', { name: /^Select (?!all)/ });
  await loadView('Entrances');
  await waitFor(() => expect(onWall()).toEqual(['Camera 03', 'Camera 05']));
  expect(screen.getByRole('button', { name: 'Fill (4)' })).toBeInTheDocument();
  await loadView('Yard');
  await waitFor(() => expect(onWall()).toEqual(['Camera 07']));
  expect(screen.getByRole('button', { name: 'Fill (9)' })).toBeInTheDocument();
});

it('Save view saves the cameras of a wall that fills itself, and the wall keeps filling itself', async () => {
  show('/cameras?view=live');
  await waitFor(() => expect(onWall()).toHaveLength(16));
  fireEvent.click(screen.getByRole('button', { name: /Save view/i }));
  const dialog = await screen.findByRole('dialog');
  expect(within(dialog).getByText(/16 cameras/)).toBeInTheDocument();
  fireEvent.change(within(dialog).getByRole('textbox'), { target: { value: 'All' } });
  fireEvent.click(within(dialog).getByRole('button', { name: /Save view/i }));
  const saved = () => stub.writes().filter((s) => s.url === '/cameras/views/');
  await waitFor(() => expect(saved()).toHaveLength(1));
  expect((saved()[0].body as { camera_ids: string[] }).camera_ids).toEqual(cameras.slice(0, 16).map((c) => c.id));
  expect(screen.getByTestId('where').textContent).toBe('/cameras?view=live');
});
