// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Holding a PTZ button moves the camera, letting go stops it, and nothing else
 * sends a command. Both pads (the camera's PTZ tab and the live view) used
 * mouse handlers only: moving the pointer across the pad sent a Stop, the
 * keyboard sent nothing, a touch sent the move and the Stop together (with no
 * order between them, so the camera could keep turning), and a press that ended
 * any other way than a mouse-up over the page was never stopped.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { act, cleanup, fireEvent, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { useAuthStore, type User } from '@/stores/authStore';
import { useUIStore } from '@/stores';
import { renderWithProviders } from '@/test-utils';
import CameraDetailPage from '@/pages/cameras/CameraDetailPage';
import { CameraLiveViewModal } from '../CameraLiveViewModal';

const CAMERA_ID = '0f6c1a52-6d1e-4a4b-9b55-1d2f3c4b5a69';
const camera = {
  id: CAMERA_ID, name: 'Dock', status: 'online' as const, vendor: 'hikvision', model: 'DS-2DE',
  ip_address: '198.51.100.20', has_ptz: true, has_audio: false, has_two_way_audio: false, is_recording: false,
};
const oldAdapter = api.defaults.adapter;

/** PTZ actions in the order the page sent them. */
const sent: string[] = [];
/** Answers a PTZ request that is still open. */
let open: { action: string; answer: (status?: number) => void }[] = [];
/** When set, PTZ requests stay open until the test answers them. */
let hold = false;

function reply(config: InternalAxiosRequestConfig, status: number, data: unknown): AxiosResponse {
  const response = { config, data, status, statusText: String(status), headers: {} } as AxiosResponse;
  if (status >= 400) throw Object.assign(new Error('Request failed'), { isAxiosError: true, response, config });
  return response;
}

beforeEach(() => {
  sent.length = 0;
  open = [];
  hold = false;
  useAuthStore.setState({
    user: { id: 'u', username: 'u', organization_id: 'o', role: 'operator', is_active: true, permissions: ['cameras.view', 'cameras.ptz'], roles: ['operator'] } as unknown as User,
    isAuthenticated: true,
  });
  api.defaults.adapter = async (config) => {
    if (config.method === 'post' && config.url === `/cameras/${CAMERA_ID}/ptz`) {
      const action = String((config.params as { action: string }).action);
      sent.push(action);
      if (!hold) return reply(config, 200, { success: true });
      const status = await new Promise<number>((resolve) => open.push({ action, answer: (s = 200) => resolve(s) }));
      return reply(config, status, status < 400 ? { success: true } : { detail: 'The camera refused the PTZ command' });
    }
    if (config.url === `/cameras/${CAMERA_ID}`) return reply(config, 200, camera);
    if (config.url === `/cameras/${CAMERA_ID}/ptz/presets`) return reply(config, 200, { items: [{ id: 2, name: 'Gate' }] });
    if (config.url === `/cameras/${CAMERA_ID}/ptz/tours`) return reply(config, 200, []);
    return reply(config, 200, {});
  };
});

afterEach(() => {
  cleanup();
  useUIStore.setState({ readOnlyMode: false });
  api.defaults.adapter = oldAdapter;
});

const pads = {
  'PTZ tab': () => renderWithProviders(<CameraDetailPage />, {
    initialPath: `/cameras/${CAMERA_ID}/ptz`,
    routePath: '/cameras/:id/:tab',
  }),
  'live view': () => renderWithProviders(<CameraLiveViewModal camera={camera} open onOpenChange={() => {}} />),
};

// What a browser sends for each kind of press: pointer events, and for a mouse the mouse events with them.
const mouse = { pointerId: 1, pointerType: 'mouse', button: 0, isPrimary: true };
const touch = { pointerId: 7, pointerType: 'touch', button: 0, isPrimary: true };
const down = (el: Element) => { fireEvent.pointerDown(el, mouse); fireEvent.mouseDown(el, { button: 0 }); };
const up = (el: Element) => { fireEvent.pointerUp(el, mouse); fireEvent.mouseUp(el, { button: 0 }); };
const settle = () => act(async () => { await new Promise((r) => setTimeout(r, 0)); });
const answer = async (i: number, status?: number) => { await waitFor(() => expect(open.length).toBeGreaterThan(i)); await act(async () => open[i].answer(status)); };

describe.each(Object.entries(pads))('PTZ hold on the %s', (_name, renderPad) => {
  const button = (name: string | RegExp) => screen.findByRole('button', { name });

  it('sends nothing when the pointer only passes over the pad', async () => {
    renderPad();
    for (const name of ['Pan up', 'Pan left', 'Zoom in']) {
      const b = await button(name);
      fireEvent.pointerEnter(b, mouse); fireEvent.mouseEnter(b);
      fireEvent.pointerLeave(b, mouse); fireEvent.mouseLeave(b);
      fireEvent.pointerUp(b, mouse); fireEvent.mouseUp(b);
    }
    await settle();
    expect(sent).toEqual([]);
  });

  it('moves while the mouse button is held and stops once when it is let go', async () => {
    renderPad();
    const b = await button('Pan left');
    down(b);
    await settle();
    expect(sent).toEqual(['left']);
    up(b);
    fireEvent.mouseLeave(b);
    await settle();
    expect(sent).toEqual(['left', 'stop']);
  });

  it('ignores the right mouse button', async () => {
    renderPad();
    const b = await button('Pan left');
    fireEvent.pointerDown(b, { ...mouse, button: 2 }); fireEvent.mouseDown(b, { button: 2 });
    fireEvent.pointerUp(b, { ...mouse, button: 2 }); fireEvent.mouseUp(b, { button: 2 });
    await settle();
    expect(sent).toEqual([]);
  });

  it('moves while a finger holds the button, and stops when it lifts', async () => {
    renderPad();
    const b = await button('Zoom in');
    fireEvent.pointerDown(b, touch);
    await settle();
    expect(sent).toEqual(['zoom_in']);
    fireEvent.pointerUp(b, touch);
    await settle();
    expect(sent).toEqual(['zoom_in', 'stop']);
  });

  it('on a very short tap, sends the Stop only after the camera answered the move', async () => {
    hold = true;
    renderPad();
    const b = await button('Pan up');
    down(b); up(b);
    await settle();
    expect(sent).toEqual(['up']);
    await answer(0);
    await waitFor(() => expect(sent).toEqual(['up', 'stop']));
  });

  it('sends a Stop that waits for its move at once when the page is closed, and only once', async () => {
    hold = true;
    renderPad();
    const b = await button('Pan up');
    down(b); up(b);
    await settle();
    expect(sent).toEqual(['up']);
    fireEvent(window, new Event('pagehide'));
    await settle();
    expect(sent).toEqual(['up', 'stop']);
    await answer(0);
    await answer(1);
    await settle();
    expect(sent).toEqual(['up', 'stop']);
  });

  it('stops when the pad and then the page are closed before the move is answered', async () => {
    hold = true;
    const { unmount } = renderPad();
    const b = await button('Pan up');
    down(b); up(b);
    await settle();
    unmount();
    await settle();
    expect(sent).toEqual(['up']);
    fireEvent(window, new Event('pagehide'));
    await settle();
    expect(sent).toEqual(['up', 'stop']);
    await answer(0);
    await answer(1);
    fireEvent(window, new Event('pagehide'));
    await settle();
    expect(sent).toEqual(['up', 'stop']);
  });

  it('stops when the page is closed while a button is held', async () => {
    renderPad();
    down(await button('Pan left'));
    await settle();
    fireEvent(window, new Event('pagehide'));
    await settle();
    expect(sent).toEqual(['left', 'stop']);
  });

  it('still sends the Stop when the move failed: the camera may have started', async () => {
    hold = true;
    renderPad();
    const b = await button('Pan up');
    down(b); up(b);
    await answer(0, 502);
    await waitFor(() => expect(sent).toEqual(['up', 'stop']));
  });

  it.each([['Enter', 'Enter'], ['Space', ' ']])('moves while %s is held (key repeat ignored) and stops on key up', async (_k, key) => {
    renderPad();
    const b = await button('Pan right');
    b.focus();
    fireEvent.keyDown(b, { key });
    fireEvent.keyDown(b, { key, repeat: true });
    fireEvent.keyDown(b, { key, repeat: true });
    await settle();
    expect(sent).toEqual(['right']);
    fireEvent.keyUp(b, { key });
    await settle();
    expect(sent).toEqual(['right', 'stop']);
  });

  it('stops when the focus leaves the button while a key is held', async () => {
    renderPad();
    const b = await button('Pan right');
    b.focus();
    fireEvent.keyDown(b, { key: 'Enter' });
    fireEvent.blur(b);
    await settle();
    expect(sent).toEqual(['right', 'stop']);
  });

  it.each([
    ['the browser takes the pointer away', (b: Element) => fireEvent.pointerCancel(b, touch)],
    ['the pointer capture is lost', (b: Element) => fireEvent.lostPointerCapture(b, touch)],
    ['the finger lifts outside the button', () => fireEvent.pointerUp(document.body, touch)],
    ['the window loses focus', () => fireEvent.blur(window)],
    ['read-only mode comes on', () => act(() => useUIStore.setState({ readOnlyMode: true }))],
  ])('stops when %s', async (_why, lose) => {
    renderPad();
    const b = await button('Pan down');
    down(b);
    fireEvent.pointerUp(b, mouse); fireEvent.mouseUp(b);
    await settle();
    sent.length = 0;

    fireEvent.pointerDown(b, touch); fireEvent.mouseDown(b, { button: 0 });
    await settle();
    expect(sent).toEqual(['down']);
    lose(b);
    await settle();
    expect(sent).toEqual(['down', 'stop']);
  });

  it('stops when the pad goes away while a button is held', async () => {
    const view = renderPad();
    down(await button('Pan down'));
    await settle();
    view.unmount();
    await settle();
    expect(sent).toEqual(['down', 'stop']);
  });

  it('a second press waits for the Stop of the first, so no late Stop ends it', async () => {
    hold = true;
    renderPad();
    const left = await button('Pan left');
    const right = await button('Pan right');
    down(left); up(left);
    down(right);
    await settle();
    expect(sent).toEqual(['left']);
    await answer(0);
    await waitFor(() => expect(sent).toEqual(['left', 'stop']));
    await answer(1);
    await waitFor(() => expect(sent).toEqual(['left', 'stop', 'right']));
    up(right);
    await answer(2);
    await waitFor(() => expect(sent).toEqual(['left', 'stop', 'right', 'stop']));
  });

  it('in read-only mode no press sends anything', async () => {
    useUIStore.setState({ readOnlyMode: true });
    renderPad();
    const b = await button('Pan left');
    down(b); fireEvent.mouseLeave(b); up(b);
    fireEvent.keyDown(b, { key: 'Enter' }); fireEvent.keyUp(b, { key: 'Enter' });
    await settle();
    expect(sent).toEqual([]);
  });

  it('the Stop button works on its own, also in read-only mode', async () => {
    useUIStore.setState({ readOnlyMode: true });
    renderPad();
    const stop = await button('Stop');
    expect(stop).toBeEnabled();
    fireEvent.click(stop);
    await waitFor(() => expect(sent).toEqual(['stop']));
  });

  it('a Stop pressed while a preset request is open is sent again after it: the first may have arrived too early', async () => {
    hold = true;
    renderPad();
    fireEvent.click(await button(/Gate/));
    await waitFor(() => expect(sent).toEqual(['preset']));
    fireEvent.click(await button('Stop'));
    await settle();
    expect(sent).toEqual(['preset', 'stop']);
    await answer(1);
    await settle();
    expect(sent).toEqual(['preset', 'stop']);
    // Pressed after the Stop, so it goes last.
    fireEvent.click(await button(/Gate/));
    await answer(0);
    await waitFor(() => expect(sent).toEqual(['preset', 'stop', 'stop']));
    await answer(2);
    await waitFor(() => expect(sent).toEqual(['preset', 'stop', 'stop', 'preset']));
    await answer(3);
    await settle();
    expect(sent).toHaveLength(4);
  });

  it('a Stop drops a preset that was still waiting its turn', async () => {
    hold = true;
    renderPad();
    const gate = await button(/Gate/);
    fireEvent.click(gate);
    await waitFor(() => expect(sent).toEqual(['preset']));
    fireEvent.click(gate);
    fireEvent.click(await button('Stop'));
    await answer(0);
    await answer(1);
    await waitFor(() => expect(sent).toEqual(['preset', 'stop', 'stop']));
    await answer(2);
    await settle();
    expect(sent).toHaveLength(3);
  });

  it('a Stop with nothing open is sent exactly once', async () => {
    hold = true;
    renderPad();
    fireEvent.click(await button('Stop'));
    await settle();
    await answer(0);
    await settle();
    expect(sent).toEqual(['stop']);
  });
});
