// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { act } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { renderWithProviders } from '@/test-utils';
import { useWebSocket } from '../useWebSocket';

/** The app's connection to the server, driven by hand. */
class FakeSocket {
  static OPEN = 1;
  static all: FakeSocket[] = [];
  readyState = 1;
  sent: { type: string; subscriptions?: string[] }[] = [];
  onopen?: () => void;
  onmessage?: (event: { data: string }) => void;
  onclose?: () => void;
  constructor(readonly url: string) { FakeSocket.all.push(this); }
  send(text: string) { this.sent.push(JSON.parse(text)); }
  close() { this.readyState = 3; }
  /** As the server wraps what its event bus publishes. */
  event(event_type: string, payload: Record<string, unknown> = {}) {
    this.onmessage?.({ data: JSON.stringify({ type: 'event', event: { event_type, payload } }) });
  }
}

const NothingShown = (props: Parameters<typeof useWebSocket>[0]) => {
  useWebSocket(props);
  return null;
};

function connect(props: Parameters<typeof useWebSocket>[0] = {}) {
  const { queryClient } = renderWithProviders(<NothingShown {...props} />);
  const socket = FakeSocket.all[FakeSocket.all.length - 1];
  act(() => socket.onopen?.());
  const refreshed = vi.spyOn(queryClient, 'invalidateQueries');
  /** The lists that were marked as out of date once the collected messages were handled, in order. */
  const lists = () => {
    act(() => { vi.advanceTimersByTime(2_100); });
    return refreshed.mock.calls.map(([filters]) => String(filters?.queryKey?.[0]));
  };
  return { socket, lists };
}

describe('the live connection to the server', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    FakeSocket.all = [];
    vi.stubGlobal('WebSocket', FakeSocket);
    document.cookie = 'freesdn_csrf=test';
  });
  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
    document.cookie = 'freesdn_csrf=; expires=Thu, 01 Jan 1970 00:00:00 GMT';
  });

  it('asks for every kind of event it has an answer to', () => {
    const asked = connect().socket.sent.find((message) => message.type === 'subscribe')?.subscriptions;
    expect(asked).toEqual(expect.arrayContaining([
      'device.*', 'controller.*', 'discovery.*', 'alert.*', 'sla.*', 'pbx.*', 'camera.*', 'nvr.*', 'vpn.*',
      'network.*', 'gateway.*', 'fabric.*', 'backup.*', 'overlay.*', 'omada.*',
    ]));
  });

  it('reads each list again once, however many devices a sync reported', () => {
    const { socket, lists } = connect();
    for (let n = 0; n < 50; n += 1) socket.event('device.updated', { device_id: `d${n}` });
    expect(lists()).toEqual(['devices']);
  });

  it.each([
    ['controller.sync.completed', ['controllers', 'controller', 'controller-metadata', 'devices', 'switches', 'access-points', 'vlans', 'wifi-networks', 'port-profiles']],
    ['controller.sync.failed', ['controllers', 'controller', 'devices']],
    ['controller.unreachable', ['controllers', 'controller']],
    ['device.adopted', ['devices', 'switches', 'access-points', 'discovered-hosts']],
    ['network.vlan.created', ['vlans', 'devices']],
    ['network.wifi.deleted', ['wifi-networks']],
    ['backup.validation.failed', ['backups', 'backup-stats']],
    ['gateway.sync.completed', ['fw-gateways', 'fw-gateways-summary', 'gateway']],
  ])('after %s the pages do not keep what they had', (event, expected) => {
    const { socket, lists } = connect();
    socket.event(event);
    expect(lists()).toEqual(expect.arrayContaining(expected));
  });

  it('passes a lost VPN connection on to the VPN page, by the name that page knows', () => {
    const heard = vi.fn();
    const listen = (event: Event) => heard((event as CustomEvent).detail);
    window.addEventListener('freesdn:vpn-event', listen);
    const { socket, lists } = connect();
    socket.event('vpn.connection.down', { name: 'Branch', ws_type: 'vpn_connection_down' });
    expect(lists()).toEqual(expect.arrayContaining(['vpnConnections', 'vpnAggregateMetrics']));
    window.removeEventListener('freesdn:vpn-event', listen);
    expect(heard).toHaveBeenCalledTimes(1);
    expect(heard).toHaveBeenCalledWith({ type: 'vpn_connection_down', data: expect.objectContaining({ name: 'Branch' }) });
  });

  it("leaves the lists to the app's own connection when a page opens a second one", () => {
    const onMessage = vi.fn();
    const { socket, lists } = connect({ subscriptions: ['discovery.*'], dispatchWindowEvents: false, onMessage });
    socket.event('discovery.completed');
    expect(lists()).toEqual([]);
    expect(onMessage).toHaveBeenCalledTimes(1);
    expect(socket.sent[0].subscriptions).toEqual(['discovery.*']);
  });
});
