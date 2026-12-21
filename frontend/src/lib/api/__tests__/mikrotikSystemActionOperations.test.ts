// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * MikroTik's one-shot system actions stage as `create`, the operation the backend applier table
 * (`adapter_mikrotik_system.py`) has for them, as for reboot and shutdown. Until 2026-12-08 the firmware check,
 * download, install and cancel and the backup restore staged as `update`: the change staged and then failed at apply
 * with "no applier". The firmware channel is a setting and stays `update`.
 */
import { beforeEach, expect, it, vi } from 'vitest';

import { mikrotikApi } from '../mikrotik';

vi.mock('../client', () => ({
  api: { post: vi.fn(() => Promise.resolve({ data: {} })) },
  API_URL: '',
}));

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const api = (await import('../client')).api as any;

beforeEach(() => api.post.mockClear());

const staged = () => {
  const [url, , config] = api.post.mock.calls[0];
  return { feature: decodeURIComponent(String(url).split('/').pop() ?? ''), operation: config.params.operation };
};

it.each([
  ['firmware.check', () => mikrotikApi.checkFirmwareUpdates('c1')],
  ['firmware.download', () => mikrotikApi.downloadFirmwareUpdate('c1')],
  ['firmware.install', () => mikrotikApi.installFirmwareUpdate('c1')],
  ['firmware.cancel', () => mikrotikApi.cancelFirmwareDownload('c1')],
  ['backup.restore', () => mikrotikApi.restoreMikrotikBackup('c1', 'nightly')],
])('%s stages as create', async (key, call) => {
  await call();
  expect(staged()).toEqual({ feature: `mikrotik.system.${key}`, operation: 'create' });
});

it('the firmware channel stays an update', async () => {
  await mikrotikApi.setFirmwareChannel('c1', 'stable');
  expect(staged()).toEqual({ feature: 'mikrotik.system.firmware.channel', operation: 'update' });
});
