// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Lists of FreeSDN's own that nothing fills on a real install. The demo showed seven IDS alerts and sixteen log entries
 * there, which nobody would ever see. When the server starts to fill one, its description changes and this test says so.
 */
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import type { InternalAxiosRequestConfig } from 'axios';
import { expect, it } from 'vitest';
import { demoAxiosAdapter } from '../mockApi';

const spec = JSON.parse(readFileSync(resolve(process.cwd(), 'openapi.json'), 'utf8')) as { paths: Record<string, { get?: { description?: string } }> };

it.each(['/firewall/ids/alerts', '/firewall/logs', '/voip/voicemails/', '/cameras/recordings/search'])('%s is empty in the demo, as the server says it is', async (path) => {
  expect(spec.paths[`/api/v1${path}`].get!.description).toMatch(/Nothing (fills|brings)/);
  const res = await demoAxiosAdapter({ method: 'get', url: path, params: {}, headers: {} } as unknown as InternalAxiosRequestConfig);
  expect(res.data).toMatchObject({ items: [], total: 0 });
});
