// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * No unit test talks to a real server. The shared setup makes an unmocked axios request and an unstubbed fetch()
 * fail at once, naming the URL, instead of opening a socket to happy-dom's page origin (localhost:3000): the
 * gateway page once logged ~4,300 ECONNREFUSED errors per run, and recorded camera playback polled its playlist
 * with fetch(). Local data: URLs still load.
 */
import { describe, expect, it } from 'vitest';
import axios from 'axios';

describe('tests send no real request', () => {
  it('an unmocked axios request fails and names its URL', async () => {
    await expect(axios.get('http://localhost:3000/api/v1/devices/')).rejects.toThrow(
      'unmocked request in a test: GET http://localhost:3000/api/v1/devices/',
    );
  });

  it('an unstubbed fetch fails and names its URL', async () => {
    await expect(fetch('http://localhost:3000/api/v1/cameras/', { method: 'POST' })).rejects.toThrow(
      'unmocked fetch in a test: POST http://localhost:3000/api/v1/cameras/',
    );
    await expect(fetch(new URL('https://example.com/x'))).rejects.toThrow('unmocked fetch in a test: GET https://example.com/x');
  });

  it('a data: URL still loads', async () => {
    const res = await fetch('data:text/plain,ok');
    expect(await res.text()).toBe('ok');
  });
});
