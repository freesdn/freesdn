// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The OpenWrt tab's "no credentials saved" hint reads the error text (every failure is a plain 502). The backend's N6
 * hides an error text that may hold a credential behind a fixed sentence; once the OpenWrt read is wrapped too, the
 * hint must still show for it.
 */
import { AxiosError, AxiosHeaders, type InternalAxiosRequestConfig } from 'axios';
import { expect, it } from 'vitest';
import { isOpenWrtAuthError } from '../openWrtAuthError';

const fail = (detail: string) => {
  const config = { headers: new AxiosHeaders() } as InternalAxiosRequestConfig;
  return new AxiosError('Request failed with status code 502', AxiosError.ERR_BAD_RESPONSE, config, {}, {
    data: { detail }, status: 502, statusText: '', headers: new AxiosHeaders(), config,
  });
};

it.each([
  'OpenWRT login failed — invalid credentials',
  'OpenWRT authentication failed',
  'The error text is hidden: it may contain a credential.',
])('reads %j as a login failure', (detail) => {
  expect(isOpenWrtAuthError(fail(detail))).toBe(true);
});

it('does not read other failures as one', () => {
  expect(isOpenWrtAuthError(fail('OpenWRT permission denied: network.interface.dump'))).toBe(false);
  expect(isOpenWrtAuthError(fail('Connection timed out'))).toBe(false);
  expect(isOpenWrtAuthError(null)).toBe(false);
});
