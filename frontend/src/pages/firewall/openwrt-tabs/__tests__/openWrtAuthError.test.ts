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
  'OpenWRT configuration export authentication failed',
  '401 Unauthorized',
  'The error text is hidden: it may contain a credential.',
])('reads %j as a login failure', (detail) => {
  expect(isOpenWrtAuthError(fail(detail))).toBe(true);
});

// The backend's sentence for a refused certificate (E88), alone or inside the adapter's own words.
it.each([
  'its issuer is unknown',
  'it is not valid yet',
  'it has expired',
  'it is self-signed',
  'its chain ends in a self-signed certificate',
  'it was revoked',
  'it was issued for another host name',
  'it was issued for another IP address',
  'it could not be verified',
])('does not read a refused certificate as a login failure: %s', (reason) => {
  const sentence = `The TLS certificate was not accepted (${reason}).`;
  expect(isOpenWrtAuthError(fail(sentence))).toBe(false);
  expect(isOpenWrtAuthError(fail(`OpenWRT login request failed: ${sentence}`))).toBe(false);
});

it('does not read other failures as one', () => {
  expect(isOpenWrtAuthError(fail('The certificate authority could not be reached'))).toBe(false);
  expect(isOpenWrtAuthError(fail('OpenWRT permission denied: network.interface.dump'))).toBe(false);
  expect(isOpenWrtAuthError(fail('Connection timed out'))).toBe(false);
  expect(isOpenWrtAuthError(null)).toBe(false);
});
