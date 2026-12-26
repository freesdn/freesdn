// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The server answers 401 with its reason when it refuses a person who comes back from the identity provider, such as
 * one whose account was deleted. The client then tried to refresh a session that does not exist yet, and the page
 * showed the words of that failure instead of the reason.
 */
import axios, { AxiosError, type AxiosResponse, type InternalAxiosRequestConfig } from 'axios';
import { screen } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { api, getApiErrorMessage } from '@/lib/api/client';
import { ssoApi } from '@/lib/ssoApi';
import { renderWithProviders } from '@/test-utils';
import SSOCallbackPage from '../SSOCallbackPage';

const REASON = 'Your account was deleted. An administrator has to activate the new one before you can sign in.';
const refusal = (config: InternalAxiosRequestConfig, message: string) => new AxiosError(message, 'ERR_BAD_REQUEST', config, null, {
  config, data: { error: { code: 401, message } }, status: 401, statusText: '401', headers: {},
} as AxiosResponse);

const oldAdapter = api.defaults.adapter;
const refresh = vi.spyOn(axios, 'post');
beforeEach(() => {
  api.defaults.adapter = async (config) => { throw refusal(config, REASON); };
  refresh.mockReset().mockImplementation(async () => { throw refusal({} as InternalAxiosRequestConfig, 'No refresh token'); });
});
afterEach(() => { api.defaults.adapter = oldAdapter; sessionStorage.clear(); });

it.each([['oidc', 'state=s-1&code=c-1'], ['saml', 'RelayState=s-1&SAMLResponse=r-1']])(
  'an %s sign-in the server refuses shows the reason the server gave', async (protocol, query) => {
    sessionStorage.setItem('sso_protocol', protocol);
    sessionStorage.setItem('sso_state', 's-1');
    renderWithProviders(<SSOCallbackPage />, { initialPath: `/auth/sso/callback?${query}`, routePath: '/auth/sso/callback' });
    expect(await screen.findByText(REASON)).toBeInTheDocument();
    expect(refresh).not.toHaveBeenCalled();
  });

it('an LDAP sign-in keeps the reason too', async () => {
  const error = await ssoApi.ldapAuthenticate('directory', 'ada', 'x').catch((e: unknown) => e);
  expect(getApiErrorMessage(error)).toBe(REASON);
  expect(refresh).not.toHaveBeenCalled();
});
