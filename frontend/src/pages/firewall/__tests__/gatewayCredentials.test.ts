// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Which credential sets each gateway vendor takes, and what each one sends. */
import { describe, expect, it } from 'vitest';

import {
  defaultGatewayAuthMode,
  gatewayAuthModes,
  gatewayCredentialPayload,
  gatewayCredentialsComplete,
} from '../gatewayCredentials';

const all = { apiKey: 'k', apiSecret: 's', username: 'u', password: 'p' };
const empty = { apiKey: '', apiSecret: '', username: '', password: '' };

describe('gatewayAuthModes', () => {
  it('gives pfSense a key alone or a local user, and keeps the other vendors', () => {
    expect(gatewayAuthModes('pfsense')).toEqual(['api_key', 'basic']);
    expect(gatewayAuthModes('opnsense')).toEqual(['api_key_secret']);
    expect(gatewayAuthModes('mikrotik')).toEqual(['basic']);
    expect(gatewayAuthModes('openwrt')).toEqual(['basic']);
    expect(gatewayAuthModes('')).toEqual([]);
    expect(defaultGatewayAuthMode('pfsense')).toBe('api_key');
    expect(defaultGatewayAuthMode(undefined)).toBeNull();
  });
});

describe('gatewayCredentialsComplete', () => {
  it('needs only the key for a pfSense key', () => {
    expect(gatewayCredentialsComplete('api_key', { ...empty, apiKey: 'k' })).toBe(true);
    expect(gatewayCredentialsComplete('api_key', { ...empty, apiKey: '  ' })).toBe(false);
  });

  it('still needs key and secret for OPNsense', () => {
    expect(gatewayCredentialsComplete('api_key_secret', { ...empty, apiKey: 'k' })).toBe(false);
    expect(gatewayCredentialsComplete('api_key_secret', { ...empty, apiKey: 'k', apiSecret: 's' })).toBe(true);
  });

  it('needs both username and password for a user', () => {
    expect(gatewayCredentialsComplete('basic', { ...empty, username: 'u' })).toBe(false);
    expect(gatewayCredentialsComplete('basic', { ...empty, username: 'u', password: 'p' })).toBe(true);
    expect(gatewayCredentialsComplete(null, all)).toBe(false);
  });
});

describe('gatewayCredentialPayload', () => {
  it('sends only the chosen set', () => {
    expect(gatewayCredentialPayload('api_key', all)).toEqual({ api_key: 'k' });
    expect(gatewayCredentialPayload('api_key_secret', all)).toEqual({ api_key: 'k', api_secret: 's' });
    expect(gatewayCredentialPayload('basic', all)).toEqual({ username: 'u', password: 'p' });
    expect(gatewayCredentialPayload(null, all)).toEqual({});
  });

  it('leaves out empty fields so an edit keeps the stored ones', () => {
    expect(gatewayCredentialPayload('api_key_secret', { ...empty, apiSecret: 's' })).toEqual({ api_secret: 's' });
    expect(gatewayCredentialPayload('basic', { ...empty, password: 'p' })).toEqual({ password: 'p' });
    expect(gatewayCredentialPayload('api_key', empty)).toEqual({});
  });
});
