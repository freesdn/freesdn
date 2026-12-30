// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The server answers a failed connection test with one of a few fixed English sentences (core/controller_diagnostics.py,
 * core/tls_errors.py, firewall/gateway_service.py). The pages showed them as they came: in English in every language,
 * and "Verify your username and password" for an OPNsense, whose form asks for an API key.
 */
import i18n, { type TFunction } from 'i18next';
import { beforeAll, describe, expect, it } from 'vitest';
import en from '../../../public/locales/en/common.json';
import es from '../../../public/locales/es/common.json';
import zh from '../../../public/locales/zh/common.json';
import { connectionReason, SENTENCES } from '../connectionReason';

const AUTH = 'Authentication failed. Verify your username and password are correct and the account has admin privileges.';
let say: Record<string, TFunction>;
const reason = (text: string, type?: string, language = 'en') => connectionReason(say[language], text, type);

beforeAll(async () => {
  const own = i18n.createInstance();
  await own.init({ lng: 'en', fallbackLng: false, ns: ['common'], defaultNS: 'common', interpolation: { escapeValue: false }, resources: { en: { common: en }, es: { common: es }, zh: { common: zh } } });
  say = { en: own.getFixedT('en'), es: own.getFixedT('es'), zh: own.getFixedT('zh') };
});

describe('connectionReason', () => {
  it('names the login that the vendor takes', () => {
    expect(reason(AUTH, 'opnsense')).toMatch(/API key and its secret/);
    expect(reason(AUTH, 'truenas')).toMatch(/API key and its owner/);
    expect(reason(AUTH, 'mikrotik')).toMatch(/username and password/);
    expect(reason('Authentication failed - check credentials', 'opnsense')).toMatch(/API key and its secret/);
  });

  it('says what to do about a certificate, and why it was refused', () => {
    const text = reason('Connection failed. The TLS certificate was not accepted (it is self-signed).', 'unifi');
    expect(text).toMatch(/self-signed/);
    expect(text).toMatch(/switch off the certificate check/);
  });

  it.each([
    'Connection failed',
    'Connection test failed',
    'Connection test failed. See the server logs for details',
    'Connection failed - check host and port',
    'Cannot reach the controller. Verify the host address, port, network access and the trusted TLS certificate configuration.',
  ])('names what to check for "%s"', (text) => {
    expect(reason(text)).toMatch(/address.*port/i);
  });

  it('keeps a sentence it does not know', () => {
    expect(reason('Port forward 3 is not on this router')).toBe('Port forward 3 is not on this router');
    expect(reason('')).toBe('');
  });

  it('adds which user name the PBX test took when none was entered', () => {
    const text = reason("Connection failed: check credentials and network. No username was entered, so the test signed in as 'admin', the FreePBX default. Enter the PBX's AMI and web username if it is different.");
    expect(text).toMatch(/admin/);
    expect(text).toMatch(/address.*port/i);
  });

  it('has every sentence in every language', () => {
    for (const text of [...Object.keys(SENTENCES), 'The TLS certificate was not accepted (it has expired).', 'Proxmox API request failed (HTTP 500).']) {
      const said = ['en', 'es', 'zh'].map((language) => reason(text, undefined, language));
      expect(new Set(said).size, text).toBe(3);
      for (const one of said) expect(one).not.toMatch(/ConnectionReason|\{\{/);
    }
  });
});
