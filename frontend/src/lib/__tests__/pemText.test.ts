// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { describe, expect, it } from 'vitest';
import { pemProblem, type PemKind } from '../pemText';

// Put together here, so that no scan takes a fixture for a real key.
const pem = (name: string, body = 'QUJD'.repeat(16)) => `-----BEGIN ${name}-----\n${body}\n-----END ${name}-----\n`;
const CERT = pem('CERTIFICATE'), KEY = pem('PRIVATE KEY'), SSH = pem('OPENSSH PRIVATE KEY');
const PUBLIC = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample0123456789 person@example.test';
const PPK = 'PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\n';
const cut = (text: string) => text.slice(0, -20);

describe('a pasted key or certificate', () => {
  it.each<[PemKind, string, string, RegExp | undefined]>([
    ['certificate', 'a certificate', CERT, undefined],
    ['certificate', 'a chain', CERT + CERT, undefined],
    ['certificate', 'nothing', ' ', undefined],
    ['certificate', 'a private key', KEY, /holds a private key/],
    ['certificate', 'a certificate with its key', CERT + KEY, /holds a private key/],
    ['certificate', 'a cut certificate', cut(CERT), /cut off/],
    ['certificate', 'a chain whose second one is cut', CERT + cut(CERT), /cut off/],
    ['certificate', 'other text', 'hello', /no certificate/],
    ['certificate', 'a certificate without its first and last line', 'QUJD'.repeat(80), /no certificate/],
    ['certificateOrBase64', 'a certificate without its first and last line', 'QUJD'.repeat(80), undefined],
    ['certificateOrBase64', 'a private key', SSH, /holds a private key/],
    ['bundle', 'a certificate with its key', CERT + KEY, undefined],
    ['bundle', 'a cut key', CERT + cut(KEY), /cut off/],
    ['privateKey', 'a key', KEY, undefined],
    ['privateKey', 'an OpenSSH key', `\ufeff${SSH}`, undefined],
    ['privateKey', 'a cut key', cut(SSH), /cut off/],
    ['privateKey', 'the public key', PUBLIC, /public key/],
    ['privateKey', 'the public key in PEM', pem('PUBLIC KEY'), /public key/],
    ['privateKey', 'a certificate', CERT, /This is a certificate/],
    ['privateKey', 'a PuTTY key', PPK, /PuTTYgen/],
    ['privateKey', 'other text', 'hello', /no private key/],
    ['publicKeys', 'two keys and a comment', `# office\n${PUBLIC}\nfrom="192.0.2.0/24" ${PUBLIC}\n`, undefined],
    ['publicKeys', 'a private key', SSH, /holds a private key/],
    ['publicKeys', 'a PuTTY key', PPK, /holds a private key/],
    ['publicKeys', 'other text', 'hello', /no list of public keys/],
  ])('%s: %s', (kind, _name, text, says) => {
    if (says) expect(pemProblem(text, kind)).toMatch(says); else expect(pemProblem(text, kind)).toBeUndefined();
    expect(pemProblem(text, kind) ?? '').not.toContain('QUJD');
  });
});
