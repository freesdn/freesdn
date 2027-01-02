// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What is wrong with a pasted key or certificate, before it leaves the page. The server and the device answer a wrong
 * one with a message of their TLS library, or take it: a private key in a box for certificates was kept as one.
 * No message repeats the text.
 */
import i18n from 'i18next';

/** `bundle` is a login with a certificate: its private key may stand in the same text. */
export type PemKind = 'certificate' | 'certificateOrBase64' | 'bundle' | 'privateKey' | 'publicKeys';
type Why = 'privateHere' | 'publicHere' | 'certificateHere' | 'putty' | 'noBegin' | 'noKeyBegin' | 'cut' | 'notPublic';

const PRIVATE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/;
const PUBLIC_LINE = /^(ssh-|ecdsa-sha2-|sk-(ssh|ecdsa)-)[\w@.-]+ [A-Za-z0-9+/=]{20,}/;

function pemFault(raw: string, kind: PemKind): Why | null {
  const text = raw.replace(/^\ufeff/, '').trim();
  if (!text) return null;
  const begins = [...text.matchAll(/-----BEGIN ([A-Z0-9 ]+)-----/g)].map((m) => m[1]);
  const open = begins.some((name) => !text.includes(`-----END ${name}-----`))
    || begins.length > [...text.matchAll(/-----END [A-Z0-9 ]+-----/g)].length;
  const putty = /^PuTTY-User-Key-File-/.test(text);
  if (kind === 'publicKeys') {
    if (PRIVATE.test(text) || putty) return 'privateHere';
    // One key a line, options in front are allowed ("from=... ssh-ed25519 ...").
    return text.split(/\r?\n/).every((l) => !l.trim() || l.trim().startsWith('#') || PUBLIC_LINE.test(l.trim()) || / (ssh-|ecdsa-sha2-|sk-)[\w@.-]+ [A-Za-z0-9+/=]{20,}/.test(l)) ? null : 'notPublic';
  }
  if (kind === 'privateKey') {
    if (putty) return 'putty';
    if (PUBLIC_LINE.test(text) || (/-----BEGIN [A-Z0-9 ]*PUBLIC KEY/.test(text) && !PRIVATE.test(text))) return 'publicHere';
    if (/-----BEGIN (TRUSTED |X509 )?CERTIFICATE-----/.test(text) && !PRIVATE.test(text)) return 'certificateHere';
    if (!PRIVATE.test(text)) return 'noKeyBegin';
    return open ? 'cut' : null;
  }
  if (kind !== 'bundle' && (PRIVATE.test(text) || putty)) return 'privateHere';
  if (/-----BEGIN (TRUSTED |X509 )?CERTIFICATE-----/.test(text)) return open ? 'cut' : null;
  // An identity provider shows the certificate without the first and the last line.
  if (kind === 'certificateOrBase64' && begins.length === 0 && /^[A-Za-z0-9+/=\s]{200,}$/.test(text)) return null;
  return 'noBegin';
}

export function pemProblem(raw: string, kind: PemKind): string | undefined {
  const why = pemFault(raw, kind);
  return why ? i18n.t(`common:intake.pem.${why}`) : undefined;
}
