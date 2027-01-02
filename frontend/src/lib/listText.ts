// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
const UNSEEN = /[\ufeff\u200b\u2060]/g;

/** "10.0.0.0 255.255.255.0", as a switch shows a network. The two of them were two entries, and the network was in neither. */
function withMask(both: string, address: string, mask: string): string {
  const bits = mask.split('.').map((octet) => Number(octet).toString(2).padStart(8, '0')).join('');
  // Read as a mask it would be every address there is.
  if (/^0+$/.test(bits)) return both;
  const net = /^(1+)0*$/.exec(bits) ?? /^(0+)1+$/.exec(bits);
  return `${address}/${net ? net[1].length : mask}`;
}

/**
 * Addresses or e-mail addresses as people paste them: from a mail with commas, a spreadsheet column (one a line, or
 * with tabs), a table saved with semicolons, in quotes, with full-width signs, and a range with blanks around its dash.
 */
export function splitList(raw: string): string[] {
  return raw
    .replace(UNSEEN, '')
    .replace(/(\d+(?:\.\d+){3})[^\S\n]+((?:255|0)(?:\.\d+){3})(?![\d./-])/g, withMask)
    .replace(/(\d)[^\S\n]*[-–][^\S\n]*(?=[\d.]+(?:[\s,;，；、]|$))/g, '$1-')
    .split(/[\s,;，；、]+/)
    .map((entry) => entry.replace(/^["']+|["']+$/g, ''))
    .filter(Boolean);
}

/** Recipients as a mail program writes them: a name in front of the address keeps its blanks, and in quotes its commas. */
export function splitMails(raw: string): string[] {
  const text = raw.replace(UNSEEN, '').replace(/"([^"<>\n]*<[^"<>\n]*>)"/g, '$1');
  return (text.match(/(?:"[^"\n]*"|[^"<>@,;，；、\t\r\n]*)[^\S\r\n]*<[^<>\r\n]*>|[^\s,;，；、]+/g) ?? [])
    .map((entry) => (entry.endsWith('>') ? entry.trim().replace(/\s+/g, ' ') : entry.replace(/^["']+|["']+$/g, '')))
    .filter(Boolean);
}

/** Only the addresses, for a place that takes no names. */
export const mailAddresses = (raw: string): string[] => splitMails(raw).map((entry) => /<\s*([^<>]*?)\s*>$/.exec(entry)?.[1] ?? entry);
