// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Text search for lists. A MAC address is written four ways ("00:0B:82:1A:2B:3C", "00-0b-82-1a-2b-3c",
 * "000b.821a.2b3c", "000b821a2b3c") and vendors store whichever they like; a search that compared characters found a
 * phone's MAC only when it was typed with the stored separators. A query made of hex pairs (with or without : - .
 * or spaces between them) also matches with the separators left out on both sides.
 */

/** Hex digits only, when `text` is a MAC or part of one (at least two hex pairs); otherwise null. */
function macDigits(text: string): string | null {
  const t = text.trim();
  if (!/^[0-9a-f]{2}([:\-. ]?[0-9a-f]{2})+$/i.test(t) && !/^([0-9a-f]{4}\.){1,2}[0-9a-f]{0,4}$/i.test(t)) return null;
  return t.replace(/[:\-. ]/g, '').toLowerCase();
}

/** Whether `value` contains `query`, case-blind; a MAC-shaped query matches across separators. */
export function textMatches(value: unknown, query: string): boolean {
  const q = query.trim().toLowerCase();
  if (!q) return true;
  if (value == null) return false;
  const hay = String(value).toLowerCase();
  if (hay.includes(q)) return true;
  const digits = macDigits(q);
  // Only a value that is itself a MAC is compared without separators: "1010" must not find the IP 10.10.0.1.
  return digits !== null && isMac(hay) && hay.replace(/[:\-.]/g, '').includes(digits);
}

function isMac(text: string): boolean {
  const t = text.trim();
  return /^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$/i.test(t) || /^([0-9a-f]{4}\.){2}[0-9a-f]{4}$/i.test(t) || /^[0-9a-f]{12}$/i.test(t);
}
