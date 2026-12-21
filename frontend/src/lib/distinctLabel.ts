// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN

const norm = (v: string) => v.toLowerCase().replace(/[^\p{L}\p{N}]+/gu, '');

/**
 * The secondary label shown beside a name ("HQ-Lobby-AP-01 (Lobby AP)"), or null when it only repeats the name.
 * A switch port described after its neighbour, a UniFi site "Default" with id "default", an SSO provider "Google"
 * with slug "google" or a port "Port 1" named "Port 1" read "X (X)"; case, spaces and punctuation are ignored.
 */
export function distinctLabel(primary: string | null | undefined, secondary: string | null | undefined): string | null {
  if (secondary == null) return null;
  const s = String(secondary).trim();
  if (!s) return null;
  if (primary != null && norm(String(primary)) === norm(s)) return null;
  return s;
}
