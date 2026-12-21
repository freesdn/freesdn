// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A label made from a raw API key goes through the locale or the shared helpers (keyLabel, humanizeValue, typeLabel
 * in lib/statusText.ts and components/ui/type-badge.tsx), not `.replace(/_/g, ' ')`. The PBX sync tiles read
 * "ring groups" in every language, device and integration types read "voip phone" where the helper gives
 * "VoIP Phone" / "Teléfono VoIP", and field names lost their acronyms ("ip address") (2026-12-07).
 *
 * Allowed: timezone names (America/New_York is a name, not a key) and the Wi-Fi security codes, written upper case.
 */
import { describe, expect, it } from 'vitest';

const sources = import.meta.glob(
  ['/src/**/*.ts', '/src/**/*.tsx', '!**/__tests__/**', '!/src/demo/**', '!/src/lib/statusText.ts'],
  { query: '?raw', import: 'default', eager: true },
) as Record<string, string>;

const ALLOWED = [/\/pages\/settings\/NotificationsSettingsTab\.tsx$/, /\/pages\/network\/WifiNetworksPage\.tsx$/];

describe('labels from raw keys', () => {
  it('go through the locale or the shared helpers', () => {
    const offenders = Object.entries(sources)
      .filter(([path]) => !ALLOWED.some((re) => re.test(path)))
      .filter(([, src]) => /\.replace\(\/_\/g, ' '\)/.test(src))
      .map(([path]) => path);
    expect(offenders).toEqual([]);
  });

  // CSS capitalize made Title Case ("Ip Address", "Firmware_upgrade" read "Firmware_upgrade", a translated
  // "Weekly at 03:00" read "Weekly At 03:00"). Text is translated or sentence-cased by the helpers instead.
  it('are not title-cased with CSS capitalize', () => {
    const offenders = Object.entries(sources)
      .filter(([path]) => path.endsWith('.tsx'))
      .filter(([, src]) => /className=[^>]*\bcapitalize\b/.test(src) || /['"`]([\w:-]+ )*capitalize( [\w:/-]+)*['"`]/.test(src))
      .map(([path]) => path);
    expect(offenders).toEqual([]);
  });
});
