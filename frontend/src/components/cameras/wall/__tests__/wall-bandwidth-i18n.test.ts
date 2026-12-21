// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { getBandwidthWarning } from '../types';

const bundle = (lng: string, ns: string) =>
  JSON.parse(readFileSync(resolve(process.cwd(), `public/locales/${lng}/${ns}.json`), 'utf-8'));

describe('code-set English has a translation in every language', () => {
  it('names each camera wall bandwidth level', () => {
    const levels = [16, 36, 64].map((n) => getBandwidthWarning(n));
    for (const lng of ['en', 'es', 'zh']) {
      const names = bundle(lng, 'common').WallToolbar.bandwidth;
      for (const w of levels) {
        expect(w).not.toBeNull();
        expect(typeof names[w!.level]).toBe('string');
      }
    }
    // English keeps the wording the helper writes.
    const en = bundle('en', 'common').WallToolbar.bandwidth;
    for (const w of levels) expect(en[w!.level]).toBe(w!.message);
  });

  it('names both storage test outcomes', () => {
    for (const lng of ['en', 'es', 'zh']) {
      const failed = bundle(lng, 'backup').StorageLocationsPage.notifications.testFailed;
      expect(typeof failed.notIssued).toBe('string');
      expect(typeof failed.unconfirmed).toBe('string');
    }
  });
});
