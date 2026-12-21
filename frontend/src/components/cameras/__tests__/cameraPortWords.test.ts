// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * An NVR's stored port is the web port Add device connected on (31fbb78bc: the Hikvision adapter calls it), so the
 * NVR settings dialog names it as Discover does, in every language; a manually added camera's port is its RTSP port.
 */
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

const load = (lng: string, ns: string) => JSON.parse(readFileSync(resolve(__dirname, `../../../../public/locales/${lng}/${ns}.json`), 'utf8'));

describe('camera port words', () => {
  it.each(['en', 'es', 'zh'])('%s: the NVR settings port is the web port Discover asks for', (lng) => {
    const common = load(lng, 'common').AddDeviceDialog;
    const nvr = load(lng, 'cameras').NVRDetailPage.settings;
    expect(nvr.port).toBe(common.discover.connect.webPort);
    expect(common.manual.rtspPort).toMatch(/RTSP/);
    expect(nvr.portHint).toMatch(/80/);
  });
});
