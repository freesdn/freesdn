// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { describe, expect, it } from 'vitest';
import { changedImageLevels } from '../imageLevels';

const server = { brightness: 50, contrast: 52, saturation: 50, sharpness: 48, hue: null, wdr_enabled: true };

describe('changedImageLevels', () => {
  it('sends only the slider that moved', () => {
    expect(changedImageLevels({ ...server, contrast: 53 }, server)).toEqual({ contrast: 53 });
  });

  it('sends nothing when nothing moved, and never a level the camera does not report', () => {
    expect(changedImageLevels(server, server)).toEqual({});
    expect(changedImageLevels({ ...server, hue: null }, { ...server, hue: 50 })).toEqual({});
  });
});
