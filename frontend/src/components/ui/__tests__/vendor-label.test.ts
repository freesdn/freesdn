// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { describe, expect, it } from 'vitest';
import i18next from 'i18next';
import { typeLabel, vendorLabel } from '../type-badge';

describe('vendorLabel', () => {
  it('names a known vendor id', () => {
    expect(vendorLabel('tp-link')).toBe('TP-Link');
    expect(vendorLabel('hikvision')).toBe('Hikvision');
    expect(vendorLabel('opnsense')).toBe('OPNsense');
  });

  it('title-cases another lower-case id', () => {
    expect(vendorLabel('yealink')).toBe('Yealink');
  });

  it('leaves free text with capitals alone', () => {
    expect(vendorLabel('Ubiquiti Inc.')).toBe('Ubiquiti Inc.');
    expect(vendorLabel('Hewlett-Packard')).toBe('Hewlett-Packard');
  });

  it('passes a missing vendor through', () => {
    expect(vendorLabel(undefined)).toBeUndefined();
    expect(vendorLabel(null)).toBeUndefined();
    expect(vendorLabel('')).toBe('');
  });
});

describe('typeLabel', () => {
  it('keeps product names and translates generic device types', () => {
    expect(typeLabel('opnsense')).toBe('OPNsense');
    // A generic type comes from common:DeviceTypeIcon.types, so Spanish and Chinese pages read "Cámara", "摄像头".
    i18next.addResource(i18next.language, 'common', 'DeviceTypeIcon.types.zz_probe', 'Probe Type');
    expect(typeLabel('zz_probe')).toBe('Probe Type');
    expect(typeLabel('mystery_box')).toBe('Mystery Box');
  });
});
