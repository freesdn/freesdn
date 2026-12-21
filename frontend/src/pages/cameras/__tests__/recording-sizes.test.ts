// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Recording and evidence file sizes, and recording lengths, use the shared formatters. Until 2026-12-08 the camera
 * recordings list, its evidence holds and the evidence export panel wrote every size in MB ("2560.0 MB" for 2.5 GB),
 * and a recording's length was rounded to whole minutes, so a 20 second clip read "0 min".
 */
import { expect, it } from 'vitest';
import { formatBytes } from '@/lib/bytes';
import { formatSpan } from '@/lib/duration';
import cameraDetail from '../CameraDetailPage.tsx?raw';
import evidencePanel from '@/components/cameras/EvidenceExportPanel.tsx?raw';

it('the shared formatters pick the unit and keep short clips in seconds', () => {
  expect(formatBytes(2.5 * 1024 ** 3, { lng: 'en' })).toBe('2.5 GB');
  expect(formatBytes(734 * 1024, { lng: 'en' })).toBe('734 KB');
  expect(formatSpan(20, { smallest: 'second', lng: 'en' })).toBe('20s');
  expect(formatSpan(3_725, { smallest: 'second', lng: 'en' })).toBe('1h 2m');
});

it('the camera recordings list and the evidence panel use them, not a hand-made MB or whole minutes', () => {
  for (const src of [cameraDetail, evidencePanel]) {
    expect(src).toContain('formatBytes(h.file_size)');
    expect(src).not.toMatch(/file_size \/ 1024 \/ 1024/);
  }
  expect(cameraDetail).toContain('formatBytes(rec.file_size)');
  expect(cameraDetail).not.toMatch(/Math\.round\(rec\.duration \/ 60\)/);
});
