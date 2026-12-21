// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A page past the end of its list showed an empty page while the earlier pages held rows: after the last cameras of
 * the last page were deleted, the last events of the last "Unacknowledged" page acknowledged, or with a page remembered
 * from an earlier visit (the camera grid and the display wall keep theirs). Each now steps back to the last page.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { clampOffset, clampPage } from '../paging';

describe('paging clamps', () => {
  it('keeps a page index within the pages there are', () => {
    expect(clampPage(0, 3)).toBe(0);
    expect(clampPage(2, 3)).toBe(2);
    expect(clampPage(5, 3)).toBe(2);
    expect(clampPage(4, 0)).toBe(0);
    expect(clampPage(-1, 3)).toBe(0);
  });

  it('steps an offset past the total back to the last page with rows', () => {
    expect(clampOffset(0, 50, 120)).toBe(0);
    expect(clampOffset(100, 50, 120)).toBe(100);
    expect(clampOffset(150, 50, 120)).toBe(100);
    expect(clampOffset(100, 50, 100)).toBe(50);
    expect(clampOffset(50, 50, 0)).toBe(0);
  });
});

describe('the camera pages keep their pages in range', () => {
  const cameras = readFileSync(join(__dirname, '..', '..', 'pages', 'cameras', 'CamerasPage.tsx'), 'utf-8');
  const wall = readFileSync(join(__dirname, '..', '..', 'pages', 'cameras', 'CameraDisplayWall.tsx'), 'utf-8');

  it('the camera list server pages, the grid pages and the event pages', () => {
    expect(cameras).toContain('clampOffset(listOffset, PAGE_SIZE, totalCameras)');
    expect(cameras).toContain('clampPage(gridPage, gridPageCount)');
    expect(cameras).toContain('clampOffset(eventFilters.offset, eventFilters.limit, eventsData.total ?? 0)');
  });

  it('the display wall', () => {
    expect(wall).toContain('clampPage(page, pageCount)');
  });
});
