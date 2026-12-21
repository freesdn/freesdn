// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Add to group sends the group's whole member list. A group read without its members gave an empty list, and the
 * update replaced the group's cameras with only the ones being added; now nothing is written.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { mergedGroupMembers } from '../groupMembers';

describe('mergedGroupMembers', () => {
  it('keeps the members and adds the new cameras once', () => {
    expect(mergedGroupMembers({ cameras: [{ camera_id: 'a' }, { camera_id: 'b' }] }, ['b', 'c'])).toEqual(['a', 'b', 'c']);
    expect(mergedGroupMembers({ cameras: [] }, ['c'])).toEqual(['c']);
  });

  it('refuses when the members are not known', () => {
    expect(mergedGroupMembers({}, ['c'])).toBeNull();
    expect(mergedGroupMembers(null, ['c'])).toBeNull();
    expect(mergedGroupMembers({ cameras: null }, ['c'])).toBeNull();
    expect(mergedGroupMembers({ cameras: [{ id: 'a' }] }, ['c'])).toBeNull();
  });

  it('is what Add to group uses', () => {
    const src = readFileSync(join(__dirname, '..', 'CamerasPage.tsx'), 'utf8');
    expect(src).toContain('mergedGroupMembers(group.data, cameraIds)');
    expect(src).not.toMatch(/cameras\?\.map\(\(c: any\) => c\.camera_id\) \|\| \[\]/);
  });
});
