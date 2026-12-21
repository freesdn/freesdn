// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Clearing a description on an edit clears it. Until 2026-12-08 the camera group dialog (editing a group) and the NVR
 * edit dialog sent an emptied description as "not set", which the server reads as "keep", so the old description
 * stayed while the dialog closed as saved. The server stores an empty string as cleared (update_group sets any
 * non-null description; update_nvr sets every allowed field it is given).
 */
import { expect, it } from 'vitest';
import camerasPage from '../CamerasPage.tsx?raw';
import nvrDetail from '../NVRDetailPage.tsx?raw';

it('the camera group dialog sends an emptied description on an edit', () => {
  expect(camerasPage).toContain('description: existingGroup ? description.trim() : description.trim() || undefined');
  expect(camerasPage).not.toContain('{ name, description: description || undefined, color');
});

it('the NVR edit dialog sends an emptied description', () => {
  expect(nvrDetail).toContain('nvrApi.update(nvrId, { name, port: portNum, description: description.trim() })');
  expect(nvrDetail).not.toMatch(/nvrApi\.update\([^)]*description: description \|\| undefined/);
});
