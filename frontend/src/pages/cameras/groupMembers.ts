// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Add cameras to a group. The group update replaces its whole member list, so the new list is the group's members
 * plus the added cameras. A group read with no member list gave none, and the update replaced the members with only
 * the cameras being added: it is refused now (null), and nothing is written.
 */
export function mergedGroupMembers(group: unknown, add: readonly string[]): string[] | null {
  const members = (group as { cameras?: unknown } | null | undefined)?.cameras;
  if (!Array.isArray(members)) return null;
  const ids = members
    .map((m) => (m as { camera_id?: unknown } | null)?.camera_id)
    .filter((id): id is string => typeof id === 'string' && id !== '');
  if (ids.length !== members.length) return null;
  return [...new Set([...ids, ...add])];
}
