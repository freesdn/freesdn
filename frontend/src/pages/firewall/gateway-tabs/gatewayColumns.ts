// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN

/**
 * A description column's minimum width. Gateway tables have many columns and scroll sideways; without a floor the
 * browser gave the free-text column what was left, and an OPNsense rule's description wrapped a few letters per line
 * ("Drop bc / and / reserve").
 */
export const DESCRIPTION_COLUMN = 'min-w-56';
