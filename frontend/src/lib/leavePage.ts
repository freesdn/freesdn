// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The way out of a page that cannot go on, in one place so that a test can watch it. */
export const leavePage = { reload: () => window.location.reload() };
