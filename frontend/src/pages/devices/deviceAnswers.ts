// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN

/** Whether a device answers, so that it can be told to restart. The server stores one that answers with a warning as
 * "degraded", never as offline. */
export const deviceAnswers = (status: string) => status === 'online' || status === 'degraded';
