// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What to say when a provisioned phone did not confirm its reboot. The server's `reboot_error` is one of two sentences:
 * the phone did not accept it, or its answer never came and it may be rebooting right now (E1505).
 */
export const rebootOutcomeKey = (rebootError?: unknown): string =>
  typeof rebootError === 'string' && /not known/i.test(rebootError)
    ? 'PhoneDetailPage.toasts.rebootUnknown'
    : 'PhoneDetailPage.toasts.rebootRefused';
