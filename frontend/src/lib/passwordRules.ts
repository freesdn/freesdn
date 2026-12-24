// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN

/** The special characters the server counts (validate_password_strength in backend/app/core/security.py). */
export const PASSWORD_SPECIAL = /[!@#$%^&*()_+\-=[\]{}|;:,.<>?]/;

const RULES = [
  ['minLength', (password: string) => password.length >= 12],
  ['uppercase', (password: string) => /[A-Z]/.test(password)],
  ['lowercase', (password: string) => /[a-z]/.test(password)],
  ['number', (password: string) => /[0-9]/.test(password)],
  ['specialChar', (password: string) => PASSWORD_SPECIAL.test(password)],
] as const;

/** The rules that this password does not meet yet; their texts are `common:UserProfile.passwordRules.<rule>`. */
export function passwordRulesLeft(password: string) {
  return RULES.filter(([, met]) => !met(password)).map(([rule]) => rule);
}
