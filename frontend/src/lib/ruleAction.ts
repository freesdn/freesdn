// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What a firewall rule does with the traffic it matches. Each vendor has its own words, and some rules do neither
 * (`match` in pf, `log`, `jump`): those were drawn as a block, and the UniFi zone matrix even said "deny".
 */
export type RuleVerdict = 'allow' | 'deny' | 'other';

const ALLOW = new Set(['allow', 'pass', 'accept', 'permit']);
const DENY = new Set(['deny', 'block', 'drop', 'reject']);

export function ruleVerdict(action: unknown): RuleVerdict {
  const word = typeof action === 'string' ? action.trim().toLowerCase() : '';
  if (ALLOW.has(word)) return 'allow';
  return DENY.has(word) ? 'deny' : 'other';
}

const VARIANT = { allow: 'default', deny: 'destructive', other: 'secondary' } as const;

/** The badge of a rule's action: red only for a rule that stops traffic. */
export const ruleActionVariant = (action: unknown) => VARIANT[ruleVerdict(action)];
