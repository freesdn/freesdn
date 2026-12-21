// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import type { HARuleOptions, HypervisorHARule } from '@/lib/api/hypervisor';

/** A Proxmox VE 9 HA rule as the dialog edits it; priorities stay text until sent. */
export interface HARuleDraft {
  rule: string;
  type: 'node-affinity' | 'resource-affinity';
  resources: string[];
  nodes: { node: string; priority: string }[];
  affinity: 'positive' | 'negative';
  strict: boolean;
  disabled: boolean;
  comment: string;
}

/** Proxmox's rule id as FreeSDN writes it (HARuleRequest.rule). */
export const HA_RULE_NAME = /^[A-Za-z][A-Za-z0-9_-]{1,62}$/;
export const HA_RULE_PRIORITY_MAX = 1_000_000;

export type HARuleProblem =
  | 'name' | 'nameTaken' | 'resources' | 'twoResources' | 'nodes' | 'priority' | 'comment';

export function emptyHARuleDraft(): HARuleDraft {
  return { rule: '', type: 'node-affinity', resources: [], nodes: [], affinity: 'positive', strict: false, disabled: false, comment: '' };
}

export function draftFromRule(rule: HypervisorHARule): HARuleDraft {
  return {
    rule: rule.rule,
    type: rule.type === 'resource-affinity' ? 'resource-affinity' : 'node-affinity',
    resources: [...(rule.resources ?? [])],
    nodes: (rule.nodes ?? []).map((n) => ({ node: n.node, priority: n.priority == null ? '' : String(n.priority) })),
    affinity: rule.affinity === 'negative' ? 'negative' : 'positive',
    strict: !!rule.strict,
    disabled: !!rule.disabled,
    comment: rule.comment ?? '',
  };
}

function priorityOk(text: string): boolean {
  if (text.trim() === '') return true;
  if (!/^\d+$/.test(text.trim())) return false;
  return Number(text) <= HA_RULE_PRIORITY_MAX;
}

/** What still stops the review, in the order the form shows its fields. */
export function haRuleProblems(draft: HARuleDraft, takenNames: string[], editing: boolean): HARuleProblem[] {
  const problems: HARuleProblem[] = [];
  if (!editing && !HA_RULE_NAME.test(draft.rule)) problems.push('name');
  else if (!editing && takenNames.includes(draft.rule)) problems.push('nameTaken');
  if (draft.resources.length === 0) problems.push('resources');
  else if (draft.type === 'resource-affinity' && draft.resources.length < 2) problems.push('twoResources');
  if (draft.type === 'node-affinity') {
    if (draft.nodes.length === 0) problems.push('nodes');
    if (draft.nodes.some((n) => !priorityOk(n.priority))) problems.push('priority');
  }
  if (draft.comment.length > 512) problems.push('comment');
  return problems;
}

/** The body the API takes (HARuleRequest without its review fields). Node fields go only with node affinity. */
export function haRuleOptions(draft: HARuleDraft): HARuleOptions {
  const nodeAffinity = draft.type === 'node-affinity';
  return {
    rule: draft.rule,
    type: draft.type,
    resources: [...draft.resources],
    nodes: nodeAffinity
      ? draft.nodes.map((n) => ({ node: n.node, priority: n.priority.trim() === '' ? null : Number(n.priority) }))
      : [],
    affinity: draft.affinity,
    strict: nodeAffinity ? draft.strict : false,
    disabled: draft.disabled,
    comment: draft.comment,
  };
}
