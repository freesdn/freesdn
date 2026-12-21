// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { describe, expect, it } from 'vitest';
import { draftFromRule, emptyHARuleDraft, haRuleOptions, haRuleProblems, type HARuleDraft } from '../haRuleForm';

const nodeRule: HARuleDraft = {
  ...emptyHARuleDraft(), rule: 'prefer-pve1', resources: ['vm:201'], nodes: [{ node: 'pve1', priority: '2' }, { node: 'pve2', priority: '' }],
};

describe('HA rule form (Proxmox VE 9, HARuleRequest)', () => {
  it('accepts a whole node-affinity rule and sends node priorities as numbers or null', () => {
    expect(haRuleProblems(nodeRule, [], false)).toEqual([]);
    expect(haRuleOptions(nodeRule)).toEqual({
      rule: 'prefer-pve1', type: 'node-affinity', resources: ['vm:201'],
      nodes: [{ node: 'pve1', priority: 2 }, { node: 'pve2', priority: null }],
      affinity: 'positive', strict: false, disabled: false, comment: '',
    });
  });

  it('refuses what the API refuses: bad or taken name, no nodes, a bad priority, one resource kept together', () => {
    expect(haRuleProblems({ ...nodeRule, rule: '1bad' }, [], false)).toEqual(['name']);
    expect(haRuleProblems({ ...nodeRule, rule: 'a' }, [], false)).toEqual(['name']);
    expect(haRuleProblems(nodeRule, ['prefer-pve1'], false)).toEqual(['nameTaken']);
    expect(haRuleProblems({ ...nodeRule, nodes: [] }, [], false)).toEqual(['nodes']);
    expect(haRuleProblems({ ...nodeRule, nodes: [{ node: 'pve1', priority: '1000001' }] }, [], false)).toEqual(['priority']);
    expect(haRuleProblems({ ...nodeRule, nodes: [{ node: 'pve1', priority: '-1' }] }, [], false)).toEqual(['priority']);
    expect(haRuleProblems({ ...nodeRule, resources: [] }, [], false)).toEqual(['resources']);
    expect(haRuleProblems({ ...nodeRule, type: 'resource-affinity' }, [], false)).toEqual(['twoResources']);
  });

  it('an edit keeps its own name, which is taken by itself', () => {
    expect(haRuleProblems(nodeRule, ['prefer-pve1'], true)).toEqual([]);
  });

  it('a resource-affinity rule sends no nodes and no strict', () => {
    const draft: HARuleDraft = { ...nodeRule, type: 'resource-affinity', resources: ['vm:201', 'ct:200'], strict: true, affinity: 'negative' };
    expect(haRuleProblems(draft, [], false)).toEqual([]);
    expect(haRuleOptions(draft)).toMatchObject({ nodes: [], strict: false, affinity: 'negative' });
  });

  it('reads a listed rule back into the form', () => {
    expect(draftFromRule({
      rule: 'apart', type: 'resource-affinity', resources: ['vm:201', 'vm:202'], nodes: [],
      affinity: 'negative', strict: false, disabled: true, comment: 'spread',
    })).toEqual({
      rule: 'apart', type: 'resource-affinity', resources: ['vm:201', 'vm:202'], nodes: [],
      affinity: 'negative', strict: false, disabled: true, comment: 'spread',
    });
    expect(draftFromRule({
      rule: 'pin', type: 'node-affinity', resources: ['vm:201'], nodes: [{ node: 'pve1', priority: null }],
      affinity: 'positive', strict: true, disabled: false, comment: '',
    }).nodes).toEqual([{ node: 'pve1', priority: '' }]);
  });
});
