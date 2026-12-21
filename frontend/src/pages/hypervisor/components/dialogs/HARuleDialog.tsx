// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import type { ClusterOperationSpec, HypervisorHARule } from '@/lib/api/hypervisor';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { Input } from '@/components/ui/input';
import { Label, RequiredMark } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import {
  draftFromRule, emptyHARuleDraft, haRuleOptions, haRuleProblems, HA_RULE_PRIORITY_MAX, type HARuleDraft,
} from '../haRuleForm';

/**
 * Create or edit a Proxmox VE 9 HA rule. The dialog only builds the rule; the reviewed cluster operation dialog
 * reads the cluster, freezes the request and sends it. A rule names HA resources only, so the choices are the HA
 * resources, never every guest, and its nodes are the cluster's.
 */
export function HARuleDialog({ rule, haResourceSids, nodeNames, takenNames, onClose, onReview }: {
  /** The rule to edit; omitted for a new rule. */
  rule?: HypervisorHARule;
  haResourceSids: string[];
  nodeNames: string[];
  takenNames: string[];
  onClose: () => void;
  onReview: (spec: ClusterOperationSpec) => void;
}) {
  const { t } = useTranslation('hypervisor');
  const editing = !!rule;
  const [draft, setDraft] = useState<HARuleDraft>(() => (rule ? draftFromRule(rule) : emptyHARuleDraft()));
  const set = (patch: Partial<HARuleDraft>) => setDraft((d) => ({ ...d, ...patch }));
  const problems = haRuleProblems(draft, takenNames, editing);
  // An edited rule keeps a resource or node the lists no longer offer, so it can be seen and taken out.
  const sids = [...new Set([...haResourceSids, ...draft.resources])].sort();
  const nodes = [...new Set([...nodeNames, ...draft.nodes.map((n) => n.node)])].sort();
  const nodeAffinity = draft.type === 'node-affinity';
  const toggleResource = (sid: string, on: boolean) =>
    set({ resources: on ? [...draft.resources, sid] : draft.resources.filter((r) => r !== sid) });
  const toggleNode = (node: string, on: boolean) =>
    set({ nodes: on ? [...draft.nodes, { node, priority: '' }] : draft.nodes.filter((n) => n.node !== node) });
  const setPriority = (node: string, priority: string) =>
    set({ nodes: draft.nodes.map((n) => (n.node === node ? { ...n, priority } : n)) });
  const P = 'HypervisorPage.haRuleDialog';
  const review = () => {
    if (problems.length === 0) onReview({ action: editing ? 'ha.rule.update' : 'ha.rule.create', target: draft.rule, options: haRuleOptions(draft) });
  };

  return (
    <Dialog open onOpenChange={(open) => { if (!open) onClose(); }}>
      <DialogContent className="sm:max-w-lg max-h-[90vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>{editing ? t(`${P}.editTitle`, { name: draft.rule }) : t(`${P}.createTitle`)}</DialogTitle>
          <DialogDescription>{t(`${P}.description`)}</DialogDescription>
        </DialogHeader>
        <form onSubmit={(e) => { e.preventDefault(); review(); }}>
        <div className="space-y-4">
          {!editing && (
            <div>
              <Label htmlFor="ha-rule-name">{t(`${P}.name`)}<RequiredMark /></Label>
              <Input verbatim id="ha-rule-name" value={draft.rule} autoComplete="off" aria-required="true"
                aria-invalid={problems.includes('name') || problems.includes('nameTaken') ? (draft.rule ? true : undefined) : undefined}
                onChange={(e) => set({ rule: e.target.value })} placeholder="prefer-node1" />
              <p className="text-xs text-muted-foreground mt-1">
                {draft.rule && problems.includes('nameTaken') ? t(`${P}.nameTaken`) : t(`${P}.nameHint`)}
              </p>
            </div>
          )}
          <div>
            <Label htmlFor="ha-rule-type">{t('HypervisorPage.ha.ruleType')}</Label>
            <Select value={draft.type} disabled={editing}
              onValueChange={(v) => set({ type: v === 'resource-affinity' ? 'resource-affinity' : 'node-affinity' })}>
              <SelectTrigger id="ha-rule-type"><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="node-affinity">{t('HypervisorPage.ha.ruleTypes.node-affinity')}</SelectItem>
                <SelectItem value="resource-affinity">{t('HypervisorPage.ha.ruleTypes.resource-affinity')}</SelectItem>
              </SelectContent>
            </Select>
            <p className="text-xs text-muted-foreground mt-1">
              {editing ? t(`${P}.typeFixed`) : t(nodeAffinity ? `${P}.nodeAffinityHint` : `${P}.resourceAffinityHint`)}
            </p>
          </div>
          <fieldset>
            <legend className="text-sm font-medium">{t('HypervisorPage.ha.ruleResources')}<RequiredMark /></legend>
            {sids.length === 0 ? (
              <p className="text-xs text-muted-foreground mt-1">{t(`${P}.noResources`)}</p>
            ) : (
              <div className="mt-2 grid grid-cols-2 gap-2 sm:grid-cols-3">
                {sids.map((sid) => (
                  <label key={sid} className="flex items-center gap-2 text-sm font-mono cursor-pointer">
                    <Checkbox checked={draft.resources.includes(sid)} onCheckedChange={(c) => toggleResource(sid, c === true)} />
                    {sid}
                  </label>
                ))}
              </div>
            )}
            <p className="text-xs text-muted-foreground mt-1">
              {t(nodeAffinity ? `${P}.resourcesHint` : `${P}.twoResourcesHint`)}
            </p>
          </fieldset>
          <div>
            <Label htmlFor="ha-rule-affinity">{t(`${P}.affinity`)}</Label>
            <Select value={draft.affinity} onValueChange={(v) => set({ affinity: v === 'negative' ? 'negative' : 'positive' })}>
              <SelectTrigger id="ha-rule-affinity"><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="positive">{t(nodeAffinity ? 'HypervisorPage.ha.nodeAffinities.positive' : 'HypervisorPage.ha.affinities.positive')}</SelectItem>
                <SelectItem value="negative">{t(nodeAffinity ? 'HypervisorPage.ha.nodeAffinities.negative' : 'HypervisorPage.ha.affinities.negative')}</SelectItem>
              </SelectContent>
            </Select>
          </div>
          {nodeAffinity && (
            <fieldset>
              <legend className="text-sm font-medium">{t('HypervisorPage.ha.nodes')}<RequiredMark /></legend>
              <div className="mt-2 space-y-2">
                {nodes.map((node) => {
                  const picked = draft.nodes.find((n) => n.node === node);
                  return (
                    <div key={node} className="flex items-center gap-3">
                      <label className="flex min-w-0 flex-1 items-center gap-2 text-sm cursor-pointer">
                        <Checkbox checked={!!picked} onCheckedChange={(c) => toggleNode(node, c === true)} />
                        <span className="truncate" title={node}>{node}</span>
                      </label>
                      <Input className="w-32" inputMode="numeric" disabled={!picked} value={picked?.priority ?? ''}
                        aria-label={t(`${P}.priorityFor`, { node })} placeholder={t(`${P}.priorityPlaceholder`)}
                        aria-invalid={picked && picked.priority.trim() !== '' && problems.includes('priority') ? true : undefined}
                        onChange={(e) => setPriority(node, e.target.value)} />
                    </div>
                  );
                })}
              </div>
              <p className="text-xs text-muted-foreground mt-1">{t(`${P}.priorityHint`, { max: HA_RULE_PRIORITY_MAX })}</p>
            </fieldset>
          )}
          {nodeAffinity && (
            <label className="flex items-start gap-2 cursor-pointer">
              <Checkbox className="mt-0.5" checked={draft.strict} onCheckedChange={(c) => set({ strict: c === true })} />
              <span className="text-sm">{t(`${P}.strict`)}</span>
            </label>
          )}
          <label className="flex items-start gap-2 cursor-pointer">
            <Checkbox className="mt-0.5" checked={draft.disabled} onCheckedChange={(c) => set({ disabled: c === true })} />
            <span className="text-sm">{t(`${P}.disabled`)}</span>
          </label>
          <div>
            <Label htmlFor="ha-rule-comment">{t('HypervisorPage.firewallDialog.commentOptional')}</Label>
            <Input id="ha-rule-comment" value={draft.comment} maxLength={512} onChange={(e) => set({ comment: e.target.value })} />
          </div>
          {!draft.disabled && <p className="text-sm text-warning">{t('ClusterOperationDialog.ruleMoves')}</p>}
        </div>
        <DialogFooter className="mt-4">
          <Button type="button" variant="outline" onClick={onClose}>{t('HypervisorPage.actions.cancel')}</Button>
          <Button type="submit" disabled={problems.length > 0}>{t('ClusterOperationDialog.review')}</Button>
        </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
