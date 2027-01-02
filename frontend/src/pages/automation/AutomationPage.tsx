// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Automation Rules Page
 * 
 * Manage automation rules with CRUD operations and execution history.
 */
import React, { useCallback, useEffect, useState } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { TableScroller } from '@/components/ui/table';
import { useQuery } from '@tanstack/react-query';
import { z } from 'zod';
import { typedNumber } from '@/lib/typedNumber';
import { useFieldArray, type UseFormReturn } from 'react-hook-form';
import { PageHeader } from '@/components/layout';
import { CapabilityMaturityBadge } from '@/components/ui/capability-maturity-badge';
import { Skeleton } from '@/components/ui/skeleton';
import { StatusBadge, type StatusVariant } from '@/components/ui/status-indicator';
import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';
import { FormDialog } from '@/components/ui/form-dialog';
import { FormControl, FormField, FormItem, FormLabel, FormMessage } from '@/components/ui/form';
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectLabel,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { automationApi, AutomationRule, AutomationExecution, getApiErrorMessage } from '@/lib/api';
import { changedDescription } from '@/lib/changedDescription';
import { AlertTriangle, Zap, Plus, History, MoreVertical, Pencil, PlayCircle, Trash2 } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Tabs, TabsContent, TabsList, TabsTrigger, TabCount } from '@/components/ui/tabs';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { EmptyState, ErrorState, FailedRead } from '@/components/ui/empty-state';
import { ListCapNote } from '@/components/ui/list-cap-note';
import { useToast } from '@/hooks/use-toast';
import { useConfirm } from '@/hooks';
import { useEventCategories } from '@/hooks/useEventCategories';
import { formatLocale, formatDateTime } from '@/lib/formatLocale';
import { Switch } from '@/components/ui/switch';
import { formatElapsedMs } from '@/lib/duration';
import { humanizeValue, keyLabel } from '@/lib/statusText';
import type { AutomationAction } from '@/lib/api/types';
import {
  TARGET_KEY,
  actionsFromRows,
  canRemoveRow,
  keepsHidden,
  newActionRow,
  rowsFromActions,
  targetProblem,
  type TargetProblem,
} from './ruleActions';

// --------------- Trigger / Action type metadata ---------------
// `labelKey` is a suffix translated at the render site via
// t(`AutomationPage.triggerTypes.${value}`) / t(`AutomationPage.actionTypes.${labelKey}`).
// Only the two the engine actually drives. schedule / threshold / webhook are
// members of the TriggerType enum with no driver behind them: the backend's
// IMPLEMENTED_TRIGGER_TYPES excludes them and POST /automation/rules refuses
// them outright, so offering them here meant picking one, filling in the form
// and getting a 400 -- or, worse, believing a rule had been created.
const TRIGGER_TYPES = [
  { value: 'event', labelKey: 'event' },
  { value: 'manual', labelKey: 'manual' },
] as const;

const ACTION_TYPE_OPTIONS = [
  { value: 'device.reboot', labelKey: 'deviceReboot' },
  { value: 'device.poe_cycle', labelKey: 'devicePoeCycle' },
  { value: 'device.locate', labelKey: 'deviceLocate' },
  { value: 'device.config', labelKey: 'deviceConfig' },
  { value: 'network.block_client', labelKey: 'networkBlockClient' },
  { value: 'network.unblock_client', labelKey: 'networkUnblockClient' },
  { value: 'network.quarantine', labelKey: 'networkQuarantine' },
  { value: 'alert.create', labelKey: 'alertCreate' },
  { value: 'alert.resolve', labelKey: 'alertResolve' },
  { value: 'notify.email', labelKey: 'notifyEmail' },
  { value: 'notify.webhook', labelKey: 'notifyWebhook' },
  { value: 'notify.slack', labelKey: 'notifySlack' },
  { value: 'notify.in_app', labelKey: 'notifyInApp' },
  { value: 'script.run', labelKey: 'scriptRun' },
  { value: 'api.call', labelKey: 'apiCall' },
] as const;

// Actions that work but are only created through the API: the form has no fields for their settings, so it does not
// offer them. A rule that has one shows its name; the field was empty.
const API_ONLY_ACTIONS: Record<string, string> = {
  'camera.ptz': 'cameraPtz',
  'camera.snapshot': 'cameraSnapshot',
  'camera.motion_detection': 'cameraMotionDetection',
  'camera.reboot': 'cameraReboot',
  'fabric.operation': 'fabricOperation',
  'llm.classify': 'llmClassify',
  'llm.extract': 'llmExtract',
  'llm.summarize': 'llmSummarize',
};
const isListedAction = (type: string) => ACTION_TYPE_OPTIONS.some((a) => a.value === type);

// Trigger type icons
const triggerIcons: Record<string, React.ReactNode> = {
  event: (
    <svg aria-hidden="true" className="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor">
      <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M13 10V3L4 14h7v7l9-11h-7z" />
    </svg>
  ),
  schedule: (
    <svg aria-hidden="true" className="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor">
      <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 8v4l3 3m6-3a9 9 0 11-18 0 9 9 0 0118 0z" />
    </svg>
  ),
  threshold: (
    <svg aria-hidden="true" className="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor">
      <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 19v-6a2 2 0 00-2-2H5a2 2 0 00-2 2v6a2 2 0 002 2h2a2 2 0 002-2zm0 0V9a2 2 0 012-2h2a2 2 0 012 2v10m-6 0a2 2 0 002 2h2a2 2 0 002-2m0 0V5a2 2 0 012-2h2a2 2 0 012 2v14a2 2 0 01-2 2h-2a2 2 0 01-2-2z" />
    </svg>
  ),
  manual: (
    <svg aria-hidden="true" className="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor">
      <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M15 15l-2 5L9 9l11 4-5 2zm0 0l5 5M7.188 2.239l.777 2.897M5.136 7.965l-2.898-.777M13.95 4.05l-2.122 2.122m-5.657 5.656l-2.12 2.122" />
    </svg>
  ),
};

interface RuleCardProps {
  rule: AutomationRule;
  onToggle: (id: string, enabled: boolean) => void;
  onDelete: (id: string) => void;
  onTrigger: (id: string) => void;
  onEdit: (rule: AutomationRule) => void;
}

// Helper to check if rule is enabled
const isRuleEnabled = (rule: AutomationRule) => rule.status === 'active';

/**
 * Why the worker skips a rule, in the reader's language; null while it runs. A code this page does not know falls
 * back to the backend's English text rather than saying nothing.
 */
export function automationPausedReason(
  t: (key: string, opts?: Record<string, unknown>) => string,
  rule: Pick<AutomationRule, 'paused_reason' | 'paused_reason_code'>,
): string | null {
  const code = rule.paused_reason_code ?? null;
  if (!code && !rule.paused_reason) return null;
  if (code === 'author_cannot_edit') return t('AutomationPage.paused.reasons.author_cannot_edit');
  return rule.paused_reason ?? null;
}

/**
 * Its stored conditions cannot be read (since 27.01): no event starts the rule, a run by hand does. Saving it from this
 * page changes nothing about it, because the page sends no conditions.
 */
const conditionsUnreadable = (rule: Pick<AutomationRule, 'paused_reason_code'>) =>
  rule.paused_reason_code === 'conditions_unreadable';

const RuleCard: React.FC<RuleCardProps> = ({ rule, onToggle, onDelete, onTrigger, onEdit }) => {
  const { t } = useTranslation('automation');
  const enabled = isRuleEnabled(rule);
  const paused = automationPausedReason(t, rule);
  const runOff = !!paused && !conditionsUnreadable(rule);

  return (
    <div className="bg-card rounded-xl shadow-sm border border-border p-6 hover:shadow-md transition-shadow">
      <div className="flex items-start justify-between">
        <div className="flex items-center space-x-3">
          <div className={`p-2 rounded-lg ${enabled ? 'bg-primary/10 text-primary' : 'bg-muted text-muted-foreground'}`}>
            {triggerIcons[rule.trigger_type] || triggerIcons.manual}
          </div>
          <div>
            <h2 className="font-semibold text-foreground">{rule.name}</h2>
            <p className="text-sm text-muted-foreground">{rule.description || t('AutomationPage.ruleCard.noDescription')}</p>
          </div>
        </div>
        
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button variant="ghost" size="icon" aria-label={t('AutomationPage.ruleCard.moreActionsNamed', { name: rule.name })} className="shrink-0 text-muted-foreground">
              <MoreVertical className="h-5 w-5" />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" className="w-48">
            <DropdownMenuItem onClick={() => onEdit(rule)}>
              <Pencil className="mr-2 h-4 w-4" />
              {t('AutomationPage.ruleCard.actions.edit')}
            </DropdownMenuItem>
            <DropdownMenuItem
              onClick={() => !runOff && onTrigger(rule.id)}
              disabled={runOff}
              title={runOff ? t('AutomationPage.paused.runNowOff') : undefined}
            >
              <PlayCircle className="mr-2 h-4 w-4" />
              {t('AutomationPage.ruleCard.actions.runNow')}
            </DropdownMenuItem>
            <DropdownMenuItem onClick={() => onDelete(rule.id)} className="text-destructive focus:text-destructive">
              <Trash2 className="mr-2 h-4 w-4" />
              {t('AutomationPage.ruleCard.actions.delete')}
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </div>

      {paused && (
        <p className="mt-3 flex items-start gap-2 rounded-md border border-warning/40 px-3 py-2 text-sm text-foreground">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-warning" />
          <span>
            {conditionsUnreadable(rule)
              ? t('AutomationPage.paused.conditionsUnreadable')
              : t('AutomationPage.paused.banner', { reason: paused })}
          </span>
        </p>
      )}

      <div className="mt-4 flex flex-wrap items-center gap-x-6 gap-y-1 text-sm">
        <div className="flex items-center text-muted-foreground">
          <span>{t(`AutomationPage.triggerTypes.${rule.trigger_type}`, { defaultValue: humanizeValue(rule.trigger_type) })}</span>
        </div>
        <div className="flex items-center text-muted-foreground">
          <span>{t('AutomationPage.ruleCard.actionsCount', { count: rule.actions?.length || 0, n: (rule.actions?.length || 0).toLocaleString(formatLocale()) })}</span>
        </div>
        <div className="flex items-center text-muted-foreground">
          <span>{t('AutomationPage.ruleCard.executionsCount', { count: rule.trigger_count || 0, n: (rule.trigger_count || 0).toLocaleString(formatLocale()) })}</span>
        </div>
        {rule.last_triggered && (
          <div className="flex items-center text-muted-foreground">
            <span>{t('AutomationPage.ruleCard.lastTriggered', { date: formatDateTime(new Date(rule.last_triggered), 'date') })}</span>
          </div>
        )}
      </div>

      <div className="mt-4 flex items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
          <span className="text-sm text-muted-foreground">{t('AutomationPage.ruleCard.priority', { value: rule.priority })}</span>
          {rule.cooldown_seconds > 0 && (
            <span className="text-sm text-muted-foreground">{t('AutomationPage.ruleCard.cooldown', { value: rule.cooldown_seconds })}</span>
          )}
          {/* A paused rule is not run whatever its status says, so the status gives way to why. */}
          {paused ? (
            <span title={paused}>
              <StatusBadge variant="warning" hideIcon size="sm">{t('AutomationPage.paused.badge')}</StatusBadge>
              <span className="sr-only">: {paused}</span>
            </span>
          ) : (
          <StatusBadge
            variant={
              rule.status === 'active' ? 'success' :
              rule.status === 'paused' ? 'warning' :
              rule.status === 'error' ? 'error' :
              'neutral'
            }
            hideIcon
            size="sm"
          >
            {t(`AutomationPage.status.${rule.status}`, { defaultValue: rule.status })}
          </StatusBadge>
          )}
        </div>
        
        <Switch
          aria-label={t('common:enableNamed', { name: rule.name })}
          checked={enabled}
          onCheckedChange={(checked) => onToggle(rule.id, checked)}
        />
      </div>
    </div>
  );
};

interface ExecutionRowProps {
  execution: AutomationExecution;
  /** The rule's name when the rule is loaded; the short id (full id on hover) otherwise. */
  ruleName?: string;
}

export const ExecutionRow: React.FC<ExecutionRowProps> = ({ execution, ruleName }) => {
  const { t } = useTranslation('automation');
  // A run whose rule was deleted keeps its history: rule_id is null and rule_name is the name it ran under.
  const ruleDeleted = execution.rule_id == null;
  const ruleLabel = ruleName
    ?? execution.rule_name
    ?? (execution.rule_id != null ? `${execution.rule_id.slice(0, 8)}…` : t('AutomationPage.executionRow.deletedRule'));
  const actionsCount = Array.isArray(execution.actions_executed) ? execution.actions_executed.length : 0;
  // Backend returns ``success: bool`` + ``triggered_at`` + ``error``.
  // Previous code read non-existent ``status`` / ``started_at`` /
  // ``error_message`` → rows rendered as "neutral / Invalid Date".
  const successVariant: StatusVariant = execution.success ? 'success' : 'error';
  const successLabel = execution.success
    ? t('AutomationPage.executionRow.success')
    : t('AutomationPage.executionRow.failed');

  return (
    <tr className="hover:bg-muted/50">
      <td className="px-4 py-3 whitespace-nowrap">
        <span className="text-sm font-medium text-foreground" title={execution.rule_id ?? undefined}>
          {ruleLabel}
        </span>
        {ruleDeleted && execution.rule_name && (
          <span className="ml-2 text-xs text-muted-foreground">{t('AutomationPage.executionRow.deletedRule')}</span>
        )}
      </td>
      <td className="px-4 py-3 whitespace-nowrap">
        <StatusBadge variant={successVariant} hideIcon size="sm">
          {successLabel}
        </StatusBadge>
      </td>
      <td className="px-4 py-3 whitespace-nowrap text-sm text-muted-foreground">
        {t('AutomationPage.executionRow.actionsCount', { count: actionsCount, n: actionsCount.toLocaleString(formatLocale()) })}
      </td>
      <td className="px-4 py-3 whitespace-nowrap text-sm text-muted-foreground">
        {execution.duration_ms ? formatElapsedMs(execution.duration_ms) : '-'}
      </td>
      <td className="px-4 py-3 whitespace-nowrap text-sm text-muted-foreground">
        {formatDateTime(new Date(execution.triggered_at))}
      </td>
      <td className="px-4 py-3 whitespace-nowrap text-sm text-muted-foreground">
        {execution.error ? (
          <span className="text-destructive line-clamp-3 break-words whitespace-normal min-w-48 max-w-xs" title={execution.error}>
            {execution.error}
          </span>
        ) : (
          '-'
        )}
      </td>
    </tr>
  );
};

// --------------- Action rows ---------------

const MAX_ACTIONS = 50;

interface ActionRowsProps {
  form: UseFormReturn<CreateRuleFormValues>;
  original: AutomationAction[] | undefined;
  implementedActions: Set<string> | undefined;
}

/**
 * The rule's actions, in order: each with its type and, for a webhook, email or Slack action, where it sends.
 * Actions are added at the end and never reordered (a hidden setting must stay where it is stored).
 */
const ActionRows: React.FC<ActionRowsProps> = ({ form, original, implementedActions }) => {
  const { t } = useTranslation('automation');
  const { fields, append, remove } = useFieldArray({ control: form.control, name: 'actions' });
  const rows = form.watch('actions');
  const storedRows = React.useMemo(() => rowsFromActions(original), [original]);

  const changeType = (index: number, actionType: string) => {
    const row = rows[index];
    const stored = row.origin !== null ? storedRows[row.origin] : undefined;
    // Back to the stored type: the stored target (or its hidden marker) comes back. Another type starts empty.
    const next = stored && stored.action_type === actionType
      ? { ...stored }
      : { origin: row.origin, action_type: actionType, target: '', hidden: false };
    form.setValue(`actions.${index}`, next, { shouldDirty: true, shouldValidate: form.formState.isSubmitted });
  };

  return (
    <fieldset className="space-y-3">
      <legend className="mb-2 text-sm font-medium">{t('AutomationPage.createModal.fields.action.label')}</legend>
      {fields.map((field, index) => {
        const row = rows[index] ?? field;
        const key = TARGET_KEY[row.action_type];
        const hiddenKept = keepsHidden(row, original);
        const removable = canRemoveRow(rows, index, original);
        // The stored type stays in the list also after another one is picked, so that it can be put back.
        const storedType = row.origin !== null ? storedRows[row.origin]?.action_type : undefined;
        const apiOnly = storedType !== undefined && !isListedAction(storedType) ? storedType : null;
        const n = index + 1;
        return (
          <div key={field.id} className="space-y-2 rounded-md border border-border p-3">
            <div className="flex items-end gap-2">
              <div className="min-w-0 flex-1">
                <Select value={row.action_type} onValueChange={(v) => changeType(index, v)}>
                  <SelectTrigger aria-label={t('AutomationPage.createModal.actions.typeLabel', { n })}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {ACTION_TYPE_OPTIONS.filter(
                      // Keep an existing rule's current action visible when editing.
                      (a) => !implementedActions || implementedActions.has(a.value) || a.value === row.action_type,
                    ).map((a) => (
                      <SelectItem key={a.value} value={a.value}>{t(`AutomationPage.actionTypes.${a.labelKey}`)}</SelectItem>
                    ))}
                    {apiOnly && (
                      <SelectItem value={apiOnly}>
                        {t(`AutomationPage.actionTypes.${API_ONLY_ACTIONS[apiOnly] ?? 'other'}`, { defaultValue: keyLabel(apiOnly.replace(/\./g, ' ')) })}
                      </SelectItem>
                    )}
                  </SelectContent>
                </Select>
              </div>
              <Button
                type="button"
                variant="ghost"
                size="icon"
                aria-label={t('AutomationPage.createModal.actions.remove', { n })}
                title={
                  removable
                    ? undefined
                    : rows.length <= 1
                      ? t('AutomationPage.createModal.actions.removeLast')
                      : t('AutomationPage.createModal.actions.removeBlocked')
                }
                disabled={!removable}
                onClick={() => remove(index)}
              >
                <Trash2 className="h-4 w-4" />
              </Button>
            </div>
            {/* Why this action cannot go, where everyone sees it: a disabled button shows no hover text. */}
            {!removable && rows.length > 1 && (
              <p className="text-xs text-muted-foreground">{t('AutomationPage.createModal.actions.removeBlocked')}</p>
            )}
            {key ? (
              <FormField
                control={form.control}
                name={`actions.${index}.target`}
                render={({ field: f }) => (
                  <FormItem>
                    <FormLabel>{t(`AutomationPage.createModal.actions.target.${key}`)}</FormLabel>
                    <FormControl>
                      <Input
                        {...f}
                        aria-required={key === 'to' || undefined}
                        type={key === 'to' ? 'email' : key === 'url' ? 'url' : 'text'}
                        autoComplete="off"
                        placeholder={
                          row.hidden && row.origin !== null && storedRows[row.origin]?.action_type === row.action_type
                            ? t('AutomationPage.createModal.actions.hiddenPlaceholder')
                            : t(`AutomationPage.createModal.actions.placeholder.${key}`)
                        }
                      />
                    </FormControl>
                    {hiddenKept ? (
                      <p className="text-xs text-muted-foreground">{t('AutomationPage.createModal.actions.hiddenHint')}</p>
                    ) : key !== 'to' && !row.hidden && (
                      <p className="text-xs text-muted-foreground">{t(`AutomationPage.createModal.actions.optionalHint.${key}`)}</p>
                    )}
                    <FormMessage />
                  </FormItem>
                )}
              />
            ) : row.action_type === 'notify.in_app' ? (
              <p className="text-xs text-muted-foreground">{t('AutomationPage.createModal.actions.inAppHint')}</p>
            ) : row.action_type === apiOnly ? (
              <p className="text-xs text-muted-foreground">{t('AutomationPage.createModal.actions.keptHint')}</p>
            ) : null}
          </div>
        );
      })}
      <Button
        type="button"
        variant="outline"
        size="sm"
        disabled={fields.length >= MAX_ACTIONS}
        onClick={() => append(newActionRow())}
      >
        <Plus className="mr-2 h-4 w-4" />
        {t('AutomationPage.createModal.actions.add')}
      </Button>
    </fieldset>
  );
};

// --------------- Create Rule Modal ---------------

const createRuleSchema = z
  .object({
    name: z.string().trim().min(1, 'Rule name is required').max(255), // the server's own limits
    description: z.string().max(2000),
    trigger_type: z.string().min(1),
    // Which event fires the rule. There was no field for this at all, so the
    // form posted an empty trigger_config -- and the engine read a missing
    // event_pattern as "*", meaning every rule created here fired on EVERY
    // event in the organisation. An operator writing "notify me when a device
    // goes offline" was notified about controller syncs, discovery runs and
    // every alert. The backend now refuses a pattern-less event rule; this is
    // the field that lets one be written.
    event_pattern: z.string(),
    actions: z
      .array(
        z.object({
          origin: z.number().nullable(),
          action_type: z.string().min(1),
          target: z.string(),
          hidden: z.boolean(),
        }),
      )
      .min(1)
      .max(MAX_ACTIONS),
    priority: typedNumber((n) => n.int().min(0).max(1000)),
    cooldown_seconds: typedNumber((n) => n.int().min(0).max(86_400)), // the server's own limit
  })
  .refine((v) => v.trigger_type !== 'event' || v.event_pattern.trim().length > 0, {
    message: 'Choose the event that triggers this rule',
    path: ['event_pattern'],
    // Also while another field is wrong: a cooldown left empty kept this message back until the next try.
    when: () => true,
  });
type CreateRuleFormValues = z.infer<typeof createRuleSchema>;

const TARGET_MESSAGES: Record<Exclude<TargetProblem, null>, string> = {
  required: 'Enter where this action sends to',
  url: 'Enter a web address that starts with http or https',
  email: 'Enter an email address',
};

/** The schema plus each action's target, checked against the stored actions (a hidden target left empty is kept). */
function ruleSchemaFor(original: AutomationAction[] | undefined) {
  return createRuleSchema.superRefine((v, ctx) => {
    v.actions.forEach((row, i) => {
      const problem = targetProblem(row, original);
      if (problem) ctx.addIssue({ code: 'custom', message: TARGET_MESSAGES[problem], path: ['actions', i, 'target'] });
    });
  }, { when: () => true });
}

const createRuleDefaults: CreateRuleFormValues = {
  name: '',
  description: '',
  trigger_type: 'event',
  event_pattern: '',
  actions: [newActionRow()],
  priority: 0,
  cooldown_seconds: 60,
};

interface RuleFormModalProps {
  isOpen: boolean;
  onClose: () => void;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  onSubmit: (data: any) => Promise<void>;
  /** When set, the dialog runs in edit mode and prefills from this rule. */
  rule?: AutomationRule | null;
}

// Unified create/edit dialog. ``FormDialog`` re-seeds ``defaultValues`` every
// time it opens, so switching ``rule`` reliably prefills the edit form.
const RuleFormModal: React.FC<RuleFormModalProps> = ({ isOpen, onClose, onSubmit, rule }) => {
  // The event list comes from the backend, not a hardcoded array. That is what
  // makes a newly published event -- collector.syslog.received, say -- appear
  // here without anyone remembering to add it, which is the same registry the
  // Integrations page and the webhook validator read.
  const eventsQuery = useEventCategories(isOpen);
  const eventCategories = eventsQuery.data ?? [];
  // FreeSDN names its event groups on the Integrations page already; one it does not know keeps the server's words.
  const { t: tIntegrations } = useTranslation('integrations');
  const eventGroupText = (name: string) =>
    tIntegrations(`IntegrationsPage.eventGroups.${name.replace(/ events$/i, '').toLowerCase().replace(/\W+/g, '_')}`, { defaultValue: name });

  // Actions work the same way: the engine reports which action types have a
  // handler. This picker used to offer all fifteen below, and nine of them
  // (device.*, network.*, script.run, api.call) have no handler, so choosing
  // one ended in a refusal at save time. Until the answer arrives, or if the
  // request fails, the full list is shown and the server still refuses.
  const { data: implementedActions } = useQuery<Set<string>>({
    queryKey: ['automation-action-types'],
    queryFn: async () =>
      new Set(((await automationApi.getActionTypes()).data.action_types ?? []).map((a) => String(a.value))),
    staleTime: 5 * 60 * 1000,
    enabled: isOpen,
  });

  const { t } = useTranslation('automation');
  const isEdit = !!rule;
  const schema = React.useMemo(() => ruleSchemaFor(rule?.actions), [rule]);
  const defaultValues: CreateRuleFormValues = rule
    ? {
        name: rule.name,
        description: rule.description || '',
        trigger_type: rule.trigger_type,
        // Prefilled, or editing an existing rule would blank its pattern and
        // the save would either be refused or narrow the rule to nothing.
        event_pattern: String(
          (rule.trigger_config as Record<string, unknown> | undefined)?.event_pattern ?? '',
        ),
        actions: rowsFromActions(rule.actions),
        priority: rule.priority,
        cooldown_seconds: rule.cooldown_seconds,
      }
    : createRuleDefaults;

  return (
    <FormDialog<CreateRuleFormValues>
      noValidate
      open={isOpen}
      onOpenChange={(next) => { if (!next) onClose(); }}
      title={isEdit ? t('AutomationPage.createModal.editTitle') : t('AutomationPage.createModal.title')}
      schema={schema}
      defaultValues={defaultValues}
      submitLabel={isEdit ? t('common:save') : t('AutomationPage.createModal.submitLabel')}
      contentClassName="sm:max-w-lg"
      onSubmit={async (values) => {
        if (isEdit && rule) {
          // Each stored action keeps what the form does not edit, hidden settings included, in its place.
          const pattern = values.event_pattern.trim();
          const eventChanged =
            values.trigger_type === 'event'
            && (rule.trigger_type !== 'event' || pattern !== defaultValues.event_pattern);
          const nextActions = actionsFromRows(values.actions, rule.actions);
          await onSubmit({
            name: values.name,
            description: changedDescription(values.description, rule.description),
            trigger_type: values.trigger_type,
            // The form edits the event only; whatever else the trigger holds goes back as it was.
            ...(eventChanged && { trigger_config: { ...rule.trigger_config, event_pattern: pattern } }),
            actions: nextActions,
            priority: values.priority,
            cooldown_seconds: values.cooldown_seconds,
          });
          return;
        }
        await onSubmit({
          name: values.name,
          description: values.description || undefined,
          trigger_type: values.trigger_type,
          trigger_config:
            values.trigger_type === 'event'
              ? { event_pattern: values.event_pattern.trim() }
              : {},
          actions: actionsFromRows(values.actions, undefined),
          priority: values.priority,
          cooldown_seconds: values.cooldown_seconds,
          max_triggers_per_hour: 100,
        });
      }}
    >
      {(form) => (
        <>
          <FormField
            control={form.control}
            name="name"
            render={({ field }) => (
              <FormItem>
                <FormLabel>{t('AutomationPage.createModal.fields.name.label')}</FormLabel>
                <FormControl>
                  <Input aria-required="true" placeholder={t('AutomationPage.createModal.fields.name.placeholder')} {...field} />
                </FormControl>
                <FormMessage />
              </FormItem>
            )}
          />
          <FormField
            control={form.control}
            name="description"
            render={({ field }) => (
              <FormItem>
                <FormLabel>{t('AutomationPage.createModal.fields.description.label')}</FormLabel>
                <FormControl>
                  <Textarea
                    rows={2}
                    placeholder={t('AutomationPage.createModal.fields.description.placeholder')}
                    {...field}
                  />
                </FormControl>
                <FormMessage />
              </FormItem>
            )}
          />
          <FormField
            control={form.control}
            name="trigger_type"
            render={({ field }) => (
              <FormItem>
                <FormLabel>{t('AutomationPage.createModal.fields.triggerType.label')}</FormLabel>
                <Select value={field.value} onValueChange={field.onChange}>
                  <FormControl>
                    <SelectTrigger aria-required="true"><SelectValue /></SelectTrigger>
                  </FormControl>
                  <SelectContent>
                    {TRIGGER_TYPES.map((opt) => (
                      <SelectItem key={opt.value} value={opt.value}>{t(`AutomationPage.triggerTypes.${opt.labelKey}`)}</SelectItem>
                    ))}
                    {/* A rule stored with a trigger that is no longer offered shows it; the field was empty. */}
                    {rule && !TRIGGER_TYPES.some((opt) => opt.value === rule.trigger_type) && (
                      <SelectItem value={rule.trigger_type}>
                        {t(`AutomationPage.triggerTypes.${rule.trigger_type}`, { defaultValue: humanizeValue(rule.trigger_type) })}
                      </SelectItem>
                    )}
                  </SelectContent>
                </Select>
                <FormMessage />
              </FormItem>
            )}
          />
          {form.watch('trigger_type') === 'event' && (
            <FormField
              control={form.control}
              name="event_pattern"
              render={({ field }) => (
                <FormItem>
                  <FormLabel>
                    {t('AutomationPage.createModal.fields.eventPattern.label', {
                      defaultValue: 'Trigger event',
                    })}
                  </FormLabel>
                  {/* Until the events are here, "every event" would be the only choice. */}
                  <Select value={field.value} onValueChange={field.onChange} disabled={eventsQuery.isPending}>
                    <FormControl>
                      <SelectTrigger ref={field.ref} aria-required="true">
                        <SelectValue
                          placeholder={eventsQuery.isPending ? t('common:loading') : t('AutomationPage.createModal.fields.eventPattern.placeholder', {
                            defaultValue: 'Choose the event that fires this rule',
                          })}
                        />
                      </SelectTrigger>
                    </FormControl>
                    <SelectContent>
                      {eventCategories.map((cat) => (
                        <SelectGroup key={cat.name}>
                          <SelectLabel>{eventGroupText(cat.name)}</SelectLabel>
                          {cat.events.map((ev) => (
                            <SelectItem key={ev} value={ev}>{ev}</SelectItem>
                          ))}
                        </SelectGroup>
                      ))}
                      {/* A stored pattern the list does not name ("device.*") stays visible. */}
                      {field.value && field.value !== '*'
                        && !eventCategories.some((cat) => cat.events.includes(field.value)) && (
                        <SelectItem value={field.value}>{field.value}</SelectItem>
                      )}
                      {/* Deliberately last and spelled out. "*" is a valid
                          pattern, and it used to be what you silently got. */}
                      <SelectGroup>
                        <SelectLabel>
                          {t('AutomationPage.createModal.fields.eventPattern.advanced', {
                            defaultValue: 'Advanced',
                          })}
                        </SelectLabel>
                        <SelectItem value="*">
                          {t('AutomationPage.createModal.fields.eventPattern.all', {
                            defaultValue: '* (every event, high volume)',
                          })}
                        </SelectItem>
                      </SelectGroup>
                    </SelectContent>
                  </Select>
                  {/* Without the list, "every event" would be the only choice, and nothing would say why. */}
                  <FailedRead read={eventsQuery} />
                  <FormMessage />
                </FormItem>
              )}
            />
          )}
          <ActionRows form={form} original={rule?.actions} implementedActions={implementedActions} />
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <FormField
              control={form.control}
              name="priority"
              render={({ field }) => (
                <FormItem>
                  <FormLabel>{t('AutomationPage.createModal.fields.priority.label')}</FormLabel>
                  <FormControl>
                    <Input type="number" min={0} max={1000} {...field} />
                  </FormControl>
                  <FormMessage />
                </FormItem>
              )}
            />
            <FormField
              control={form.control}
              name="cooldown_seconds"
              render={({ field }) => (
                <FormItem>
                  <FormLabel>{t('AutomationPage.createModal.fields.cooldown.label')}</FormLabel>
                  <FormControl>
                    <Input type="number" min={0} {...field} />
                  </FormControl>
                  <FormMessage />
                </FormItem>
              )}
            />
          </div>
        </>
      )}
    </FormDialog>
  );
};

// --------------- Main Page ---------------
const AUTOMATION_TABS = ['rules', 'history'] as const;

export default function AutomationPage() {
  const { t } = useTranslation('automation');
  const { toast } = useToast();
  const confirm = useConfirm();
  const navigate = useNavigate();
  const { tab: urlTab } = useParams<{ tab?: string }>();
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const activeTab = AUTOMATION_TABS.includes(urlTab as any) ? (urlTab as 'rules' | 'history') : 'rules';
  const setActiveTab = (v: string) => navigate(v === 'rules' ? '/automation' : `/automation/${v}`, { replace: true });
  const [rules, setRules] = useState<AutomationRule[]>([]);
  const [rulesTotal, setRulesTotal] = useState(0);
  const [executions, setExecutions] = useState<AutomationExecution[]>([]);
  const [executionsTotal, setExecutionsTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  // Two reads: one that failed does not hide what the other brought.
  const [rulesError, setRulesError] = useState<string | null>(null);
  const [historyError, setHistoryError] = useState<string | null>(null);
  const [filterType, setFilterType] = useState<string>('');
  const [filterEnabled, setFilterEnabled] = useState<string>('');
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [editingRule, setEditingRule] = useState<AutomationRule | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    // The filters work on the rows read here: 200 is the server's largest page.
    const params: Record<string, string> = { per_page: '200' };
    const [rulesRes, executionsRes] = await Promise.allSettled([
      automationApi.listRules(params),
      automationApi.listExecutions({ per_page: 20 }),
    ]);
    const problem = (res: PromiseSettledResult<unknown>) => {
      if (res.status === 'fulfilled') return null;
      console.error('Failed to load automation data:', res.reason);
      return getApiErrorMessage(res.reason, t('AutomationPage.errors.loadFailed'));
    };
    setRulesError(problem(rulesRes));
    setHistoryError(problem(executionsRes));
    if (rulesRes.status === 'fulfilled') {
      setRules(rulesRes.value.data.items || []);
      setRulesTotal(rulesRes.value.data.total ?? 0);
    }
    if (executionsRes.status === 'fulfilled') {
      setExecutions(executionsRes.value.data.items || []);
      setExecutionsTotal(executionsRes.value.data.total ?? 0);
    }
    setLoading(false);
  }, [t]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleToggle = async (id: string, enabled: boolean) => {
    try {
      if (enabled) {
        await automationApi.enableRule(id);
      } else {
        await automationApi.disableRule(id);
      }
      // Refresh to get updated status
      loadData();
    } catch (err: unknown) {
      toast({ title: t('AutomationPage.toast.errorTitle'), description: t('AutomationPage.toast.updateFailed', { error: getApiErrorMessage(err) }), variant: "destructive" });
    }
  };

  const handleDelete = async (id: string) => {
    const name = rules.find((r) => r.id === id)?.name ?? id;
    const ok = await confirm({
      title: t('AutomationPage.confirm.delete', { name }),
      description: t('AutomationPage.confirm.deleteDescription'),
      items: [name],
      confirmLabel: t('AutomationPage.confirm.deleteAction'),
      destructive: true,
    });
    if (!ok) return;

    try {
      await automationApi.deleteRule(id);
      setRules((current) => current.filter((r) => r.id !== id));
      setRulesTotal((n) => Math.max(0, n - 1));
    } catch (err: unknown) {
      toast({ title: t('AutomationPage.toast.errorTitle'), description: t('AutomationPage.toast.deleteFailed', { error: getApiErrorMessage(err) }), variant: "destructive" });
    }
  };

  const handleTrigger = async (id: string) => {
    try {
      const { data: run } = await automationApi.triggerRule(id);
      loadData(); // Refresh to show new execution
      // The rule ran, and the reply is 200, but an action of it failed.
      if (run?.success === false) {
        toast({ title: t('AutomationPage.toast.runFailed'), description: run.error ?? undefined, variant: 'destructive' });
        return;
      }
      toast({ title: t('AutomationPage.toast.successTitle'), description: t('AutomationPage.toast.triggered') });
    } catch (err: unknown) {
      toast({ title: t('AutomationPage.toast.errorTitle'), description: t('AutomationPage.toast.triggerFailed', { error: getApiErrorMessage(err) }), variant: "destructive" });
    }
  };

  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const handleCreate = async (data: any) => {
    // Errors propagate to FormDialog's banner; success closes the dialog.
    await automationApi.createRule(data);
    setShowCreateModal(false);
    loadData();
  };

  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const handleUpdate = async (data: any) => {
    if (!editingRule) return;
    // Errors propagate to FormDialog's banner; success closes the dialog.
    await automationApi.updateRule(editingRule.id, data);
    setEditingRule(null);
    loadData();
  };

  const shownRules = rules.filter(
    (r) =>
      (!filterType || r.trigger_type === filterType)
      && (!filterEnabled || r.status === (filterEnabled === 'true' ? 'active' : 'disabled')),
  );
  // What is on screen is from an earlier read. With nothing on screen the tab itself says that the read failed.
  const staleError = activeTab === 'rules' ? rules.length > 0 && rulesError : executions.length > 0 && historyError;
  const clearFilters = () => {
    setFilterType('');
    setFilterEnabled('');
  };

  // Only before there is something to show: reading again after a switch keeps the rules and the place in the list.
  if (loading && rules.length === 0 && executions.length === 0) {
    return (
      <div className="space-y-6">
        <Skeleton className="h-10 w-1/3" />
        <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
          <Skeleton className="h-48 w-full rounded-xl" />
          <Skeleton className="h-48 w-full rounded-xl" />
          <Skeleton className="h-48 w-full rounded-xl" />
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
        {/* Header */}
        <PageHeader
          title={t('AutomationPage.header.title')}
          titleBadge={<CapabilityMaturityBadge capabilityId="automation" />}
          description={t('AutomationPage.header.description')}
          icon={Zap}
          onRefresh={loadData}
          refreshing={loading}
          primaryAction={{
            label: t('AutomationPage.header.createRule'),
            icon: Plus,
            onClick: () => setShowCreateModal(true)
          }}
        />

        {/* Error Alert */}
        {staleError && (
          <div role="alert" className="bg-destructive/10 border border-destructive/20 rounded-lg p-4">
            <span className="text-destructive">{staleError}</span>
          </div>
        )}

        <Tabs value={activeTab} onValueChange={setActiveTab}>
          <TabsList>
            <TabsTrigger value="rules">{t('AutomationPage.tabs.rules')}{!(rulesError && rules.length === 0) && <TabCount>{rules.length}</TabCount>}</TabsTrigger>
            <TabsTrigger value="history">{t('AutomationPage.tabs.history')}</TabsTrigger>
          </TabsList>

          {/* Rules Tab */}
          <TabsContent value="rules" className="space-y-6">
            {/* Filters */}
            <div className="flex flex-wrap items-center gap-3">
              <Select value={filterType || 'all'} onValueChange={(v) => setFilterType(v === 'all' ? '' : v)}>
                <SelectTrigger className="w-full sm:w-auto sm:min-w-[180px] sm:max-w-[280px]" aria-label={t('AutomationPage.filters.allTriggers')}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">{t('AutomationPage.filters.allTriggers')}</SelectItem>
                  <SelectItem value="event">{t('AutomationPage.triggerTypes.event')}</SelectItem>
                  <SelectItem value="schedule">{t('AutomationPage.triggerTypes.schedule')}</SelectItem>
                  <SelectItem value="threshold">{t('AutomationPage.triggerTypes.threshold')}</SelectItem>
                  <SelectItem value="manual">{t('AutomationPage.triggerTypes.manual')}</SelectItem>
                </SelectContent>
              </Select>
              <Select value={filterEnabled || 'all'} onValueChange={(v) => setFilterEnabled(v === 'all' ? '' : v)}>
                <SelectTrigger className="w-full sm:w-auto sm:min-w-[180px] sm:max-w-[280px]" aria-label={t('AutomationPage.filters.allStatus')}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">{t('AutomationPage.filters.allStatus')}</SelectItem>
                  <SelectItem value="true">{t('AutomationPage.filters.enabled')}</SelectItem>
                  <SelectItem value="false">{t('AutomationPage.filters.disabled')}</SelectItem>
                </SelectContent>
              </Select>
            </div>

            <ListCapNote shown={rules.length} total={rulesTotal} />

            {/* Rules Grid */}
            {rules.length === 0 && rulesError ? (
              <ErrorState message={rulesError} onRetry={loadData} variant="card" />
            ) : rules.length === 0 ? (
              <EmptyState
                icon={Zap}
                title={t('AutomationPage.empty.rules.title')}
                description={t('AutomationPage.empty.rules.description')}
                action={{ label: t('AutomationPage.empty.rules.action'), onClick: () => setShowCreateModal(true), icon: Plus }}
                variant="card"
              />
            ) : shownRules.length === 0 ? (
              <EmptyState
                icon={Zap}
                title={t('AutomationPage.empty.filtered.title')}
                description={t('AutomationPage.empty.filtered.description')}
                action={{ label: t('AutomationPage.empty.filtered.action'), onClick: clearFilters }}
                variant="card"
              />
            ) : (
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                {shownRules.map((rule) => (
                  <RuleCard
                    key={rule.id}
                    rule={rule}
                    onToggle={handleToggle}
                    onDelete={handleDelete}
                    onTrigger={handleTrigger}
                    onEdit={setEditingRule}
                  />
                ))}
              </div>
            )}
          </TabsContent>

          {/* History Tab */}
          <TabsContent value="history" className="space-y-3">
          <ListCapNote shown={executions.length} total={executionsTotal} />
          <div className="bg-card rounded-xl shadow-sm border border-border overflow-hidden">
            {executions.length === 0 && historyError ? (
              <ErrorState message={historyError} onRetry={loadData} variant="card" />
            ) : executions.length === 0 ? (
              <EmptyState
                icon={History}
                title={t('AutomationPage.empty.history.title')}
                description={t('AutomationPage.empty.history.description')}
                variant="card"
              />
            ) : (
              <TableScroller>
              <table className="min-w-full divide-y divide-border">
                <thead>
                  <tr>
                    <th className="h-11 whitespace-nowrap px-4 text-left text-sm font-medium text-muted-foreground">
                      {t('AutomationPage.historyTable.rule')}
                    </th>
                    <th className="h-11 whitespace-nowrap px-4 text-left text-sm font-medium text-muted-foreground">
                      {t('AutomationPage.historyTable.status')}
                    </th>
                    <th className="h-11 whitespace-nowrap px-4 text-left text-sm font-medium text-muted-foreground">
                      {t('AutomationPage.historyTable.actions')}
                    </th>
                    <th className="h-11 whitespace-nowrap px-4 text-left text-sm font-medium text-muted-foreground">
                      {t('AutomationPage.historyTable.duration')}
                    </th>
                    <th className="h-11 whitespace-nowrap px-4 text-left text-sm font-medium text-muted-foreground">
                      {t('AutomationPage.historyTable.time')}
                    </th>
                    <th className="h-11 whitespace-nowrap px-4 text-left text-sm font-medium text-muted-foreground">
                      {t('AutomationPage.historyTable.error')}
                    </th>
                  </tr>
                </thead>
                <tbody className="bg-card divide-y divide-border">
                  {executions.map((execution) => (
                    <ExecutionRow
                      key={execution.id}
                      execution={execution}
                      ruleName={rules.find((r) => r.id === execution.rule_id)?.name}
                    />
                  ))}
                </tbody>
              </table>
              </TableScroller>
            )}
          </div>
          </TabsContent>
        </Tabs>

        {/* Create Rule Modal */}
        <RuleFormModal
          isOpen={showCreateModal}
          onClose={() => setShowCreateModal(false)}
          onSubmit={handleCreate}
        />

        {/* Edit Rule Modal, prefilled from the selected rule, submits via updateRule */}
        <RuleFormModal
          isOpen={!!editingRule}
          onClose={() => setEditingRule(null)}
          onSubmit={handleUpdate}
          rule={editingRule}
        />
      </div>
  );
}

