// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Integrations Hub Page
 *
 * Guided, typed integration connections (n8n, Slack, PagerDuty, etc.)
 * backed by the Webhook delivery engine.
 *
 * Each Integration owns one underlying Webhook record. Delivery history
 * and Dead-Letter Queue re-use the existing webhook sub-endpoints.
 */
/* eslint-disable @typescript-eslint/no-explicit-any */
import React, { useState } from 'react';
import { Trans, useTranslation } from 'react-i18next';
import { statusText } from '@/lib/statusText';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { z } from 'zod';
import { PageHeader, PageToolbar } from '@/components/layout';
import { useToast } from '@/hooks/use-toast';
import { useBulkRun } from '@/hooks/useBulkRun';
import { useConfirm } from '@/hooks';
import {
  integrationsApi,
  webhooksApi,
  Integration,
  IntegrationTemplate,
  IntegrationType,
  getApiErrorMessage,
} from '@/lib/api';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Switch } from '@/components/ui/switch';
import { Checkbox } from '@/components/ui/checkbox';
import { Skeleton } from '@/components/ui/skeleton';
import { Tabs, TabsList, TabsTrigger, TabsContent } from '@/components/ui/tabs';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import { SearchBar } from '@/components/ui/search-bar';
import { StatsGrid } from '@/components/ui/stats-grid';
import { StatusBadge, type StatusVariant } from '@/components/ui/status-indicator';
import { BulkActionsBar } from '@/components/ui/bulk-actions-bar';
import { ErrorState, FailedRead, StaleReadBanner } from '@/components/ui/empty-state';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogFooter,
  DialogTitle,
} from '@/components/ui/dialog';
import { WizardDialog, type WizardStep } from '@/components/ui/wizard-dialog';
import { downloadCsv, escapeCell } from '@/lib/csv';
import {
  FormControl, FormDescription, FormField, FormGroup, FormItem, FormLabel, FormMessage,
} from '@/components/ui/form';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import {
  Plug,
  Plus,
  MoreHorizontal,
  FlaskConical,
  ClipboardList,
  Trash2,
  Loader2,
  Check,
  AlertCircle,
  Workflow,
  MessageSquare,
  Bell,
  TicketCheck,
  Webhook as WebhookIcon,
  Globe,
  RefreshCw,
  SkipForward,
  AlertTriangle,
  CheckCircle,
  XCircle,
  Power,
  Download,
} from 'lucide-react';
import { ListCapNote } from '@/components/ui/list-cap-note';
import { formatDateTime, formatLocale } from '@/lib/formatLocale';
import { formatUnit } from '@/lib/duration';
import { useEventCategories } from '@/hooks/useEventCategories';
import { useRememberedState } from '@/hooks/useRememberedState';
import { formatPercent } from '@/lib/number';
import { typeLabel } from '@/components/ui/type-badge';
import { localDate } from '@/lib/localInput';

// ─── Test result shape (J-6: was typed as `any`) ─────────────────────────────

interface TestResult {
  status: string;
  delivery_id?: string;
  response_code?: number;
  response_time_ms?: number;
  error?: string;
}

/** The server measures in fractions of a millisecond. */
const wholeMs = (ms: number | undefined) => (ms == null ? '?' : Math.round(ms));

/**
 * The newest delivery did not arrive. With retries left (the default) the server calls it "retrying", not "failed",
 * for the seven minutes until the last try, so an integration that always failed read "Active".
 */
const lastDeliveryFailed = (i: Integration) =>
  i.last_delivery_status === 'failed' || i.last_delivery_status === 'retrying';

// ─── Icon map for integration types ──────────────────────────────────────────

const TYPE_ICONS: Record<string, React.ReactNode> = {
  n8n: <Workflow className="h-6 w-6" />,
  slack: <MessageSquare className="h-6 w-6" />,
  teams: <MessageSquare className="h-6 w-6" />,
  pagerduty: <Bell className="h-6 w-6" />,
  jira: <TicketCheck className="h-6 w-6" />,
  servicenow: <TicketCheck className="h-6 w-6" />,
  webhook: <WebhookIcon className="h-6 w-6" />,
};

const TYPE_COLORS: Record<string, string> = {
  n8n: 'text-orange-600 bg-orange-500/10',
  slack: 'text-purple-600 bg-purple-500/10',
  teams: 'text-blue-600 bg-blue-500/10',
  pagerduty: 'text-green-600 bg-green-500/10',
  jira: 'text-blue-700 bg-blue-600/10',
  servicenow: 'text-emerald-600 bg-emerald-500/10',
  webhook: 'text-muted-foreground bg-muted-foreground/10',
};

/** An answer to a test that means the endpoint took the event. */
const wasDelivered = (status: string) => status === 'delivered' || status === 'sent';

// FreeSDN knows these types, event groups and templates by id, so they are shown in the reader's language; one it
// does not know keeps the server's words.
const typeText = (t: TFunc, type: IntegrationType) => ({
  label: t(`IntegrationsPage.types.${type.id}.label`, { defaultValue: type.label }),
  description: t(`IntegrationsPage.types.${type.id}.description`, { defaultValue: type.description }),
});
const eventGroupText = (t: TFunc, name: string) =>
  t(`IntegrationsPage.eventGroups.${name.replace(/ events$/i, '').toLowerCase().replace(/\W+/g, '_')}`, { defaultValue: name });
const templateText = (t: TFunc, template: IntegrationTemplate) => ({
  name: t(`IntegrationsPage.templates.${template.id}.name`, { defaultValue: template.name }),
  description: t(`IntegrationsPage.templates.${template.id}.description`, { defaultValue: template.description }),
});

/** Why this type cannot be set up as an integration: "Needs a plugin" or "Use notifications". */
function UnavailableTag({ type }: { type?: IntegrationType }) {
  const { t } = useTranslation('integrations');
  if (type?.requires_plugin) {
    return (
      <span className="ml-2 rounded border border-warning px-1.5 py-0.5 text-[10px] font-normal text-warning align-middle">
        {t('IntegrationsPage.needsPlugin')}
      </span>
    );
  }
  if (type?.use_instead) {
    return (
      <span className="ml-2 rounded border border-border px-1.5 py-0.5 text-[10px] font-normal text-muted-foreground align-middle">
        {t('IntegrationsPage.useNotifications')}
      </span>
    );
  }
  return null;
}

// ─── Status badge styles for delivery history modal ──────────────────────────

const statusStyle: Record<string, string> = {
  delivered: 'bg-success/10 text-success',
  failed: 'bg-destructive/10 text-destructive',
  pending: 'bg-warning/10 text-warning',
  retrying: 'bg-info/10 text-info',
};

// ─── Setup Wizard ─────────────────────────────────────────────────────────────
//
// Built on the canonical WizardDialog primitive.
//
// Steps:
//   1. "Choose type"     · RadioGroup of available integration types
//   2. "Configure"       · name, url, secret, description, verify_ssl
//   3. "Select events"   · multi-checkbox grid with per-category select-all
//   successContent       · post-submit success view with "Send Test Event"
//
// The createdIntegration (returned by integrationsApi.create) is stashed in
// component state during onSubmit so the successContent render-prop can use
// it for the test-event button.

interface SetupWizardProps {
  isOpen: boolean;
  onClose: () => void;
  onCreated: () => void;
}

type TFunc = (key: string, opts?: Record<string, unknown>) => string;

const buildSetupSchema = (t: TFunc) =>
  z.object({
    type: z.string().min(1, t('IntegrationsPage.validation.typeRequired')),
    name: z.string().trim().min(1, t('IntegrationsPage.validation.nameRequired')),
    // Backend rejects non-HTTPS endpoints (integrations.py:154-156), so require
    // https:// client-side to avoid an avoidable 422 round-trip.
    url: z
      .string()
      .url(t('IntegrationsPage.validation.urlInvalid'))
      .refine((v) => v.startsWith('https://'), t('IntegrationsPage.validation.urlInvalid')),
    secret: z.string().optional(),
    description: z.string().optional(),
    verify_ssl: z.boolean(),
    events: z.array(z.string()),
  });

type SetupValues = z.infer<ReturnType<typeof buildSetupSchema>>;

const SETUP_DEFAULTS: SetupValues = {
  type: '',
  name: '',
  url: '',
  secret: '',
  description: '',
  verify_ssl: true,
  events: [],
};

const SetupWizard: React.FC<SetupWizardProps> = ({ isOpen, onClose, onCreated }) => {
  const { t } = useTranslation('integrations');
  const setupSchema = buildSetupSchema(t);
  const { toast } = useToast();
  const [createdIntegration, setCreatedIntegration] = useState<Integration | null>(null);
  // Test-event ephemeral state for the success view.
  const [testResult, setTestResult] = useState<TestResult | null>(null);
  const [isTesting, setIsTesting] = useState(false);

  const typeListQuery = useQuery({
    queryKey: ['integration-types'],
    queryFn: async () => (await integrationsApi.getTypes()).data,
    enabled: isOpen,
  });
  const { data: typesData, isLoading: typesLoading } = typeListQuery;

  const categoriesQuery = useEventCategories(isOpen);
  const { data: categoriesData, isLoading: categoriesLoading } = categoriesQuery;

  const handleOpenChange = (next: boolean) => {
    if (!next) {
      // Reset our local ephemeral state on close. WizardDialog handles its
      // own form-state reset on next open.
      setCreatedIntegration(null);
      setTestResult(null);
      setIsTesting(false);
      onClose();
    }
  };

  const handleTest = async () => {
    if (!createdIntegration) return;
    try {
      setIsTesting(true);
      setTestResult(null);
      const res = await integrationsApi.test(createdIntegration.id);
      setTestResult(res.data);
    } catch (err: unknown) {
      setTestResult({ status: 'error', error: getApiErrorMessage(err) });
    } finally {
      setIsTesting(false);
    }
  };

  const types = typesData?.types ?? [];
  const categories = categoriesData ?? [];

  const steps: WizardStep<SetupValues>[] = [
    {
      id: 'type',
      label: t('IntegrationsPage.wizard.steps.type'),
      fields: ['type'],
      content: (form) => (
        <FormField
          control={form.control}
          name="type"
          render={({ field }) => (
            <FormItem>
              <FailedRead read={typeListQuery} />
              {typesLoading ? (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  {[...Array(6)].map((_, i) => (
                    <Skeleton key={i} className="h-24 w-full rounded-xl" />
                  ))}
                </div>
              ) : (
                // A labelled group tied to the field's error: the cards alone never said which was chosen or why the
                // step would not advance.
                <FormGroup
                  aria-label={t('IntegrationsPage.wizard.steps.type')}
                  className="grid grid-cols-1 sm:grid-cols-2 gap-3"
                >
                  {types.map((type) => {
                    const isSelected = field.value === type.id;
                    // An integration is a webhook: a URL, event types and an HMAC
                    // secret. A vendor API needing its own credentials and payload
                    // cannot be reached that way, so these types are marked
                    // unavailable here and point at what actually does the job,
                    // rather than letting someone configure one that fails on
                    // every delivery with nothing on screen to say why.
                    const unavailable = Boolean(type.requires_plugin || type.use_instead);
                    const text = typeText(t, type);
                    return (
                      <button
                        key={type.id}
                        type="button"
                        aria-pressed={isSelected}
                        disabled={unavailable}
                        onClick={() => {
                          if (unavailable) return;
                          const before = types.find((other) => other.id === field.value);
                          field.onChange(type.id);
                          // Pre-fill name + default events when a type is chosen. The name of the type chosen before was not typed.
                          const name = form.getValues('name');
                          if (!name || (before && name === typeText(t, before).label)) {
                            form.setValue('name', text.label);
                          }
                          form.setValue('events', type.default_events ?? []);
                        }}
                        className={`flex items-start space-x-3 p-4 rounded-xl border text-left transition-all group ${
                          unavailable
                            ? 'border-border cursor-not-allowed'
                            : isSelected
                              ? 'border-primary bg-primary/5 ring-1 ring-primary'
                              : 'border-border hover:border-primary hover:bg-primary/5'
                        }`}
                      >
                        <div
                          className={`rounded-lg p-2 flex-shrink-0 ${unavailable ? 'opacity-60 ' : ''}${
                            TYPE_COLORS[type.id] ?? TYPE_COLORS.webhook
                          }`}
                        >
                          {TYPE_ICONS[type.id] ?? <Globe className="h-6 w-6" />}
                        </div>
                        <div className="min-w-0">
                          <p className={`font-medium text-sm ${unavailable ? 'text-muted-foreground' : 'text-foreground'}`}>
                            {text.label}
                            <UnavailableTag type={type} />
                          </p>
                          <p className="text-xs text-muted-foreground mt-0.5">
                            {text.description}
                          </p>
                        </div>
                      </button>
                    );
                  })}
                </FormGroup>
              )}
              <FormMessage />
            </FormItem>
          )}
        />
      ),
    },
    {
      id: 'configure',
      label: t('IntegrationsPage.wizard.steps.configure'),
      fields: ['name', 'url', 'secret', 'description', 'verify_ssl'],
      content: (form) => {
        const selectedTypeId = form.watch('type');
        const selectedType = types.find((t) => t.id === selectedTypeId);
        return (
          <div className="space-y-4">
            {selectedType && (
              <div
                className={`flex items-center space-x-3 p-3 rounded-lg ${
                  TYPE_COLORS[selectedType.id] ?? TYPE_COLORS.webhook
                }`}
              >
                {TYPE_ICONS[selectedType.id] ?? <Globe className="h-5 w-5" />}
                <div>
                  <p className="font-medium text-sm">{typeText(t, selectedType).label}</p>
                  <p className="text-xs text-muted-foreground">{typeText(t, selectedType).description}</p>
                </div>
              </div>
            )}

            <FormField
              control={form.control}
              name="name"
              render={({ field }) => (
                <FormItem>
                  <FormLabel>{t('IntegrationsPage.wizard.fields.name.label')}</FormLabel>
                  <FormControl>
                    <Input
                      placeholder={
                        selectedType
                          ? t('IntegrationsPage.wizard.fields.name.placeholderTyped', { type: typeText(t, selectedType).label })
                          : t('IntegrationsPage.wizard.fields.name.placeholder')
                      }
                      {...field}
                    />
                  </FormControl>
                  <FormMessage />
                </FormItem>
              )}
            />

            <FormField
              control={form.control}
              name="url"
              render={({ field }) => (
                <FormItem>
                  <FormLabel>{t('IntegrationsPage.wizard.fields.url.label')}</FormLabel>
                  <FormControl>
                    <Input
                      type="url"
                      placeholder="https://your-endpoint.example.com/webhook"
                      {...field}
                    />
                  </FormControl>
                  <FormDescription>
                    {selectedType?.id === 'n8n'
                      ? t('IntegrationsPage.wizard.fields.url.descN8n')
                      : selectedType?.id === 'slack'
                      ? t('IntegrationsPage.wizard.fields.url.descSlack')
                      : selectedType?.id === 'pagerduty'
                      ? t('IntegrationsPage.wizard.fields.url.descPagerduty')
                      : t('IntegrationsPage.wizard.fields.url.descDefault')}
                  </FormDescription>
                  <FormMessage />
                </FormItem>
              )}
            />

            <FormField
              control={form.control}
              name="secret"
              render={({ field }) => (
                <FormItem>
                  <FormLabel>{t('IntegrationsPage.wizard.fields.secret.label')}</FormLabel>
                  <FormControl>
                    <Input
                      type="password"
                      autoComplete="new-password"
                      placeholder={t('IntegrationsPage.wizard.fields.secret.placeholder')}
                      {...field}
                    />
                  </FormControl>
                  <FormDescription>
                    <Trans
                      t={t}
                      i18nKey="IntegrationsPage.wizard.fields.secret.signed"
                      components={{ code: <code className="text-xs bg-muted px-1 rounded" /> }}
                    />
                  </FormDescription>
                  <FormMessage />
                </FormItem>
              )}
            />

            <FormField
              control={form.control}
              name="description"
              render={({ field }) => (
                <FormItem>
                  <FormLabel>{t('IntegrationsPage.wizard.fields.description.label')}</FormLabel>
                  <FormControl>
                    <Input placeholder={t('IntegrationsPage.wizard.fields.description.placeholder')} {...field} />
                  </FormControl>
                  <FormMessage />
                </FormItem>
              )}
            />

            <FormField
              control={form.control}
              name="verify_ssl"
              render={({ field }) => (
                <FormItem>
                  <div className="flex items-center space-x-2">
                    <Checkbox
                      id="verify-ssl"
                      checked={field.value}
                      onCheckedChange={(c) => field.onChange(!!c)}
                    />
                    <Label htmlFor="verify-ssl" className="cursor-pointer">
                      {t('IntegrationsPage.wizard.fields.verifySsl.label')}
                    </Label>
                  </div>
                  <FormMessage />
                </FormItem>
              )}
            />
          </div>
        );
      },
    },
    {
      id: 'events',
      label: t('IntegrationsPage.wizard.steps.events'),
      fields: ['events'],
      content: (form) => {
        const selectedEvents = form.watch('events') ?? [];
        const name = form.watch('name');
        const selectedTypeId = form.watch('type');
        const selectedType = types.find((t) => t.id === selectedTypeId);
        const toggleEvent = (evt: string) => {
          const next = selectedEvents.includes(evt)
            ? selectedEvents.filter((e) => e !== evt)
            : [...selectedEvents, evt];
          form.setValue('events', next, { shouldDirty: true });
        };
        const toggleCategory = (events: string[]) => {
          const allSelected = events.every((e) => selectedEvents.includes(e));
          const next = allSelected
            ? selectedEvents.filter((e) => !events.includes(e))
            : Array.from(new Set([...selectedEvents, ...events]));
          form.setValue('events', next, { shouldDirty: true });
        };

        return (
          <div className="space-y-4">
            <p className="text-sm text-muted-foreground">
              {t('IntegrationsPage.wizard.events.choosePrefix')} <strong>{name}</strong>.{' '}
              {selectedType?.default_events?.length
                ? t('IntegrationsPage.wizard.events.defaultsPreselected')
                : ''}
            </p>

            <FailedRead read={categoriesQuery} />
            {categoriesLoading ? (
              <div className="space-y-3">
                <Skeleton className="h-24 w-full" />
                <Skeleton className="h-24 w-full" />
              </div>
            ) : (
              <div className="relative space-y-4 max-h-64 overflow-y-auto pr-1">
                {categories.map((cat) => {
                  const allSelected = cat.events.every((e) => selectedEvents.includes(e));
                  return (
                    <div key={cat.name} className="space-y-2">
                      <div className="flex items-center space-x-2">
                        <Checkbox
                          id={`cat-${cat.name}`}
                          checked={allSelected}
                          onCheckedChange={() => toggleCategory(cat.events)}
                        />
                        <Label
                          htmlFor={`cat-${cat.name}`}
                          className="font-medium text-sm cursor-pointer"
                        >
                          {eventGroupText(t, cat.name)}
                        </Label>
                      </div>
                      <div className="ml-6 grid grid-cols-1 gap-1">
                        {cat.events.map((evt) => (
                          <div key={evt} className="flex items-center space-x-2">
                            <Checkbox
                              id={evt}
                              checked={selectedEvents.includes(evt)}
                              onCheckedChange={() => toggleEvent(evt)}
                            />
                            <Label
                              htmlFor={evt}
                              className="text-xs font-mono cursor-pointer text-muted-foreground"
                            >
                              {evt}
                            </Label>
                          </div>
                        ))}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}

            <p className="text-xs text-muted-foreground">
              {selectedType?.default_events?.length
                ? t('IntegrationsPage.wizard.events.noneMeansDefaults', { events: selectedType.default_events.join(', ') })
                : t('IntegrationsPage.wizard.events.noneMeansAll')}
            </p>

            {selectedEvents.length > 0 && (
              <p className="text-xs text-muted-foreground">
                {selectedEvents.length > 1
                  ? t('IntegrationsPage.wizard.events.selectedCountPlural', { count: selectedEvents.length })
                  : t('IntegrationsPage.wizard.events.selectedCount', { count: selectedEvents.length })}
              </p>
            )}
          </div>
        );
      },
    },
  ];

  return (
    <WizardDialog<SetupValues>
      open={isOpen}
      onOpenChange={handleOpenChange}
      title={t('IntegrationsPage.wizard.title')}
      description={t('IntegrationsPage.wizard.description')}
      schema={setupSchema}
      defaultValues={SETUP_DEFAULTS}
      steps={steps}
      submitLabel={t('IntegrationsPage.wizard.submit')}
      contentClassName="max-w-2xl max-h-[90vh] overflow-y-auto"
      onSubmit={async (values) => {
        try {
          const res = await integrationsApi.create({
            name: values.name,
            description: values.description || undefined,
            integration_type: values.type,
            url: values.url,
            secret: values.secret || undefined,
            event_subscriptions: values.events,
            verify_ssl: values.verify_ssl,
          });
          // Stash for the success view's "Send Test Event" button.
          setCreatedIntegration(res.data);
          onCreated();
        } catch (err: unknown) {
          // Surface a toast (preserves prior UX) AND re-throw so the wizard
          // shows the inline server-error banner on the final step.
          const e = err as any;
          toast({
            title: t('IntegrationsPage.toasts.createFailed'),
            description: getApiErrorMessage(e),
            variant: 'destructive',
          });
          throw err;
        }
      }}
      successContent={() => {
        if (!createdIntegration) return null;
        return (
          <div className="space-y-4 text-center py-2">
            <div className="flex justify-center">
              <div className="h-14 w-14 rounded-full bg-success/10 flex items-center justify-center">
                <Check className="h-7 w-7 text-success" />
              </div>
            </div>
            <div>
              <h3 className="font-semibold text-foreground text-lg">
                {t('IntegrationsPage.wizard.success.heading', { name: createdIntegration.name })}
              </h3>
              <p className="text-sm text-muted-foreground mt-1">
                {t('IntegrationsPage.wizard.success.subtitle')}
              </p>
            </div>

            {testResult && (
              <div
                className={`text-left rounded-lg p-4 ${
                  wasDelivered(testResult.status)
                    ? 'bg-success/10 border border-success/20'
                    : 'bg-destructive/10 border border-destructive/20'
                }`}
              >
                {wasDelivered(testResult.status) ? (
                  <div className="flex items-start space-x-2">
                    <Check className="h-4 w-4 text-success mt-0.5 flex-shrink-0" />
                    <div>
                      <p className="text-sm font-medium text-success">
                        {t('IntegrationsPage.wizard.success.testDelivered')}
                      </p>
                      <p className="text-xs text-muted-foreground mt-1">
                        {t('IntegrationsPage.wizard.success.httpStats', {
                          code: testResult.response_code,
                          ms: wholeMs(testResult.response_time_ms),
                        })}
                      </p>
                    </div>
                  </div>
                ) : (
                  <div className="flex items-start space-x-2">
                    <AlertCircle className="h-4 w-4 text-destructive mt-0.5 flex-shrink-0" />
                    <div>
                      <p className="text-sm font-medium text-destructive">{t('IntegrationsPage.wizard.success.testFailed')}</p>
                      <p className="text-xs text-muted-foreground mt-1">
                        {testResult.error || t('IntegrationsPage.common.unknownError')}
                      </p>
                    </div>
                  </div>
                )}
              </div>
            )}

            <div className="flex justify-center">
              <Button variant="outline" onClick={handleTest} disabled={isTesting}>
                {isTesting ? (
                  <Loader2 className="h-4 w-4 mr-2 animate-spin" />
                ) : (
                  <FlaskConical className="h-4 w-4 mr-2" />
                )}
                {t('IntegrationsPage.actions.sendTestEvent')}
              </Button>
            </div>
          </div>
        );
      }}
      successCloseLabel={t('IntegrationsPage.wizard.success.closeLabel')}
    />
  );
};

// ─── Delivery History + DLQ Modal ─────────────────────────────────────────────

interface DeliveryHistoryModalProps {
  integrationId: string | null;
  /** The server refuses to replay anything of a disabled one (409). */
  enabled: boolean;
  webhookId: string | null;
  onClose: () => void;
}

const DeliveryHistoryModal: React.FC<DeliveryHistoryModalProps> = ({
  enabled,
  webhookId,
  onClose,
}) => {
  const { t } = useTranslation('integrations');
  const isOpen = !!webhookId;
  const [replayingId, setReplayingId] = useState<string | null>(null);
  const [replayingAll, setReplayingAll] = useState(false);
  const { toast } = useToast();

  const {
    data: deliveriesData,
    isLoading: deliveriesLoading,
    isError: deliveriesError,
    error: deliveriesErr,
    refetch: refetchDeliveries,
  } = useQuery({
    queryKey: ['deliveries', webhookId],
    queryFn: async () => {
      const res = await webhooksApi.getDeliveries(webhookId!, { per_page: 30 });
      return res.data;
    },
    enabled: isOpen,
    // Changes in the background: opened again, it is read again.
    staleTime: 0,
  });
  const deliveries = deliveriesData?.items ?? [];

  const {
    data: dlqData,
    isLoading: dlqLoading,
    isError: dlqError,
    error: dlqErr,
    refetch: refetchDlq,
  } = useQuery({
    queryKey: ['dlq', webhookId],
    queryFn: async () => {
      const res = await integrationsApi.listDeadLetters(webhookId!, { per_page: 30 });
      return res.data;
    },
    enabled: isOpen,
    staleTime: 0,
  });

  const dlqItems = dlqData?.items ?? [];
  // Of all of them, not of the page on screen (E865).
  const dlqWaiting = dlqData?.unreplayed ?? 0;

  const handleReplay = async (dlqId: string) => {
    if (!webhookId) return;
    try {
      setReplayingId(dlqId);
      await integrationsApi.replayDeadLetter(webhookId, dlqId);
      toast({ title: t('IntegrationsPage.toasts.replayQueued') });
      refetchDlq();
      refetchDeliveries();
    } catch (err: unknown) {
      toast({
        title: t('IntegrationsPage.toasts.replayFailed'),
        description: getApiErrorMessage(err),
        variant: 'destructive',
      });
    } finally {
      setReplayingId(null);
    }
  };

  const handleReplayAll = async () => {
    if (!webhookId) return;
    try {
      setReplayingAll(true);
      await integrationsApi.replayAllDeadLetters(webhookId);
      toast({ title: t('IntegrationsPage.toasts.replayQueued') });
      refetchDlq();
      refetchDeliveries();
    } catch (err: unknown) {
      toast({
        title: t('IntegrationsPage.toasts.replayAllFailed'),
        description: getApiErrorMessage(err),
        variant: 'destructive',
      });
    } finally {
      setReplayingAll(false);
    }
  };

  return (
    <Dialog open={isOpen} onOpenChange={(open) => { if (!open) onClose(); }}>
      <DialogContent className="max-w-3xl max-h-[80vh] overflow-hidden flex flex-col">
        <DialogHeader>
          <DialogTitle>{t('IntegrationsPage.history.title')}</DialogTitle>
        </DialogHeader>

        <Tabs defaultValue="deliveries" className="flex-1 overflow-hidden flex flex-col">
          <TabsList className="w-full">
            <TabsTrigger value="deliveries" className="flex-1">{t('IntegrationsPage.history.tabs.deliveries')}</TabsTrigger>
            <TabsTrigger value="dlq" className="flex-1">
              {t('IntegrationsPage.history.tabs.dlq')}
              {dlqWaiting > 0 && (
                <span className="ml-1.5 px-1.5 py-0.5 text-xs rounded-full bg-destructive/10 text-destructive font-medium">
                  {dlqWaiting}
                </span>
              )}
            </TabsTrigger>
          </TabsList>

          {/* Deliveries tab */}
          <TabsContent value="deliveries" className="flex-1 overflow-y-auto mt-0">
            {deliveriesLoading ? (
              <div className="space-y-3 p-1">
                {[...Array(5)].map((_, i) => <Skeleton key={i} className="h-16 w-full" />)}
              </div>
            ) : deliveriesError ? (
              <ErrorState
                message={getApiErrorMessage(deliveriesErr) || t('IntegrationsPage.errors.loadFailed')}
                onRetry={() => refetchDeliveries()}
              />
            ) : deliveries.length === 0 ? (
              <div className="text-center text-muted-foreground py-10">{t('IntegrationsPage.history.noDeliveries')}</div>
            ) : (
              <div className="space-y-2 p-1">
                {deliveries.map((d: any) => (
                  <div key={d.id} className="p-3 bg-muted/50 rounded-lg">
                    <div className="flex flex-wrap items-center justify-between gap-x-2 gap-y-1">
                      <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
                        <span
                          className={`px-2 py-0.5 text-xs font-medium rounded ${statusStyle[d.status] || 'bg-muted text-muted-foreground'}`}
                        >
                          {statusText(t, d.status)}
                        </span>
                        <span className="text-xs text-muted-foreground font-mono wrap-anywhere">{d.event_type}</span>
                        <span className="text-xs text-muted-foreground">{t('IntegrationsPage.history.attempt', { n: d.attempt_number })}</span>
                      </div>
                      <span className="text-xs text-muted-foreground">
                        {formatDateTime(new Date(d.created_at))}
                      </span>
                    </div>
                    {d.response_code && (
                      <p className="text-xs text-muted-foreground mt-1">
                        {t('IntegrationsPage.history.http', { code: d.response_code })}
                        {d.response_time_ms ? ` · ${formatUnit(d.response_time_ms, 'millisecond')}` : ''}
                      </p>
                    )}
                    {d.error_message && (
                      <p className="text-xs text-destructive mt-1 break-words">{d.error_message}</p>
                    )}
                  </div>
                ))}
                {(deliveriesData?.total ?? 0) > deliveries.length && (
                  <p className="text-xs text-muted-foreground">{t('common:objectView.moreRows', { shown: deliveries.length, count: deliveriesData?.total })}</p>
                )}
              </div>
            )}
          </TabsContent>

          {/* Dead-Letter Queue tab */}
          <TabsContent value="dlq" className="flex-1 overflow-y-auto mt-0">
            {dlqWaiting > 0 && (
              <div className="flex flex-wrap items-center justify-end gap-2 mb-2 px-1">
                {!enabled && <p className="flex-1 min-w-48 text-xs text-muted-foreground">{t('IntegrationsPage.history.replayNeedsEnabled')}</p>}
                <Button
                  variant="outline"
                  size="sm"
                  onClick={handleReplayAll}
                  disabled={!enabled || replayingAll || replayingId !== null}
                >
                  {replayingAll ? (
                    <Loader2 className="h-3 w-3 mr-1.5 animate-spin" />
                  ) : (
                    <RefreshCw className="h-3 w-3 mr-1.5" />
                  )}
                  {t('IntegrationsPage.actions.replayAll')}
                </Button>
              </div>
            )}

            {dlqLoading ? (
              <div className="space-y-3 p-1">
                {[...Array(3)].map((_, i) => <Skeleton key={i} className="h-20 w-full" />)}
              </div>
            ) : dlqError ? (
              <ErrorState
                message={getApiErrorMessage(dlqErr) || t('IntegrationsPage.errors.loadFailed')}
                onRetry={() => refetchDlq()}
              />
            ) : dlqItems.length === 0 ? (
              <div className="text-center text-muted-foreground py-10">{t('IntegrationsPage.history.dlqEmpty')}</div>
            ) : (
              <div className="space-y-2 p-1">
                {dlqItems.map((d: any) => (
                  <div key={d.id} className="p-3 bg-muted/50 rounded-lg border border-destructive/10">
                    <div className="flex items-start justify-between">
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                          <AlertTriangle className="h-3.5 w-3.5 text-destructive flex-shrink-0" />
                          <span className="text-xs font-mono text-muted-foreground wrap-anywhere">{d.event_type}</span>
                          {d.attempt_count > 0 && (
                            <span className="text-xs text-muted-foreground">{t('IntegrationsPage.history.attemptsCount', { count: d.attempt_count, n: d.attempt_count })}</span>
                          )}
                        </div>
                        <p className="text-xs text-destructive mt-1 break-words">{d.failure_reason || t('IntegrationsPage.history.unknownFailure')}</p>
                        <p className="text-xs text-muted-foreground mt-0.5">
                          {/* Without an attempt it was never sent: the server wrote it down at once. */}
                          {t(d.attempt_count > 0 ? 'IntegrationsPage.history.finalAttempt' : 'IntegrationsPage.history.recorded', { time: formatDateTime(new Date(d.final_attempt_at)) })}
                        </p>
                        {d.replayed_at && (
                          <p className="text-xs text-success mt-0.5">
                            {t('IntegrationsPage.history.replayed', { time: formatDateTime(new Date(d.replayed_at)) })}
                          </p>
                        )}
                      </div>
                      {!d.replayed_at && (
                        <Button
                          variant="outline"
                          size="sm"
                          aria-label={t('IntegrationsPage.actions.replayNamed', { name: d.event_type })}
                          onClick={() => handleReplay(d.id)}
                          disabled={!enabled || replayingAll || replayingId !== null}
                          className="flex-shrink-0 ml-2"
                        >
                          {replayingId === d.id ? (
                            <Loader2 className="h-3 w-3 animate-spin" />
                          ) : (
                            <SkipForward className="h-3 w-3" />
                          )}
                          <span className="ml-1 text-xs">{t('IntegrationsPage.actions.replay')}</span>
                        </Button>
                      )}
                    </div>
                  </div>
                ))}
                {(dlqData?.total ?? 0) > dlqItems.length && (
                  <p className="text-xs text-muted-foreground">{t('common:objectView.moreRows', { shown: dlqItems.length, count: dlqData?.total })}</p>
                )}
              </div>
            )}
          </TabsContent>
        </Tabs>
      </DialogContent>
    </Dialog>
  );
};

// ─── Template Picker ──────────────────────────────────────────────────────────
//
// Wires the previously-dead integrationsApi.getTemplates / applyTemplate pair.
// A preset gallery: pick a template, supply the (HTTPS) endpoint URL + optional
// secret, and apply. The backend pre-fills name/type/default events from the
// template, so the client only needs the URL.

interface TemplatePickerDialogProps {
  isOpen: boolean;
  onClose: () => void;
  onApplied: () => void;
}

const TemplatePickerDialog: React.FC<TemplatePickerDialogProps> = ({ isOpen, onClose, onApplied }) => {
  const { t } = useTranslation('integrations');
  const { toast } = useToast();
  const [selected, setSelected] = useState<IntegrationTemplate | null>(null);
  const [url, setUrl] = useState('');
  const [secret, setSecret] = useState('');

  const templatesQuery = useQuery({
    queryKey: ['integration-templates'],
    queryFn: async () => (await integrationsApi.getTemplates()).data,
    enabled: isOpen,
  });
  // The types say which of them an integration cannot serve; a template of such a type would fail on every delivery.
  const typesQuery = useQuery({
    queryKey: ['integration-types'],
    queryFn: async () => (await integrationsApi.getTypes()).data,
    enabled: isOpen,
  });
  const failed = [templatesQuery, typesQuery].filter((q) => q.isError && !q.data);

  const templates = templatesQuery.data?.templates ?? [];
  const typeOf = (id: string) => typesQuery.data?.types.find((type) => type.id === id);

  const reset = () => {
    setSelected(null);
    setUrl('');
    setSecret('');
  };

  const applyMutation = useMutation({
    mutationFn: (template: IntegrationTemplate) =>
      integrationsApi.applyTemplate(template.id, {
        ...templateText(t, template),
        url: url.trim(),
        secret: secret.trim() || undefined,
      }),
    // Not `selected`: that is empty when the window was closed before the answer came.
    onSuccess: (_answer, template) => {
      toast({ title: t('common:nameCreated', { name: templateText(t, template).name }) });
      reset();
      onApplied();
      onClose();
    },
    onError: (err: any) => {
      toast({
        title: t('IntegrationsPage.toasts.createFailed'),
        description: getApiErrorMessage(err),
        variant: 'destructive',
      });
    },
  });

  const urlValid = /^https:\/\//.test(url.trim());

  return (
    <Dialog
      open={isOpen}
      onOpenChange={(open) => {
        if (!open) {
          reset();
          onClose();
        }
      }}
    >
      <DialogContent className="max-w-lg max-h-[85vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>{t('IntegrationsPage.templateTitle')}</DialogTitle>
        </DialogHeader>

        {templatesQuery.isLoading || typesQuery.isLoading ? (
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            {[...Array(4)].map((_, i) => (
              <Skeleton key={i} className="h-20 w-full rounded-xl" />
            ))}
          </div>
        ) : failed.length > 0 ? (
          <ErrorState
            message={getApiErrorMessage(failed[0].error) || t('IntegrationsPage.errors.loadFailed')}
            onRetry={() => failed.forEach((q) => void q.refetch())}
          />
        ) : (
          <div className="space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              {templates.map((tmpl) => {
                const isSel = selected?.id === tmpl.id;
                const type = typeOf(tmpl.integration_type);
                const unavailable = Boolean(type?.requires_plugin || type?.use_instead);
                const text = templateText(t, tmpl);
                return (
                  <button
                    aria-pressed={isSel}
                    key={tmpl.id}
                    type="button"
                    disabled={unavailable}
                    onClick={() => setSelected(tmpl)}
                    className={`flex items-start gap-3 rounded-xl border p-3 text-left transition-all ${
                      unavailable
                        ? 'border-border cursor-not-allowed'
                        : isSel
                          ? 'border-primary bg-primary/5 ring-1 ring-primary'
                          : 'border-border hover:border-primary hover:bg-primary/5'
                    }`}
                  >
                    <div
                      className={`rounded-lg p-2 flex-shrink-0 ${unavailable ? 'opacity-60 ' : ''}${
                        TYPE_COLORS[tmpl.integration_type] ?? TYPE_COLORS.webhook
                      }`}
                    >
                      {TYPE_ICONS[tmpl.integration_type] ?? <Globe className="h-5 w-5" />}
                    </div>
                    <div className="min-w-0">
                      <p title={text.name} className={`font-medium text-sm ${unavailable ? 'text-muted-foreground' : ''}`}>
                        {text.name}
                        <UnavailableTag type={type} />
                      </p>
                      <p className="text-xs text-muted-foreground">{text.description}</p>
                      {!unavailable && !tmpl.default_events.length && !type?.default_events.length && (
                        <p className="text-xs text-muted-foreground">{t('IntegrationsPage.sendsAll')}</p>
                      )}
                    </div>
                  </button>
                );
              })}
            </div>

            {selected && (
              <div className="space-y-3 border-t pt-4">
                <div className="space-y-1.5">
                  <Label htmlFor="tmpl-url">{t('IntegrationsPage.wizard.fields.url.label')}</Label>
                  <Input
                    id="tmpl-url"
                    type="url"
                    placeholder="https://your-endpoint.example.com/webhook"
                    value={url}
                    onChange={(e) => setUrl(e.target.value)}
                  />
                  <p className="text-xs text-muted-foreground">
                    {t('IntegrationsPage.wizard.fields.url.descDefault')}
                  </p>
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="tmpl-secret">{t('IntegrationsPage.wizard.fields.secret.label')}</Label>
                  <Input
                    id="tmpl-secret"
                    type="password"
                    autoComplete="new-password"
                    value={secret}
                    onChange={(e) => setSecret(e.target.value)}
                  />
                </div>
              </div>
            )}

            <DialogFooter className="pt-2">
              <Button variant="outline" onClick={() => { reset(); onClose(); }}>
                {t('common:cancel')}
              </Button>
              <Button
                onClick={() => selected && applyMutation.mutate(selected)}
                disabled={!selected || !urlValid || applyMutation.isPending}
              >
                {applyMutation.isPending && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}
                {t('common:create')}
              </Button>
            </DialogFooter>
          </div>
        )}
      </DialogContent>
    </Dialog>
  );
};

// ─── Main Page ────────────────────────────────────────────────────────────────

export default function IntegrationsPage() {
  const { t } = useTranslation('integrations');
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const bulkRun = useBulkRun();
  const confirm = useConfirm();
  const [showWizard, setShowWizard] = useState(false);
  const [showTemplates, setShowTemplates] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [typeFilter, setTypeFilter] = useRememberedState<string>('typeFilter', 'all');
  const [statusFilter, setStatusFilter] = useRememberedState<string>('statusFilter', 'all');
  const [selectedRows, setSelectedRows] = useState<Integration[]>([]);
  const [deliveryModal, setDeliveryModal] = useState<{
    integrationId: string;
    webhookId: string;
  } | null>(null);

  const { data, isLoading, error, isLoadingError, isRefetchError, dataUpdatedAt, refetch, isFetching } = useQuery({
    queryKey: ['integrations'],
    queryFn: async () => (await integrationsApi.list({ per_page: 100 })).data,
  });

  const allIntegrations: Integration[] = data?.items ?? [];

  const toggleMutation = useMutation({
    mutationFn: async ({ id, enabled }: { id: string; enabled: boolean }) =>
      enabled ? integrationsApi.enable(id) : integrationsApi.disable(id),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['integrations'] }),
    onError: (err: any) => {
      toast({
        title: t('IntegrationsPage.toasts.updateFailed'),
        description: getApiErrorMessage(err),
        variant: 'destructive',
      });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => integrationsApi.delete(id),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['integrations'] }),
    onError: (err: any) => {
      toast({
        title: t('IntegrationsPage.toasts.deleteFailed'),
        description: getApiErrorMessage(err),
        variant: 'destructive',
      });
    },
  });

  const testMutation = useMutation({
    mutationFn: (id: string) => integrationsApi.test(id),
    onSuccess: (res) => {
      const r: TestResult = res.data;
      if (wasDelivered(r.status)) {
        toast({
          title: t('IntegrationsPage.toasts.testDelivered'),
          description: t('IntegrationsPage.wizard.success.httpStats', {
            code: r.response_code,
            ms: wholeMs(r.response_time_ms),
          }),
        });
      } else {
        toast({ title: t('IntegrationsPage.toasts.testFailed'), description: r.error || t('IntegrationsPage.common.unknownError'), variant: 'destructive' });
      }
      queryClient.invalidateQueries({ queryKey: ['integrations'] });
    },
    onError: (err: any) => {
      toast({ title: t('IntegrationsPage.toasts.testFailed'), description: getApiErrorMessage(err), variant: 'destructive' });
    },
  });

  const handleDelete = async (integration: Integration) => {
    const ok = await confirm({
      title: t('IntegrationsPage.confirm.deleteTitle', { name: integration.name }),
      description: t('IntegrationsPage.confirm.deleteBody'),
      items: [integration.name],
      confirmLabel: t('IntegrationsPage.confirm.deleteAction'),
      destructive: true,
    });
    if (!ok) return;
    deleteMutation.mutate(integration.id);
  };

  // ── Bulk actions ──
  // One request for each integration, and one message that names those that failed.
  const runForSelection = async (targets: Integration[], titleKey: string, run: (i: Integration) => Promise<unknown>) => {
    if (targets.length === 0) toast({ title: t(titleKey), description: t('IntegrationsPage.bulk.noneEnabled') });
    await bulkRun(
      targets,
      (i) => i.name,
      run,
      () => queryClient.invalidateQueries({ queryKey: ['integrations'] }),
      { title: t(titleKey), description: t('IntegrationsPage.bulk.allDone', { total: targets.length }) },
    );
    setSelectedRows([]);
  };

  const handleBulkTest = () =>
    runForSelection(selectedRows.filter((i) => i.is_enabled), 'IntegrationsPage.bulk.test.title', async (i) => {
      // A delivery the endpoint refused is a 200 here with its own status.
      const result: TestResult = (await integrationsApi.test(i.id)).data;
      if (!wasDelivered(result.status)) throw new Error(result.error || t('IntegrationsPage.common.unknownError'));
    });

  const handleBulkDisable = () =>
    runForSelection(selectedRows.filter((i) => i.is_enabled), 'IntegrationsPage.bulk.disable.title', (i) => integrationsApi.disable(i.id));

  const handleBulkDelete = async () => {
    const targets = [...selectedRows];
    const ok = await confirm({
      title: t('IntegrationsPage.confirm.bulkDeleteTitle', { count: targets.length }),
      description: t('IntegrationsPage.confirm.bulkDeleteBody'),
      count: targets.length,
      items: targets.map((i) => i.name),
      confirmLabel: t('IntegrationsPage.confirm.bulkDeleteAction'),
      destructive: true,
    });
    if (!ok) return;
    await runForSelection(targets, 'IntegrationsPage.bulk.delete.title', (i) => integrationsApi.delete(i.id));
  };

  // Client-side CSV export of the currently filtered rows.
  const handleExport = () => {
    const rows = integrations;
    if (rows.length === 0) return;
    const headers = ['name', 'integration_type', 'is_enabled', 'events', 'deliveries_7d', 'last_delivery_status', 'last_delivery_at'];
    // Route through the shared guarded escaper: it adds the spreadsheet
    // formula-injection neutralisation this local copy
    // lacked, and also quotes on a bare CR.
    const escape = (v: unknown) => escapeCell(v);
    const lines = [
      headers.join(','),
      ...rows.map((i) =>
        [
          i.name,
          i.integration_type,
          i.is_enabled,
          (i.event_subscriptions ?? []).join('; '),
          i.delivery_count_7d,
          i.last_delivery_status ?? '',
          i.last_delivery_at ?? '',
        ]
          .map(escape)
          .join(','),
      ),
    ];
    downloadCsv(`integrations-${localDate()}.csv`, lines.join('\n'));
  };

  // Filter
  const integrations = allIntegrations.filter((i) => {
    if (searchQuery) {
      const q = searchQuery.toLowerCase();
      const matches =
        i.name.toLowerCase().includes(q) ||
        i.integration_type.toLowerCase().includes(q) ||
        (i.description ?? '').toLowerCase().includes(q);
      if (!matches) return false;
    }
    if (typeFilter !== 'all' && i.integration_type !== typeFilter) return false;
    if (statusFilter === 'enabled' && !i.is_enabled) return false;
    if (statusFilter === 'disabled' && i.is_enabled) return false;
    if (statusFilter === 'failing' && !lastDeliveryFailed(i)) return false;
    return true;
  });

  // Stats
  const stats = {
    total: allIntegrations.length,
    enabled: allIntegrations.filter((i) => i.is_enabled).length,
    failing: allIntegrations.filter(lastDeliveryFailed).length,
    deliveries7d: allIntegrations.reduce((sum, i) => sum + (i.delivery_count_7d || 0), 0),
  };

  const hasActiveFilters = searchQuery !== '' || typeFilter !== 'all' || statusFilter !== 'all';
  const handleClearFilters = () => {
    setSearchQuery('');
    setTypeFilter('all');
    setStatusFilter('all');
  };

  // Columns
  const columns: DataTableColumn<Integration>[] = [
    {
      id: 'name',
      header: t('IntegrationsPage.columns.integration'),
      accessorKey: 'name',
      cell: (i) => {
        const iconColorClass = TYPE_COLORS[i.integration_type] ?? TYPE_COLORS.webhook;
        const icon = TYPE_ICONS[i.integration_type] ?? <Globe className="h-5 w-5" />;
        const events = i.event_subscriptions.length;
        const about = `${typeLabel(i.integration_type)} · ${
          events === 0
            ? t('IntegrationsPage.events.all')
            : t(events === 1 ? 'IntegrationsPage.events.typeCount' : 'IntegrationsPage.events.typeCountPlural', { n: events })
        }`;
        return (
          <div className="flex items-center gap-3 min-w-0">
            <div className={`flex h-9 w-9 items-center justify-center rounded-lg flex-shrink-0 ${iconColorClass}`}>
              {icon}
            </div>
            <div className="min-w-0">
              <div title={i.name} className="font-medium truncate">{i.name}</div>
              {/* The number of event types had a column of its own, which pushed the switch under the menu at 1440 px. */}
              <div title={about} className="text-xs text-muted-foreground truncate">
                {about}
              </div>
            </div>
          </div>
        );
      },
    },
    {
      id: 'status',
      header: t('IntegrationsPage.columns.status'),
      accessorFn: (i) => (i.is_enabled ? 'enabled' : 'disabled'),
      cell: (i) => {
        const variant: StatusVariant = !i.is_enabled
          ? 'disabled'
          : lastDeliveryFailed(i)
            ? 'error'
            : 'success';
        const label = !i.is_enabled
          ? t('IntegrationsPage.status.disabled')
          : lastDeliveryFailed(i)
            ? t('IntegrationsPage.status.lastFailed')
            : t('IntegrationsPage.status.active');
        return <StatusBadge variant={variant}>{label}</StatusBadge>;
      },
    },
    {
      id: 'deliveries',
      header: t('IntegrationsPage.columns.deliveries7d'),
      accessorFn: (i) => i.delivery_count_7d,
      cell: (i) => (
        <span className="text-sm font-medium tabular-nums">{i.delivery_count_7d.toLocaleString(formatLocale())}</span>
      ),
    },
    {
      id: 'rate',
      header: t('IntegrationsPage.columns.successRate'),
      accessorFn: (i) =>
        i.delivery_count_7d > 0 ? Math.round((i.success_count_7d / i.delivery_count_7d) * 100) : null,
      cell: (i) => {
        const rate =
          i.delivery_count_7d > 0
            ? Math.round((i.success_count_7d / i.delivery_count_7d) * 100)
            : null;
        const tone =
          rate === null ? 'text-muted-foreground' : rate < 80 ? 'text-destructive' : 'text-success';
        return <span className={`text-sm font-medium tabular-nums ${tone}`}>{rate !== null ? `${formatPercent(rate)}` : '-'}</span>;
      },
    },
    {
      id: 'last',
      header: t('IntegrationsPage.columns.lastDelivery'),
      accessorFn: (i) => i.last_delivery_at ?? '',
      cell: (i) => (
        <span className="text-xs text-muted-foreground">
          {i.last_delivery_at ? formatDateTime(new Date(i.last_delivery_at)) : t('IntegrationsPage.common.never')}
        </span>
      ),
    },
    {
      id: 'enabled',
      header: t('IntegrationsPage.columns.active'),
      sortable: false,
      cell: (i) => (
        <Switch aria-label={t('common:enableNamed', { name: i.name })}
          checked={i.is_enabled}
          onCheckedChange={(checked) => toggleMutation.mutate({ id: i.id, enabled: checked })}
        />
      ),
    },
    {
      id: 'actions',
      header: '',
      sortable: false,
      cell: (i) => (
        <div className="flex justify-end" onClick={(e) => e.stopPropagation()}>
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button variant="ghost" size="icon" className="h-8 w-8" aria-label={t('IntegrationsPage.actions.menuFor', { name: i.name })}>
                <MoreHorizontal className="h-4 w-4" />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end">
              <DropdownMenuItem
                onClick={() => testMutation.mutate(i.id)}
                disabled={!i.is_enabled}
              >
                <FlaskConical className="h-4 w-4 mr-2" />
                {t('IntegrationsPage.actions.sendTestEvent')}
              </DropdownMenuItem>
              <DropdownMenuItem onClick={() => setDeliveryModal({ integrationId: i.id, webhookId: i.webhook_id })}>
                <ClipboardList className="h-4 w-4 mr-2" />
                {t('IntegrationsPage.actions.deliveryHistory')}
              </DropdownMenuItem>
              <DropdownMenuSeparator />
              <DropdownMenuItem
                onClick={() => handleDelete(i)}
                className="text-destructive focus:text-destructive"
              >
                <Trash2 className="h-4 w-4 mr-2" />
                {t('IntegrationsPage.actions.delete')}
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        </div>
      ),
    },
  ];

  if (isLoadingError) {
    return (
      <div className="space-y-6">
        <PageHeader
          title={t('IntegrationsPage.header.title')}
          description={t('IntegrationsPage.header.description')}
          icon={Plug}
        />
        <ErrorState
          message={getApiErrorMessage(error, t('IntegrationsPage.errors.loadFailed'))}
          onRetry={() => refetch()}
        />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title={t('IntegrationsPage.header.title')}
        description={t('IntegrationsPage.header.description')}
        icon={Plug}
        onRefresh={() => refetch()}
        refreshing={isFetching}
        secondaryActions={[
          { label: t('IntegrationsPage.actions.useTemplate'), icon: Workflow, onClick: () => setShowTemplates(true) },
          { label: t('IntegrationsPage.actions.export'), icon: Download, onClick: handleExport, disabled: integrations.length === 0 },
        ]}
        primaryAction={{
          label: t('IntegrationsPage.actions.addIntegration'),
          icon: Plus,
          onClick: () => setShowWizard(true),
        }}
      />
      <StaleReadBanner show={isRefetchError} updatedAt={dataUpdatedAt} onRetry={() => void refetch()} />

      {/* Stats */}
      <StatsGrid
        columns={4}
        isLoading={isLoading}
        stats={[
          {
            title: t('IntegrationsPage.stats.total.title'),
            value: stats.total,
            icon: Plug,
            variant: 'default',
            description: t('IntegrationsPage.stats.total.description'),
          },
          {
            title: t('IntegrationsPage.stats.enabled.title'),
            value: stats.enabled,
            icon: CheckCircle,
            variant: 'success',
            description:
              stats.total > 0
                ? t('IntegrationsPage.stats.enabled.descriptionActive', {
                    pct: Math.round((stats.enabled / stats.total) * 100),
                  })
                : t('IntegrationsPage.stats.enabled.descriptionNone'),
          },
          {
            title: t('IntegrationsPage.stats.failing.title'),
            value: stats.failing,
            icon: XCircle,
            variant: stats.failing > 0 ? 'destructive' : 'default',
            description: t('IntegrationsPage.stats.failing.description'),
          },
          {
            title: t('IntegrationsPage.stats.deliveries7d.title'),
            value: stats.deliveries7d,
            icon: ClipboardList,
            variant: 'info',
            description: t('IntegrationsPage.stats.deliveries7d.description'),
          },
        ]}
      />

      {/* Toolbar */}
      <PageToolbar>
        <SearchBar
          value={searchQuery}
          resultCount={integrations.length}
          onChange={setSearchQuery}
          placeholder={t('IntegrationsPage.toolbar.searchPlaceholder')}
          className="w-full sm:w-auto"
        />
        <Select value={typeFilter} onValueChange={setTypeFilter}>
          <SelectTrigger aria-label={t('common:filterLabels.type')} className="w-full sm:w-auto sm:min-w-[160px]">
            <SelectValue placeholder={t('IntegrationsPage.toolbar.allTypes')} />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{t('IntegrationsPage.toolbar.allTypes')}</SelectItem>
            <SelectItem value="n8n">n8n</SelectItem>
            <SelectItem value="slack">Slack</SelectItem>
            <SelectItem value="teams">Teams</SelectItem>
            <SelectItem value="pagerduty">PagerDuty</SelectItem>
            <SelectItem value="jira">Jira</SelectItem>
            <SelectItem value="servicenow">ServiceNow</SelectItem>
            <SelectItem value="webhook">Webhook</SelectItem>
          </SelectContent>
        </Select>
        <Select value={statusFilter} onValueChange={setStatusFilter}>
          <SelectTrigger aria-label={t('common:filterLabels.status')} className="w-full sm:w-auto sm:min-w-[160px]">
            <SelectValue placeholder={t('IntegrationsPage.toolbar.allStatuses')} />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{t('IntegrationsPage.toolbar.allStatuses')}</SelectItem>
            <SelectItem value="enabled">{t('IntegrationsPage.toolbar.statusEnabled')}</SelectItem>
            <SelectItem value="disabled">{t('IntegrationsPage.toolbar.statusDisabled')}</SelectItem>
            <SelectItem value="failing">{t('IntegrationsPage.toolbar.statusFailing')}</SelectItem>
          </SelectContent>
        </Select>
        {hasActiveFilters && (
          <Button variant="ghost" size="sm" onClick={handleClearFilters}>
            {t('IntegrationsPage.toolbar.clearFilters')}
          </Button>
        )}
      </PageToolbar>

      <ListCapNote shown={allIntegrations.length} total={data?.total} />

      {/* Table */}
      <DataTable
        data={integrations} searchQuery={searchQuery}
        columns={columns}
        isLoading={isLoading}
        selectable
        onSelectionChange={setSelectedRows}
        selectedRows={selectedRows}
        searchable={false}
        itemName={t('IntegrationsPage.itemNamePlural')}
        getRowId={(i) => i.id}
        getRowLabel={(i) => i.name}
      />

      {/* Bulk actions */}
      <BulkActionsBar
        selectedCount={selectedRows.length}
        itemName={t('IntegrationsPage.itemName')}
        onClear={() => setSelectedRows([])}
        actions={[
          {
            label: t('IntegrationsPage.bulk.test.label'),
            icon: FlaskConical,
            onClick: () => handleBulkTest(),
          },
          {
            label: t('IntegrationsPage.bulk.disable.label'),
            icon: Power,
            onClick: () => handleBulkDisable(),
          },
          {
            label: t('IntegrationsPage.bulk.delete.label'),
            icon: Trash2,
            variant: 'destructive',
            onClick: () => handleBulkDelete(),
          },
        ]}
      />

      {/* Setup wizard */}
      <SetupWizard
        isOpen={showWizard}
        onClose={() => setShowWizard(false)}
        onCreated={() => queryClient.invalidateQueries({ queryKey: ['integrations'] })}
      />

      {/* Start-from-template picker */}
      <TemplatePickerDialog
        isOpen={showTemplates}
        onClose={() => setShowTemplates(false)}
        onApplied={() => queryClient.invalidateQueries({ queryKey: ['integrations'] })}
      />

      {/* Delivery history + DLQ modal */}
      <DeliveryHistoryModal
        integrationId={deliveryModal?.integrationId ?? null}
        enabled={allIntegrations.find((i) => i.id === deliveryModal?.integrationId)?.is_enabled ?? true}
        webhookId={deliveryModal?.webhookId ?? null}
        onClose={() => setDeliveryModal(null)}
      />
    </div>
  );
}
