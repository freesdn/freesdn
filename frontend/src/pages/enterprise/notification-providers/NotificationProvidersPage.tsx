// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN · Enterprise Notification Providers
 * ==================================================
 *
 * Full-featured, standalone enterprise provider management page.
 *
 *  Tab 1 · Providers
 *     • Channel overview dashboard (cards per channel with counts)
 *     • Full provider list with search, channel filter, status filter
 *     • Create / Edit provider with dynamic config schema forms
 *     • Toggle enable/disable inline
 *     • Verify connectivity in one click
 *     • Set / unset default per channel
 *     • Delete with confirmation
 *
 *  Tab 2 · Testing Console
 *     • Select a provider, enter a recipient, send test
 *     • Full debug output: request payload, response, timing
 *     • Test history log for the session
 *     • Bulk-test all providers for a channel
 *
 *  Tab 3 · Health & Diagnostics
 *     • Per-provider health card (verified status, last error, age, rate limits)
 *     • Channel readiness matrix
 *     • Config audit (masked) · click to reveal safe summary
 *     • Quick re-verify all button
 *
 *  Located at /notification-providers (/:tab)
 */

import { useState, useMemo, useEffect } from 'react';
import { useTranslation } from 'react-i18next';
import { humanizeValue } from '@/lib/statusText';
import { useParams, useNavigate, Link } from 'react-router-dom';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { useBulkRun } from '@/hooks/useBulkRun';
import { useToast } from '@/hooks/use-toast';
import { useConfirm } from '@/hooks';
import { motion, AnimatePresence } from 'framer-motion';
import { format, isValid } from 'date-fns';
import { z } from 'zod';
import {
  notificationApi,
  type NotificationProvider,
  type ProviderType,
  getApiErrorMessage,
} from '@/lib/api';
import { PageHeader, PageToolbar } from '@/components/layout';
import { ProviderSendRole } from '@/components/notifications/ProviderSendRole';
import { bySendOrder, knowsSendOrder } from '@/components/notifications/sendOrder';
import { StatsGrid } from '@/components/ui/stats-grid';
import { Badge } from '@/components/ui/badge';
import { BulkActionsBar } from '@/components/ui/bulk-actions-bar';
import { SearchBar } from '@/components/ui/search-bar';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { IntegerInput } from '@/components/ui/integer-input';
import { Textarea } from '@/components/ui/textarea';
import { Label } from '@/components/ui/label';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '@/components/ui/card';
import { Skeleton } from '@/components/ui/skeleton';
import { Switch } from '@/components/ui/switch';
import { Checkbox } from '@/components/ui/checkbox';
import { Separator } from '@/components/ui/separator';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { FormDialog } from '@/components/ui/form-dialog';
import { FormControl, FormField, FormItem, FormLabel, FormMessage } from '@/components/ui/form';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { cn } from '@/lib/utils';
import { EmptyState, ErrorState, ReadProblem } from '@/components/ui/empty-state';
import { useAuthStore } from '@/stores/authStore';

import {
  Activity,
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  Bell,
  Bug,
  Check,
  CheckCircle,
  ChevronDown,
  Eye,
  EyeOff,
  Filter,
  Globe,
  Hash,
  Loader2,
  Mail,
  MessageCircle,
  MessageSquare,
  MoreHorizontal,
  Pencil,
  Play,
  Plus,
  Power,
  RefreshCw,
  Send,
  Settings2,
  ShieldCheck,
  Smartphone,
  Trash2,
  XCircle,
  Zap,
} from 'lucide-react';
import { TableScroller } from '@/components/ui/table';
import { formatLocale, formatDateTime } from '@/lib/formatLocale';
import { relativeTime } from '@/lib/relativeTime';
import type { TFunction } from 'i18next';
import { useMinuteTick } from '@/hooks/useMinuteTick';
import { useRememberedState } from '@/hooks/useRememberedState';
import { ObjectView } from '@/components/object-view/ObjectView';
import { formatElapsedMs } from '@/lib/duration';
import { jsonProblem, pasteOverEmpty, readJson } from '@/lib/jsonText';
import { MASK, summaryForDisplay } from './configSummary';
import { providerTypeLabel } from '../components/providerType';

// ═══════════════════════════════════════════════════════════════════
// Constants & Types
// ═══════════════════════════════════════════════════════════════════

const PAGE_TABS = ['providers', 'testing', 'health'] as const;
type PageTab = (typeof PAGE_TABS)[number];

// Tab labels/descriptions are translated at the use site via labelKey/descKey
// (module-level constants can't call the t() hook).
const TAB_META: Record<PageTab, { labelKey: string; icon: React.ElementType; descKey: string }> = {
  providers: { labelKey: 'tabs.providers.label', icon: Zap, descKey: 'tabs.providers.desc' },
  testing: { labelKey: 'tabs.testing.label', icon: Bug, descKey: 'tabs.testing.desc' },
  health: { labelKey: 'tabs.health.label', icon: Activity, descKey: 'tabs.health.desc' },
};

interface ConfigField {
  type: string;
  label: string;
  required?: boolean;
  placeholder?: string;
  default?: unknown;
  options?: string[];
}

interface TestLogEntry {
  id: string;
  providerId: string;
  providerName: string;
  channel: string;
  recipient: string;
  success: boolean;
  message: string;
  details?: Record<string, unknown>;
  durationMs: number;
  timestamp: Date;
}

// ── Channel icon / color maps ───────────────────────────────────────

const CHANNEL_ICONS: Record<string, React.ElementType> = {
  email: Mail,
  slack: Hash,
  teams: MessageSquare,
  webhook: Globe,
  sms: Smartphone,
  whatsapp: MessageCircle,
};

// Channel brand palette · uses opacity-based color (themes safely in dark mode).
// `badge` mirrors text+bg+border so the channel pill matches its icon tile.
const CHANNEL_COLORS: Record<string, { text: string; bg: string; border: string; badge: string }> = {
  email:    { text: 'text-blue-600 dark:text-blue-400',     bg: 'bg-blue-500/10',    border: 'border-blue-500/20',    badge: 'bg-blue-500/10 text-blue-600 dark:text-blue-400 border-blue-500/20' },
  slack:    { text: 'text-purple-600 dark:text-purple-400', bg: 'bg-purple-500/10',  border: 'border-purple-500/20',  badge: 'bg-purple-500/10 text-purple-600 dark:text-purple-400 border-purple-500/20' },
  teams:    { text: 'text-indigo-600 dark:text-indigo-400', bg: 'bg-indigo-500/10',  border: 'border-indigo-500/20',  badge: 'bg-indigo-500/10 text-indigo-600 dark:text-indigo-400 border-indigo-500/20' },
  webhook:  { text: 'text-emerald-600 dark:text-emerald-400', bg: 'bg-emerald-500/10', border: 'border-emerald-500/20', badge: 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border-emerald-500/20' },
  sms:      { text: 'text-amber-600 dark:text-amber-400',   bg: 'bg-amber-500/10',   border: 'border-amber-500/20',   badge: 'bg-amber-500/10 text-amber-600 dark:text-amber-400 border-amber-500/20' },
  whatsapp: { text: 'text-green-600 dark:text-green-400',   bg: 'bg-green-500/10',   border: 'border-green-500/20',   badge: 'bg-green-500/10 text-green-600 dark:text-green-400 border-green-500/20' },
};

function ChannelIcon({ channel, className }: { channel: string; className?: string }) {
  const Icon = CHANNEL_ICONS[channel] || Bell;
  return <Icon className={className} />;
}

/** A channel id ("in_app") as its name, through NotificationProvidersPage.channels. */
/**
 * The server names the fields of a provider in English. The common ones are translated by that name; what a vendor
 * calls its own keys ("Account SID") and any name not known here stay as sent.
 */
function fieldLabel(label: string, t: (key: string, opts?: Record<string, unknown>) => string): string {
  const key = label.toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_|_$/g, '');
  return t(`NotificationProvidersPage.fields.${key}`, { defaultValue: label });
}

// The server's own bounds (notifications.py).
const MAX_PER_HOUR = 100_000;
const MAX_PER_DAY = 1_000_000;

/** The limits a provider has, "500/h · 10,000/d"; empty without any. 0 is no limit, so "0/h" said the opposite. */
function sendLimits(p: Pick<NotificationProvider, 'rate_limit_per_hour' | 'rate_limit_per_day'>): string {
  return ([[p.rate_limit_per_hour, 'h'], [p.rate_limit_per_day, 'd']] as const)
    .filter(([n]) => n > 0)
    .map(([n, unit]) => `${n.toLocaleString(formatLocale())}/${unit}`)
    .join(' · ');
}

function channelLabel(channel: string | undefined, t: TFunction): string {
  if (!channel) return '-';
  return t(`NotificationProvidersPage.channels.${channel}`, { defaultValue: humanizeValue(channel) });
}

function channelColor(channel: string) {
  return CHANNEL_COLORS[channel] || {
    text: 'text-muted-foreground', bg: 'bg-muted/50', border: 'border-muted', badge: 'bg-muted text-muted-foreground',
  };
}

// ═══════════════════════════════════════════════════════════════════
// Shared Queries & Mutations
// ═══════════════════════════════════════════════════════════════════

/** The provider list and every change to it take only an organization administrator (notifications.py). */
const useMayManage = () => useAuthStore((s) => !s.user || s.user.is_org_admin || s.user.is_superuser);

function useProviders() {
  return useQuery({
    queryKey: ['notification-providers'],
    queryFn: () => notificationApi.getProviders().then((r) => r.data),
    staleTime: 30_000,
  });
}

function useProviderTypes() {
  return useQuery({
    queryKey: ['notification-provider-types'],
    queryFn: () => notificationApi.getProviderTypes().then((r) => r.data),
    staleTime: 300_000,
  });
}

// ═══════════════════════════════════════════════════════════════════
// Tab 1 · Providers
// ═══════════════════════════════════════════════════════════════════

// ── Channel Dashboard ────────────────────────────────────────────

function ChannelDashboard({ providers, types }: { providers: NotificationProvider[]; types: ProviderType[] }) {
  const { t } = useTranslation('enterprise');
  const channelStats = useMemo(() => {
    const allChannels = Array.from(new Set(types.map((t) => t.channel)));
    return allChannels.map((ch) => {
      const chProviders = providers.filter((p) => p.channel === ch);
      return {
        channel: ch,
        total: chProviders.length,
        enabled: chProviders.filter((p) => p.is_enabled).length,
        verified: chProviders.filter((p) => p.is_verified).length,
        hasDefault: chProviders.some((p) => p.is_default),
        errors: chProviders.filter((p) => p.last_error && p.is_enabled).length,
      };
    });
  }, [providers, types]);

  return (
    <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
      {channelStats.map(({ channel, total, enabled, verified, hasDefault, errors }) => {
        const c = channelColor(channel);
        return (
          <Card key={channel} className="overflow-hidden hover:shadow-md transition-shadow">
            <CardContent noOffset className="p-4 space-y-2">
              <div className="flex items-center justify-between">
                <div className={cn('flex h-9 w-9 items-center justify-center rounded-lg border', c.bg, c.border)}>
                  <ChannelIcon channel={channel} className={cn('h-4.5 w-4.5', c.text)} />
                </div>
                {errors > 0 && (
                  <Badge variant="destructive" className="text-[10px] px-1.5 py-0">
                    {t('NotificationProvidersPage.dashboard.errCount', { count: errors })}
                  </Badge>
                )}
              </div>
              <div>
                <p className="text-sm font-semibold">{channelLabel(channel, t)}</p>
                <p className="text-xs text-muted-foreground">
                  {t('NotificationProvidersPage.dashboard.activeVerified', { enabled, total, verified })}
                </p>
              </div>
              <div className="flex items-center gap-1.5">
                {hasDefault ? (
                  <Badge variant="outline" className="text-[9px] px-1 py-0">{t('NotificationProvidersPage.dashboard.defaultSet')}</Badge>
                ) : total > 0 ? (
                  <Badge variant="outline" className="text-[9px] px-1 py-0 text-warning border-warning/30">{t('NotificationProvidersPage.dashboard.noDefault')}</Badge>
                ) : null}
              </div>
            </CardContent>
          </Card>
        );
      })}
    </div>
  );
}

// ── Provider Row (Table Row) ─────────────────────────────────────

/** Next to a channel's name: how many of its providers are on, when that is more than the one that sends. */
function OneSends({ channel, providers }: { channel: string; providers: NotificationProvider[] }) {
  const { t } = useTranslation('enterprise');
  const enabled = providers.filter((p) => p.channel === channel && p.is_enabled).length;
  if (enabled < 2) return null;
  return <span className="ml-2 font-normal text-muted-foreground">{t('providerSendRole.oneSends', { enabled })}</span>;
}

function ProviderRow({
  provider,
  channelProviders,
  types,
  selected,
  onSelectChange,
  onEdit,
  onDelete,
  onToggle,
  onVerify,
  onTest,
  onSetDefault,
  isVerifying,
}: {
  provider: NotificationProvider;
  channelProviders: NotificationProvider[];
  types: ProviderType[];
  selected: boolean;
  onSelectChange: (checked: boolean) => void;
  onEdit: () => void;
  onDelete: () => void;
  onToggle: (enabled: boolean) => void;
  onVerify: () => void;
  onTest: () => void;
  onSetDefault: () => void;
  isVerifying: boolean;
}) {
  // Relative times ("5m ago") move on with the clock.
  useMinuteTick();
  const { t } = useTranslation('enterprise');
  const c = channelColor(provider.channel);
  const age = provider.created_at && isValid(new Date(provider.created_at)) ? relativeTime(new Date(provider.created_at), { style: 'long' }) : '-';
  const lastVerified = provider.last_verified_at && isValid(new Date(provider.last_verified_at))
    ? relativeTime(new Date(provider.last_verified_at), { style: 'long' })
    : t('NotificationProvidersPage.common.never');

  return (
    <motion.tr
      layout
      initial={{ opacity: 0 }}
      animate={{ opacity: 1 }}
      exit={{ opacity: 0 }}
      className={cn(
        'group border-b last:border-0 hover:bg-muted/30 transition-colors',
        !provider.is_enabled && 'border-dashed bg-muted/30',
      )}
    >
      {/* Selection */}
      <td className="px-4 py-3 w-10">
        <Checkbox
          checked={selected}
          onCheckedChange={(v) => onSelectChange(!!v)}
          aria-label={t('common:DataTable.selectRowNamed', { name: provider.name })}
        />
      </td>

      {/* Name + Type */}
      <td className="px-4 py-3">
        <div className="flex items-center gap-3">
          <div className={cn('flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border', c.bg, c.border)}>
            <ChannelIcon channel={provider.channel} className={cn('h-4 w-4', c.text)} />
          </div>
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <span title={provider.name} className="font-medium text-sm truncate">{provider.name}</span>
              {provider.is_default && (
                <Badge variant="secondary" className="text-[9px] px-1.5 py-0 shrink-0">{t('NotificationProvidersPage.common.default')}</Badge>
              )}
            </div>
            <p className="text-xs text-muted-foreground">
              {providerTypeLabel(provider.provider_type, types, t)}
            </p>
          </div>
        </div>
      </td>

      {/* Channel */}
      <td className="px-4 py-3">
        <Badge className={cn('text-[10px]', c.badge)} variant="outline">
          {channelLabel(provider.channel, t)}
        </Badge>
        <ProviderSendRole provider={provider} channelProviders={channelProviders} className="mt-1 block min-w-[9rem]" />
      </td>

      {/* Status */}
      <td className="px-4 py-3">
        <div className="flex flex-col items-start gap-1">
          {provider.is_verified ? (
            <Badge variant="outline" className="text-[10px] px-1.5 py-0 text-success border-success/30">
              <CheckCircle className="h-3 w-3 mr-1" /> {t('NotificationProvidersPage.status.verified')}
            </Badge>
          ) : (
            <Badge variant="outline" className="text-[10px] px-1.5 py-0 text-warning border-warning/30">
              <AlertTriangle className="h-3 w-3 mr-1" /> {t('NotificationProvidersPage.status.unverified')}
            </Badge>
          )}
          {provider.last_error && provider.is_enabled && (
            // In full on the Health tab.
            <p title={provider.last_error} className="min-w-40 max-w-[14rem] text-xs text-destructive break-words line-clamp-3">
              {provider.last_error}
            </p>
          )}
        </div>
      </td>

      {/* Last Verified */}
      <td className="px-4 py-3 text-xs text-muted-foreground whitespace-nowrap">
        {lastVerified}
      </td>

      {/* Rate Limits */}
      <td className="px-4 py-3 text-xs text-muted-foreground whitespace-nowrap">
        {sendLimits(provider) || t('NotificationProvidersPage.common.noLimit')}
      </td>

      {/* Created */}
      <td className="px-4 py-3 text-xs text-muted-foreground whitespace-nowrap">{age}</td>

      {/* Enabled */}
      <td className="px-4 py-3">
        <Switch aria-label={t('common:enableNamed', { name: provider.name })} checked={provider.is_enabled} onCheckedChange={(v) => onToggle(v)} />
      </td>

      {/* Actions */}
      <td className="px-4 py-3">
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button aria-label={t('NotificationProvidersPage.row.moreActionsNamed', { name: provider.name })} variant="ghost" size="icon" className="h-8 w-8 opacity-0 group-hover:opacity-100 focus-visible:opacity-100 pointer-coarse:opacity-100 transition-opacity">
              <MoreHorizontal className="h-4 w-4" />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" className="w-52">
            <DropdownMenuItem onClick={onEdit}>
              <Pencil className="mr-2 h-4 w-4" /> {t('NotificationProvidersPage.row.editConfig')}
            </DropdownMenuItem>
            <DropdownMenuItem onClick={onVerify} disabled={isVerifying}>
              {isVerifying ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <ShieldCheck className="mr-2 h-4 w-4" />}
              {t('NotificationProvidersPage.row.verifyConnection')}
            </DropdownMenuItem>
            <DropdownMenuItem onClick={onTest}>
              <Send className="mr-2 h-4 w-4" /> {t('NotificationProvidersPage.row.sendTest')}
            </DropdownMenuItem>
            {!provider.is_default && (
              <DropdownMenuItem onClick={onSetDefault}>
                <Check className="mr-2 h-4 w-4" /> {t('NotificationProvidersPage.row.setDefault')}
              </DropdownMenuItem>
            )}
            <DropdownMenuSeparator />
            <DropdownMenuItem onClick={onDelete} className="text-destructive focus:text-destructive">
              <Trash2 className="mr-2 h-4 w-4" /> {t('NotificationProvidersPage.row.deleteProvider')}
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </td>
    </motion.tr>
  );
}

// ── Provider Form Dialog ─────────────────────────────────────────

// FormDialog values: dialog-level fields plus a free-form `config` blob.
// Per-provider field schemas are dynamic (delivered by the backend in
// `ProviderType.config_schema`), so a static `z.discriminatedUnion` over a
// hardcoded list of providers would be both impossible (no compile-time
// list) and brittle (would silently break when the backend adds a new
// provider). Instead we use a single object schema + a `superRefine` that
// walks the selected provider type's config_schema at validation time.
// Validation messages are translated via the `t` passed from the component
// (module-level schema can't call the t() hook directly).
const buildProviderFormSchema = (t: (key: string) => string) =>
  z.object({
    name: z.string().trim().min(1, t('NotificationProvidersPage.form.validation.nameRequired')),
    provider_type: z.string().min(1, t('NotificationProvidersPage.form.validation.typeRequired')),
    config: z.record(z.string(), z.unknown()),
    is_enabled: z.boolean(),
    is_default: z.boolean(),
    rate_limit_per_hour: z.coerce.number().int().min(0, t('NotificationProvidersPage.form.validation.zeroOrGreater')),
    rate_limit_per_day: z.coerce.number().int().min(0, t('NotificationProvidersPage.form.validation.zeroOrGreater')),
  });
type ProviderFormValues = z.infer<ReturnType<typeof buildProviderFormSchema>>;

/** What a `json` field may hold: names and values, nothing, or the mask of a stored value (sent back, it is kept). */
const isJsonObject = (v: unknown) =>
  v === undefined || v === null || v === MASK || (typeof v === 'object' && !Array.isArray(v));

// Build a refined schema closed over the live providerTypes list so
// per-provider required fields surface as proper FormMessage errors.
function buildProviderSchema(
  providerTypes: ProviderType[],
  t: (key: string, opts?: Record<string, unknown>) => string,
) {
  return buildProviderFormSchema(t).superRefine((data, ctx) => {
    const pt = providerTypes.find((t2) => t2.type === data.provider_type);
    if (!pt) return;
    const cs = (pt.config_schema || {}) as Record<string, ConfigField>;
    for (const [key, field] of Object.entries(cs)) {
      const v = data.config?.[key];
      if (field.type === 'json' && !isJsonObject(v)) {
        ctx.addIssue({ code: z.ZodIssueCode.custom, path: ['config', key], message: (typeof v === 'string' && jsonProblem(v, 'object')) || t('NotificationProvidersPage.form.invalidJson') });
        continue;
      }
      if (!field.required) continue;
      const empty =
        v === undefined ||
        v === null ||
        (typeof v === 'string' && v.trim() === '');
      if (empty) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['config', key],
          message: t('NotificationProvidersPage.form.validation.fieldRequired', { field: fieldLabel(field.label, t) }),
        });
      }
    }
  });
}

// ── JSON config field ────────────────────────────────────────────
//
// Some provider config fields are typed ``json`` (e.g. the Generic Webhook's
// custom headers map). The backend expects an object/dict for these, so a
// plain text Input, which submits a *string*, makes the WebhookProvider
// crash. This editor keeps a local raw-text buffer so the user can type
// freely (including transiently-invalid JSON). Text that does not parse goes
// into the form as it is typed, and the schema refuses it: with the last valid
// object left there instead, Save sent that one and closed the dialog.
function JsonConfigField({
  value,
  onChange,
  onBlur,
  name,
  placeholder,
  fallback,
  ...a11y
}: {
  value: unknown;
  onChange: (next: unknown) => void;
  onBlur: () => void;
  name: string;
  placeholder?: string;
  fallback: unknown;
  // FormControl passes the label id, description id and invalid flag: forward them to the textarea.
  id?: string;
  'aria-describedby'?: string;
  'aria-invalid'?: boolean;
}) {
  const [raw, setRaw] = useState(() => {
    if (typeof value === 'string') return value;
    try {
      return JSON.stringify(value ?? fallback ?? {}, null, 2);
    } catch {
      return '{}';
    }
  });
  const [invalid, setInvalid] = useState(() => (isJsonObject(value) ? undefined : jsonProblem(raw, 'object')));

  const handleChange = (text: string) => {
    setRaw(text);
    // An empty buffer is treated as "no value" (empty object) rather than a
    // parse error, so clearing the field doesn't show a spurious warning.
    if (text.trim() === '') {
      setInvalid(undefined);
      onChange({});
      return;
    }
    const problem = text === MASK ? undefined : jsonProblem(text, 'object');
    setInvalid(problem);
    // The text itself while it is wrong: the form then names the line, and saves nothing.
    onChange(problem || text === MASK ? text : readJson(text));
  };

  return (
    <>
      <Textarea
        className={cn('font-mono text-xs min-h-[96px]', invalid && 'border-destructive')}
        placeholder={placeholder || '{\n  "X-Custom-Header": "value"\n}'}
        value={raw}
        onChange={(e) => handleChange(e.target.value)}
        onPaste={pasteOverEmpty}
        onBlur={onBlur}
        name={name}
        {...a11y}
        spellCheck={false}
      />
      {/* After a refused save the form's own message says it. */}
      {invalid && !a11y['aria-invalid'] && (
        <p className="text-xs text-destructive">
          {invalid}
        </p>
      )}
    </>
  );
}

function ProviderFormDialog({
  open,
  onOpenChange,
  providers,
  providerTypes,
  existingProvider,
  onSubmit,
  isSubmitting,
}: {
  open: boolean;
  onOpenChange: (v: boolean) => void;
  /** Every provider: a second enabled one in a channel is a backup, and the dialog says so. */
  providers: NotificationProvider[];
  providerTypes: ProviderType[];
  existingProvider?: NotificationProvider | null;
  onSubmit: (data: {
    name: string;
    provider_type: string;
    config: Record<string, unknown>;
    is_enabled: boolean;
    is_default: boolean;
    rate_limit_per_hour: number;
    rate_limit_per_day: number;
  }) => void;
  isSubmitting: boolean;
}) {
  const { t } = useTranslation('enterprise');
  const typesRead = useProviderTypes();
  // Wizard step is local UI state · not part of the form values.
  const [step, setStep] = useState<'type' | 'config'>(existingProvider ? 'config' : 'type');

  // Keep step in sync with open / mode transitions.
  useEffect(() => {
    if (open) setStep(existingProvider ? 'config' : 'type');
  }, [open, existingProvider]);

  const schema = useMemo(() => buildProviderSchema(providerTypes, t), [providerTypes, t]);

  // defaultValues are recomputed when switching create/edit; FormDialog
  // resets the form when `open` flips to true.
  const defaultValues = useMemo<ProviderFormValues>(() => {
    if (existingProvider) {
      return {
        name: existingProvider.name,
        provider_type: existingProvider.provider_type,
        config: summaryForDisplay(existingProvider.config_summary),
        is_enabled: existingProvider.is_enabled,
        is_default: existingProvider.is_default,
        rate_limit_per_hour: existingProvider.rate_limit_per_hour,
        rate_limit_per_day: existingProvider.rate_limit_per_day,
      };
    }
    return {
      name: '',
      provider_type: '',
      config: {},
      is_enabled: true,
      is_default: false,
      rate_limit_per_hour: 500,
      rate_limit_per_day: 10000,
    };
  }, [existingProvider]);

  const groupedTypes = useMemo(() => {
    const map = new Map<string, ProviderType[]>();
    for (const t of providerTypes) {
      const list = map.get(t.channel) || [];
      list.push(t);
      map.set(t.channel, list);
    }
    return map;
  }, [providerTypes]);

  const title = existingProvider
    ? t('NotificationProvidersPage.form.title.edit')
    : step === 'type'
    ? t('NotificationProvidersPage.form.title.selectType')
    : t('NotificationProvidersPage.form.title.configure');

  return (
    <FormDialog<ProviderFormValues>
      open={open}
      onOpenChange={onOpenChange}
      title={title}
      schema={schema}
      defaultValues={defaultValues}
      submitLabel={existingProvider ? t('NotificationProvidersPage.form.submit.save') : t('NotificationProvidersPage.form.submit.create')}
      // Disable submit on the type-picker step (create only) · the form is
      // not yet meaningful until a provider type has been chosen.
      submitDisabled={!existingProvider && step === 'type'}
      contentClassName="max-w-2xl max-h-[90vh] overflow-y-auto"
      onSubmit={(values) => {
        onSubmit({
          name: values.name,
          provider_type: values.provider_type,
          config: values.config,
          is_enabled: values.is_enabled,
          is_default: values.is_default,
          rate_limit_per_hour: values.rate_limit_per_hour,
          rate_limit_per_day: values.rate_limit_per_day,
        });
      }}
    >
      {(form) => {
        const selectedType = form.watch('provider_type');
        const pt = providerTypes.find((t) => t.type === selectedType);
        const cs = (pt?.config_schema || {}) as Record<string, ConfigField>;
        const channel = pt?.channel ?? existingProvider?.channel;
        const alsoEnabled = knowsSendOrder(providers) && form.watch('is_enabled')
          ? providers.filter((p) => p.id !== existingProvider?.id && p.channel === channel && p.is_enabled)
          : [];

        const selectType = (t: ProviderType) => {
          form.setValue('provider_type', t.type, { shouldValidate: false });
          // Seed display name from the type name if user hasn't entered one yet.
          if (!form.getValues('name')) {
            form.setValue('name', t.name, { shouldValidate: false });
          }
          // Apply field defaults from the new type's config_schema.
          const next = (t.config_schema || {}) as Record<string, ConfigField>;
          const defaults: Record<string, unknown> = {};
          for (const [k, v] of Object.entries(next)) {
            if (v.default !== undefined) defaults[k] = v.default;
          }
          form.setValue('config', defaults, { shouldValidate: false });
          setStep('config');
        };

        return (
          <>
            {/* Description (mirrors the original DialogDescription) */}
            <p className="text-sm text-muted-foreground -mt-2">
              {existingProvider
                ? t('NotificationProvidersPage.form.description.edit', { name: existingProvider.name })
                : step === 'type'
                ? t('NotificationProvidersPage.form.description.selectType')
                : t('NotificationProvidersPage.form.description.configure', { type: providerTypeLabel(selectedType, providerTypes, t) })}
            </p>

            {/* Without the types there is nothing to choose, and no settings to show for a stored provider. */}
            <ReadProblem read={typesRead} message={t('NotificationProvidersPage.form.typesFailed')} />
            {typesRead.isPending && <Skeleton className="h-24 w-full" />}

            {/* Step 1: Type selection (create only) */}
            {step === 'type' && !existingProvider && (
              <div className="space-y-4 py-2">
                {[...groupedTypes.entries()].map(([channel, types]) => {
                  const c = channelColor(channel);
                  return (
                    <div key={channel}>
                      <div className="flex items-center gap-2 mb-2">
                        <ChannelIcon channel={channel} className={cn('h-4 w-4', c.text)} />
                        <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                          {channelLabel(channel, t)}
                        </p>
                      </div>
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                        {types.map((type) => (
                          <button
                            aria-pressed={selectedType === type.type}
                            key={type.type}
                            type="button"
                            onClick={() => selectType(type)}
                            className={cn(
                              'flex items-center gap-3 rounded-lg border p-3 text-left text-sm transition-all hover:shadow-sm',
                              selectedType === type.type
                                ? 'border-primary bg-primary/5 ring-1 ring-primary/30'
                                : 'border-muted hover:border-muted-foreground/30',
                            )}
                          >
                            <div
                              className={cn(
                                'flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border',
                                c.bg,
                                c.border,
                              )}
                            >
                              <ChannelIcon channel={channel} className={cn('h-4 w-4', c.text)} />
                            </div>
                            <span className="min-w-0 break-words font-medium">{providerTypeLabel(type.type, providerTypes, t)}</span>
                          </button>
                        ))}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}

            {/* Step 2: Configuration */}
            {step === 'config' && (
              <div className="space-y-5 py-2">
                {/* Back to type selection (create only) */}
                {!existingProvider && (
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    onClick={() => setStep('type')}
                    className="text-xs -ml-2"
                  >
                    <ChevronDown className="mr-1 h-3 w-3 rotate-90" /> {t('NotificationProvidersPage.form.changeType')}
                  </Button>
                )}

                {/* Provider identity */}
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                  <FormField
                    control={form.control}
                    name="name"
                    render={({ field }) => (
                      <FormItem>
                        <FormLabel>
                          {t('NotificationProvidersPage.form.displayName')} <span className="text-destructive">*</span>
                        </FormLabel>
                        <FormControl>
                          <Input aria-required="true" placeholder={t('NotificationProvidersPage.form.displayNamePlaceholder')} {...field} />
                        </FormControl>
                        <FormMessage />
                      </FormItem>
                    )}
                  />
                  <div className="space-y-2">
                    <Label className="text-sm text-muted-foreground">{t('NotificationProvidersPage.form.providerType')}</Label>
                    <div className="flex items-center gap-2 h-9 px-3 rounded-md border bg-muted/30">
                      <ChannelIcon
                        channel={pt?.channel || ''}
                        className="h-4 w-4 text-muted-foreground"
                      />
                      <span className="text-sm">{providerTypeLabel(selectedType, providerTypes, t)}</span>
                      <Badge variant="secondary" className="ml-auto text-[10px]">
                        {channelLabel(pt?.channel, t)}
                      </Badge>
                    </div>
                  </div>
                </div>

                {/* The one channel no rule can name: every rule goes through the server's list of channels with
                    recipients, and WhatsApp is not in it. Said here, not found out when an alert does not arrive. */}
                {pt?.channel === 'whatsapp' && (
                  <p role="note" className="text-sm text-muted-foreground">
                    {t('NotificationProvidersPage.form.notInAlertRules', { channel: channelLabel(pt.channel, t) })}
                  </p>
                )}

                {/* Dynamic config fields · driven by the selected provider type's
                    config_schema. Required-field validation is enforced via the
                    schema's superRefine and surfaces in <FormMessage>. */}
                {Object.keys(cs).length > 0 && (
                  <div className="space-y-4 rounded-lg border p-4 bg-muted/20">
                    <div className="flex items-center gap-2">
                      <Settings2 className="h-4 w-4 text-muted-foreground" />
                      <p className="text-sm font-medium">{t('NotificationProvidersPage.form.configuration')}</p>
                    </div>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                      {Object.entries(cs).map(([key, fieldDef]) => (
                        <FormField
                          key={key}
                          control={form.control}
                          name={`config.${key}` as const}
                          render={({ field }) => (
                            <FormItem
                              className={cn((fieldDef.type === 'password' || fieldDef.type === 'json') && 'sm:col-span-2')}
                            >
                              <FormLabel className="text-xs">
                                {fieldLabel(fieldDef.label, t)}
                                {fieldDef.required && (
                                  <span className="text-destructive ml-0.5">*</span>
                                )}
                              </FormLabel>
                              <FormControl aria-required={fieldDef.required && fieldDef.type !== 'boolean' && fieldDef.type !== 'json' ? true : undefined}>
                                {fieldDef.type === 'json' ? (
                                  <JsonConfigField
                                    value={field.value}
                                    onChange={field.onChange}
                                    onBlur={field.onBlur}
                                    name={field.name}
                                    placeholder={fieldDef.placeholder}
                                    fallback={fieldDef.default}
                                  />
                                ) : fieldDef.type === 'boolean' ? (
                                  <div className="flex items-center gap-2 h-9">
                                    <Switch
                                      aria-label={fieldLabel(fieldDef.label, t)}
                                      checked={!!field.value}
                                      onCheckedChange={(v) => field.onChange(v)}
                                    />
                                    <span className="text-xs text-muted-foreground">
                                      {field.value ? t('NotificationProvidersPage.form.enabled') : t('NotificationProvidersPage.form.disabled')}
                                    </span>
                                  </div>
                                ) : fieldDef.type === 'select' ? (
                                  <Select
                                    value={String(field.value ?? fieldDef.default ?? '')}
                                    onValueChange={(v) => field.onChange(v)}
                                  >
                                    <SelectTrigger aria-label={fieldLabel(fieldDef.label, t)}>
                                      <SelectValue />
                                    </SelectTrigger>
                                    <SelectContent>
                                      {(fieldDef.options || []).map((opt) => (
                                        <SelectItem key={opt} value={opt}>
                                          {opt}
                                        </SelectItem>
                                      ))}
                                    </SelectContent>
                                  </Select>
                                ) : (
                                  <Input
                                    type={
                                      fieldDef.type === 'password'
                                        ? 'password'
                                        : fieldDef.type === 'number'
                                        ? 'number'
                                        : 'text'
                                    }
                                    // Without ``new-password`` Chrome
                                    // offers the admin's *own* login
                                    // password as autofill for the
                                    // SMTP/webhook secret fields and
                                    // may save admin-entered secrets
                                    // into the browser's password
                                    // manager.
                                    autoComplete={fieldDef.type === 'password' ? 'new-password' : 'off'}
                                    placeholder={fieldDef.placeholder || ''}
                                    value={String(field.value ?? '')}
                                    onChange={(e) =>
                                      field.onChange(
                                        fieldDef.type === 'number'
                                          ? e.target.value === ''
                                            ? ''
                                            : Number(e.target.value)
                                          : e.target.value,
                                      )
                                    }
                                    onBlur={field.onBlur}
                                    name={field.name}
                                    ref={field.ref}
                                  />
                                )}
                              </FormControl>
                              <FormMessage />
                            </FormItem>
                          )}
                        />
                      ))}
                    </div>
                  </div>
                )}

                <Separator />

                {/* Behavior */}
                <div className="space-y-4">
                  <p className="text-sm font-medium">{t('NotificationProvidersPage.form.behavior')}</p>
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
                    <FormField
                      control={form.control}
                      name="is_enabled"
                      render={({ field }) => (
                        <FormItem className="flex items-center gap-2 space-y-0">
                          <FormControl>
                            <Switch
                              checked={field.value}
                              onCheckedChange={field.onChange}
                            />
                          </FormControl>
                          <FormLabel className="text-sm !mt-0">{t('NotificationProvidersPage.form.enabled')}</FormLabel>
                        </FormItem>
                      )}
                    />
                    <FormField
                      control={form.control}
                      name="is_default"
                      render={({ field }) => (
                        <FormItem className="flex items-center gap-2 space-y-0">
                          <FormControl>
                            <Switch
                              checked={field.value}
                              onCheckedChange={field.onChange}
                            />
                          </FormControl>
                          <FormLabel className="text-sm !mt-0">{t('NotificationProvidersPage.form.default')}</FormLabel>
                        </FormItem>
                      )}
                    />
                    <FormField
                      control={form.control}
                      name="rate_limit_per_hour"
                      render={({ field }) => (
                        <FormItem className="space-y-1">
                          <FormLabel className="text-xs text-muted-foreground">
                            {t('NotificationProvidersPage.form.ratePerHour')}
                          </FormLabel>
                          <FormControl>
                            <IntegerInput
                              min={0}
                              max={MAX_PER_HOUR}
                              className="h-8"
                              value={field.value}
                              onValueChange={field.onChange}
                              onBlur={field.onBlur}
                              name={field.name}
                              ref={field.ref}
                            />
                          </FormControl>
                          <FormMessage />
                        </FormItem>
                      )}
                    />
                    <FormField
                      control={form.control}
                      name="rate_limit_per_day"
                      render={({ field }) => (
                        <FormItem className="space-y-1">
                          <FormLabel className="text-xs text-muted-foreground">
                            {t('NotificationProvidersPage.form.ratePerDay')}
                          </FormLabel>
                          <FormControl>
                            <IntegerInput
                              min={0}
                              max={MAX_PER_DAY}
                              className="h-8"
                              value={field.value}
                              onValueChange={field.onChange}
                              onBlur={field.onBlur}
                              name={field.name}
                              ref={field.ref}
                            />
                          </FormControl>
                          <FormMessage />
                        </FormItem>
                      )}
                    />
                  </div>
                  <p className="text-xs text-muted-foreground">{t('NotificationProvidersPage.form.rateHint')}</p>
                  {alsoEnabled.length > 0 && (
                    <p role="note" className="rounded-md border border-info/30 bg-info/5 p-3 text-xs">
                      {t('providerSendRole.alsoEnabled', {
                        channel: channelLabel(channel, t),
                        names: alsoEnabled.map((p) => p.name).join(', '),
                      })}{' '}
                      {t('providerSendRole.rule')}
                    </p>
                  )}
                </div>

                {/* Surface a non-blocking spinner when parent mutation is in
                    flight. FormDialog manages its own submit-button spinner
                    via form.formState.isSubmitting, but the parent's
                    mutate-and-forget pattern means we hint at activity here. */}
                {isSubmitting && (
                  <div className="flex items-center gap-2 text-xs text-muted-foreground">
                    <Loader2 className="h-3 w-3 animate-spin" />
                    {t('NotificationProvidersPage.form.saving')}
                  </div>
                )}
              </div>
            )}
          </>
        );
      }}
    </FormDialog>
  );
}

// ── Providers Tab ────────────────────────────────────────────────

function ProvidersTab() {
  const { t } = useTranslation('enterprise');
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const confirm = useConfirm();

  // Centralized error helper, the 6 mutations below previously had no
  // ``onError`` at all, so 403/404/422 from the backend hit a closed
  // dialog and silent failure. This surfaces a destructive toast with
  // the server detail when available.
  const errToast = (title: string) => (err: unknown) => {
    const detail = getApiErrorMessage(err, t('NotificationProvidersPage.toast.unknownError'));
    toast({ variant: 'destructive', title, description: String(detail) });
  };
  const { data: providers = [], isLoading, isError: providersFailed, refetch: refetchProviders } = useProviders();
  const { data: providerTypes = [] } = useProviderTypes();
  const mayManage = useMayManage();

  // UI state
  const [search, setSearch] = useState('');
  const [channelFilter, setChannelFilter] = useRememberedState<string>('channelFilter', 'all');
  const [statusFilter, setStatusFilter] = useRememberedState<'all' | 'enabled' | 'disabled' | 'error'>('statusFilter', 'all');
  const [sortField, setSortField] = useRememberedState<'name' | 'channel' | 'created_at'>('sortField', 'channel');
  const [sortDir, setSortDir] = useRememberedState<'asc' | 'desc'>('sortDir', 'asc');
  const [formOpen, setFormOpen] = useState(false);
  const [editingProvider, setEditingProvider] = useState<NotificationProvider | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<NotificationProvider | null>(null);
  const [verifyingId, setVerifyingId] = useState<string | null>(null);
  const [selectedProviders, setSelectedProviders] = useState<NotificationProvider[]>([]);

  // Mutations
  const invalidate = () => queryClient.invalidateQueries({ queryKey: ['notification-providers'] });

  const createMut = useMutation({
    mutationFn: (data: Parameters<typeof notificationApi.createProvider>[0]) =>
      notificationApi.createProvider(data),
    onSuccess: () => { invalidate(); setFormOpen(false); },
    onError: errToast(t('NotificationProvidersPage.toast.createFailed')),
  });

  const updateMut = useMutation({
    mutationFn: ({ id, data }: { id: string; data: Parameters<typeof notificationApi.updateProvider>[1] }) =>
      notificationApi.updateProvider(id, data),
    onSuccess: () => { invalidate(); setFormOpen(false); setEditingProvider(null); },
    onError: errToast(t('NotificationProvidersPage.toast.updateFailed')),
  });

  const bulkRun = useBulkRun();
  const deleteMut = useMutation({
    mutationFn: (id: string) => notificationApi.deleteProvider(id),
    onSuccess: () => { invalidate(); setDeleteTarget(null); },
    onError: errToast(t('NotificationProvidersPage.toast.deleteFailed')),
  });

  const toggleMut = useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) =>
      notificationApi.updateProvider(id, { is_enabled: enabled }),
    onSuccess: invalidate,
    onError: errToast(t('NotificationProvidersPage.toast.toggleFailed')),
  });

  const verifyMut = useMutation({
    mutationFn: (id: string) => notificationApi.verifyProvider(id),
    // A check that failed is answered with 200 and ``success: false``: it is a failure and says why.
    onSuccess: (res, id) => {
      invalidate();
      setVerifyingId(null);
      const name = providers.find((p) => p.id === id)?.name ?? '';
      if (res.data?.success) {
        toast({ title: t('AlertRulesPage.toast.providerVerifiedTitle'), description: name || undefined });
      } else {
        toast({ variant: 'destructive', title: t('NotificationProvidersPage.toast.verifyFailed'), description: [name, res.data?.message].filter(Boolean).join(': ') || undefined });
      }
    },
    onError: (err) => {
      invalidate();
      setVerifyingId(null);
      errToast(t('NotificationProvidersPage.toast.verifyFailed'))(err);
    },
  });

  const setDefaultMut = useMutation({
    mutationFn: (id: string) => notificationApi.updateProvider(id, { is_default: true }),
    onSuccess: invalidate,
    onError: errToast(t('NotificationProvidersPage.toast.setDefaultFailed')),
  });

  // Row 50: providers with no organization at the upgrade wait for an owner
  // check. Only a super administrator may confirm one; the server also
  // requires an unscoped session and answers 403 otherwise (shown as a toast).
  const isSuperAdmin = useAuthStore((s) => s.user?.role === 'super_admin' && s.user?.is_superuser === true);
  const ownerCheckProviders = useMemo(() => providers.filter((p) => p.owner_check_pending === true), [providers]);
  const confirmOwnerMut = useMutation({
    mutationFn: (id: string) => notificationApi.confirmProviderOwner(id),
    onSuccess: invalidate,
    onError: errToast(t('NotificationProvidersPage.ownerCheck.confirmFailed')),
  });

  // Filtering + sorting
  const filteredProviders = useMemo(() => {
    let list = [...providers];

    if (search) {
      const q = search.toLowerCase();
      list = list.filter((p) =>
        [p.name, p.provider_type, providerTypeLabel(p.provider_type, providerTypes, t), p.channel, channelLabel(p.channel, t)]
          .some((text) => text.toLowerCase().includes(q)),
      );
    }
    if (channelFilter !== 'all') list = list.filter((p) => p.channel === channelFilter);
    if (statusFilter === 'enabled') list = list.filter((p) => p.is_enabled);
    if (statusFilter === 'disabled') list = list.filter((p) => !p.is_enabled);
    if (statusFilter === 'error') list = list.filter((p) => p.last_error && p.is_enabled);

    list.sort((a, b) => {
      const fieldA = a[sortField] || '';
      const fieldB = b[sortField] || '';
      const cmp = String(fieldA).localeCompare(String(fieldB));
      return sortDir === 'asc' ? cmp : -cmp;
    });

    return list;
  }, [providers, providerTypes, search, channelFilter, statusFilter, sortField, sortDir, t]);

  // Only one provider of a channel sends, so they are listed channel by channel.
  const ordered = knowsSendOrder(providers);
  const groups = useMemo(() => {
    if (!ordered) return [{ channel: null, rows: filteredProviders }];
    const byChannel = new Map<string, NotificationProvider[]>();
    for (const p of filteredProviders) byChannel.set(p.channel, [...(byChannel.get(p.channel) ?? []), p]);
    const sign = sortField === 'channel' && sortDir === 'desc' ? -1 : 1;
    return [...byChannel.entries()]
      .sort(([a], [b]) => sign * channelLabel(a, t).localeCompare(channelLabel(b, t)))
      .map(([channel, rows]) => ({ channel, rows: sortField === 'channel' ? [...rows].sort(bySendOrder) : rows }));
  }, [ordered, filteredProviders, sortField, sortDir, t]);

  const allChannels = useMemo(() => Array.from(new Set(providerTypes.map((t) => t.channel))), [providerTypes]);

  // Fast membership lookup for the row + header checkboxes.
  const selectedIds = useMemo(() => new Set(selectedProviders.map((p) => p.id)), [selectedProviders]);
  const toggleRowSelection = (provider: NotificationProvider, checked: boolean) => {
    setSelectedProviders((prev) =>
      checked ? [...prev.filter((p) => p.id !== provider.id), provider] : prev.filter((p) => p.id !== provider.id),
    );
  };

  const handleFormSubmit = (data: {
    name: string;
    provider_type: string;
    config: Record<string, unknown>;
    is_enabled: boolean;
    is_default: boolean;
    rate_limit_per_hour: number;
    rate_limit_per_day: number;
  }) => {
    if (editingProvider) {
      updateMut.mutate({
        id: editingProvider.id,
        data: {
          name: data.name,
          config: data.config,
          is_enabled: data.is_enabled,
          is_default: data.is_default,
          rate_limit_per_hour: data.rate_limit_per_hour,
          rate_limit_per_day: data.rate_limit_per_day,
        },
      });
    } else {
      createMut.mutate(data);
    }
  };

  const handleSort = (field: typeof sortField) => {
    if (sortField === field) setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    else { setSortField(field); setSortDir('asc'); }
  };

  const openEdit = (p: NotificationProvider) => { setEditingProvider(p); setFormOpen(true); };
  const openCreate = () => { setEditingProvider(null); setFormOpen(true); };

  // Quick verify for a single provider
  const handleVerify = (id: string) => { setVerifyingId(id); verifyMut.mutate(id); };

  // Navigate to test tab with provider pre-selected
  const navigate = useNavigate();
  const handleTest = (p: NotificationProvider) => {
    navigate(`/notification-providers/testing?provider=${p.id}`);
  };

  if (isLoading) {
    return (
      <div className="space-y-4">
        <Skeleton className="h-24 w-full" />
        <Skeleton className="h-64 w-full" />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Channel Dashboard */}
      {!(providersFailed && providers.length === 0) && <ChannelDashboard providers={providers} types={providerTypes} />}

      {ownerCheckProviders.length > 0 && (
        <section
          aria-labelledby="owner-check-title"
          className="space-y-3 rounded-lg border border-warning/30 bg-warning/5 p-4"
        >
          <div className="flex items-start gap-2">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-warning" aria-hidden="true" />
            <div className="space-y-1">
              <h2 id="owner-check-title" className="text-sm font-medium">
                {t('NotificationProvidersPage.ownerCheck.title', { count: ownerCheckProviders.length })}
              </h2>
              <p className="text-xs text-muted-foreground">{t('NotificationProvidersPage.ownerCheck.description')}</p>
              {!isSuperAdmin && (
                <p className="text-xs text-muted-foreground">{t('NotificationProvidersPage.ownerCheck.superAdminOnly')}</p>
              )}
            </div>
          </div>
          <ul className="space-y-2">
            {ownerCheckProviders.map((p) => (
              <li key={p.id} className="flex flex-wrap items-center justify-between gap-2 rounded-md border bg-background p-2">
                <span className="min-w-0 truncate text-sm" title={p.name}>{p.name}</span>
                <div className="flex gap-2">
                  {isSuperAdmin && (
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={confirmOwnerMut.isPending}
                      aria-label={t('NotificationProvidersPage.ownerCheck.confirmNamed', { name: p.name })}
                      onClick={() => confirmOwnerMut.mutate(p.id)}
                    >
                      {confirmOwnerMut.isPending && confirmOwnerMut.variables === p.id
                        ? <Loader2 className="mr-2 h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                        : <ShieldCheck className="mr-2 h-3.5 w-3.5" aria-hidden="true" />}
                      {t('NotificationProvidersPage.ownerCheck.confirm')}
                    </Button>
                  )}
                  <Button
                    size="sm"
                    variant="outline"
                    className="text-destructive"
                    aria-label={t('NotificationProvidersPage.ownerCheck.removeNamed', { name: p.name })}
                    onClick={() => setDeleteTarget(p)}
                  >
                    <Trash2 className="mr-2 h-3.5 w-3.5" aria-hidden="true" />
                    {t('NotificationProvidersPage.ownerCheck.remove')}
                  </Button>
                </div>
              </li>
            ))}
          </ul>
        </section>
      )}

      {/* Toolbar */}
      <PageToolbar>
        <SearchBar
          value={search}
          resultCount={filteredProviders.length}
          onChange={setSearch}
          placeholder={t('NotificationProvidersPage.toolbar.searchPlaceholder')}
          className="w-full sm:w-auto"
        />
        <Select value={channelFilter} onValueChange={setChannelFilter}>
          <SelectTrigger aria-label={t('common:filterLabels.channel')} className="w-full sm:w-auto sm:min-w-[200px] sm:max-w-[280px]">
            <Filter className="mr-2 h-3.5 w-3.5 text-muted-foreground" />
            <SelectValue placeholder={t('NotificationProvidersPage.toolbar.channel')} />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{t('NotificationProvidersPage.toolbar.allChannels')}</SelectItem>
            {allChannels.map((ch) => (
              <SelectItem key={ch} value={ch}>{channelLabel(ch, t)}</SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Select value={statusFilter} onValueChange={(v: typeof statusFilter) => setStatusFilter(v)}>
          <SelectTrigger aria-label={t('common:filterLabels.status')} className="w-full sm:w-auto sm:min-w-[200px] sm:max-w-[280px]">
            <SelectValue placeholder={t('NotificationProvidersPage.toolbar.status')} />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{t('NotificationProvidersPage.toolbar.allStatus')}</SelectItem>
            <SelectItem value="enabled">{t('NotificationProvidersPage.toolbar.statusEnabled')}</SelectItem>
            <SelectItem value="disabled">{t('NotificationProvidersPage.toolbar.statusDisabled')}</SelectItem>
            <SelectItem value="error">{t('NotificationProvidersPage.toolbar.statusError')}</SelectItem>
          </SelectContent>
        </Select>
        {(search !== '' || channelFilter !== 'all' || statusFilter !== 'all') && (
          <Button variant="ghost" size="sm" onClick={() => { setSearch(''); setChannelFilter('all'); setStatusFilter('all'); }}>
            {t('NotificationProvidersPage.toolbar.clearFilters')}
          </Button>
        )}
        <Badge variant="secondary" className="text-xs tabular-nums h-6">
          {t('NotificationProvidersPage.toolbar.countOf', { shown: filteredProviders.length, total: providers.length })}
        </Badge>
        <Button variant="outline" size="sm" onClick={() => queryClient.invalidateQueries({ queryKey: ['notification-providers'] })}>
          <RefreshCw className="mr-2 h-3.5 w-3.5" /> {t('NotificationProvidersPage.toolbar.refresh')}
        </Button>
        <Button size="sm" disabled={!mayManage} onClick={openCreate}>
          <Plus className="mr-2 h-4 w-4" /> {t('NotificationProvidersPage.toolbar.addProvider')}
        </Button>
      </PageToolbar>

      {ordered && (
        <p className="text-sm text-muted-foreground">
          {t('providerSendRole.rule')} {t('providerSendRole.sharedChannels')}
        </p>
      )}

      {/* Provider table */}
      {providers.length === 0 && providersFailed ? (
        <ErrorState onRetry={() => void refetchProviders()} variant="card" />
      ) : filteredProviders.length === 0 ? (
        <Card>
          <CardContent noOffset className="py-4">
            <EmptyState
              icon={Bell}
              title={t('NotificationProvidersPage.empty.title')}
              description={
                providers.length > 0
                  ? t('NotificationProvidersPage.empty.filtered')
                  : t('NotificationProvidersPage.empty.none')
              }
              action={providers.length === 0 ? { label: t('NotificationProvidersPage.empty.addFirst'), onClick: openCreate, icon: Plus } : undefined}
            />
          </CardContent>
        </Card>
      ) : (
        <Card className="overflow-hidden">
          <TableScroller>
            <table className="ui-table w-full text-sm">
              <thead>
                <tr className="border-b bg-muted/30">
                  <th className="px-4 py-3 w-10">
                    <Checkbox
                      checked={
                        filteredProviders.length > 0 &&
                        filteredProviders.every((p) => selectedIds.has(p.id))
                      }
                      onCheckedChange={(v) => {
                        if (v) setSelectedProviders([...filteredProviders]);
                        else setSelectedProviders([]);
                      }}
                      aria-label={t('common:DataTable.selectAllRows')}
                    />
                  </th>
                  <th className="text-left px-4 py-3 font-medium text-muted-foreground" aria-sort={sortField === 'name' ? (sortDir === 'asc' ? 'ascending' : 'descending') : 'none'}>
                    <button type="button" onClick={() => handleSort('name')} className="flex items-center gap-1 hover:text-foreground transition-colors">
                      {t('NotificationProvidersPage.table.provider')} <SortIcon active={sortField === 'name'} dir={sortDir} />
                    </button>
                  </th>
                  <th className="text-left px-4 py-3 font-medium text-muted-foreground" aria-sort={sortField === 'channel' ? (sortDir === 'asc' ? 'ascending' : 'descending') : 'none'}>
                    <button type="button" onClick={() => handleSort('channel')} className="flex items-center gap-1 hover:text-foreground transition-colors">
                      {t('NotificationProvidersPage.table.channel')} <SortIcon active={sortField === 'channel'} dir={sortDir} />
                    </button>
                  </th>
                  <th className="text-left px-4 py-3 font-medium text-muted-foreground">{t('NotificationProvidersPage.table.status')}</th>
                  <th className="text-left px-4 py-3 font-medium text-muted-foreground">{t('NotificationProvidersPage.table.lastVerified')}</th>
                  <th className="text-left px-4 py-3 font-medium text-muted-foreground">{t('NotificationProvidersPage.table.rateLimits')}</th>
                  <th className="text-left px-4 py-3 font-medium text-muted-foreground" aria-sort={sortField === 'created_at' ? (sortDir === 'asc' ? 'ascending' : 'descending') : 'none'}>
                    <button type="button" onClick={() => handleSort('created_at')} className="flex items-center gap-1 hover:text-foreground transition-colors">
                      {t('NotificationProvidersPage.table.created')} <SortIcon active={sortField === 'created_at'} dir={sortDir} />
                    </button>
                  </th>
                  <th className="text-left px-4 py-3 font-medium text-muted-foreground w-20">{t('NotificationProvidersPage.table.enabled')}</th>
                  <th className="px-4 py-3 w-12" aria-label={t('common:actions')} />
                </tr>
              </thead>
              {groups.map(({ channel, rows }, index) => (
              <tbody key={channel ?? 'all'}>
                {channel !== null && (
                  <tr className={cn('border-b bg-muted/20', index > 0 && 'border-t')}>
                    <th colSpan={9} scope="rowgroup" className="px-4 py-2 text-left text-xs font-medium">
                      {channelLabel(channel, t)}
                      <OneSends channel={channel} providers={providers} />
                    </th>
                  </tr>
                )}
                <AnimatePresence mode="popLayout">
                  {rows.map((p) => (
                    <ProviderRow
                      key={p.id}
                      provider={p}
                      channelProviders={providers.filter((other) => other.channel === p.channel)}
                      types={providerTypes}
                      selected={selectedIds.has(p.id)}
                      onSelectChange={(checked) => toggleRowSelection(p, checked)}
                      onEdit={() => openEdit(p)}
                      onDelete={() => setDeleteTarget(p)}
                      onToggle={(v) => toggleMut.mutate({ id: p.id, enabled: v })}
                      onVerify={() => handleVerify(p.id)}
                      onTest={() => handleTest(p)}
                      onSetDefault={() => setDefaultMut.mutate(p.id)}
                      isVerifying={verifyingId === p.id}
                    />
                  ))}
                </AnimatePresence>
              </tbody>
              ))}
            </table>
          </TableScroller>
        </Card>
      )}

      {/* Bulk Actions */}
      <BulkActionsBar
        selectedCount={selectedProviders.length}
        onClear={() => setSelectedProviders([])}
        actions={[
          {
            // ``Verify`` is the no-recipient connectivity check
            // (``POST /providers/{id}/verify``); ``Test`` would be the
            // send-a-real-message path (``POST /providers/{id}/test``) and
            // requires a recipient. The bulk action below is connectivity
            // only, relabeling so the UI matches what we actually call.
            label: t('NotificationProvidersPage.bulk.verify'),
            icon: Send,
            disabled: !selectedProviders.some((p) => p.is_enabled),
            onClick: () => {
              const checked = selectedProviders.filter((p) => p.is_enabled);
              void bulkRun(checked, (p) => p.name, async (p) => {
                const { data } = await notificationApi.verifyProvider(p.id);
                if (!data.success) throw new Error(data.message || t('NotificationProvidersPage.toast.verifyFailed'));
              }, invalidate, { title: t('NotificationProvidersPage.status.verified'), description: checked.map((p) => p.name).join(', ') });
              setSelectedProviders([]);
            },
          },
          {
            label: t('NotificationProvidersPage.bulk.disable'),
            icon: Power,
            disabled: !selectedProviders.some((p) => p.is_enabled),
            onClick: () => {
              void bulkRun(selectedProviders.filter((p) => p.is_enabled), (p) => p.name, (p) => notificationApi.updateProvider(p.id, { is_enabled: false }), invalidate);
              setSelectedProviders([]);
            },
          },
          {
            label: t('NotificationProvidersPage.bulk.delete'),
            icon: Trash2,
            variant: 'destructive',
            onClick: async () => {
              const ok = await confirm({
                title: t('NotificationProvidersPage.bulk.confirmDelete', { count: selectedProviders.length }),
                description: t('NotificationProvidersPage.bulk.confirmDeleteDescription'),
                count: selectedProviders.length,
                items: selectedProviders.map((p) => p.name),
                confirmLabel: t('NotificationProvidersPage.bulk.confirmDeleteAction'),
                destructive: true,
              });
              if (ok) {
                void bulkRun(selectedProviders, (p) => p.name, (p) => notificationApi.deleteProvider(p.id), invalidate);
                setSelectedProviders([]);
              }
            },
          },
        ]}
      />

      {/* Form dialog */}
      <ProviderFormDialog
        open={formOpen}
        onOpenChange={(v) => { setFormOpen(v); if (!v) setEditingProvider(null); }}
        providers={providers}
        providerTypes={providerTypes}
        existingProvider={editingProvider}
        onSubmit={handleFormSubmit}
        isSubmitting={createMut.isPending || updateMut.isPending}
      />

      {/* Delete confirmation */}
      <Dialog open={!!deleteTarget} onOpenChange={(v) => !v && setDeleteTarget(null)}>
        <DialogContent className="max-w-sm">
          <DialogHeader>
            <DialogTitle>{t('NotificationProvidersPage.deleteDialog.title')}</DialogTitle>
            <DialogDescription>
              {t('NotificationProvidersPage.deleteDialog.confirm', { name: deleteTarget?.name ?? '' })}{' '}
              {t('NotificationProvidersPage.deleteDialog.warning')}
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button variant="outline" onClick={() => setDeleteTarget(null)}>{t('NotificationProvidersPage.common.cancel')}</Button>
            <Button
              variant="destructive"
              onClick={() => deleteTarget && deleteMut.mutate(deleteTarget.id)}
              disabled={deleteMut.isPending}
            >
              {deleteMut.isPending ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <Trash2 className="mr-2 h-4 w-4" />}
              {t('NotificationProvidersPage.common.delete')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

// ═══════════════════════════════════════════════════════════════════
// Tab 2 · Testing Console
// ═══════════════════════════════════════════════════════════════════

function TestingTab() {
  const { t } = useTranslation('enterprise');
  const queryClient = useQueryClient();
  // The server keeps what a test found on the provider.
  const tested = () => void queryClient.invalidateQueries({ queryKey: ['notification-providers'] });
  const { data: providers = [] } = useProviders();

  const [selectedProviderId, setSelectedProviderId] = useState<string>('');
  const [recipient, setRecipient] = useState('');
  const [testLog, setTestLog] = useState<TestLogEntry[]>([]);
  const [isTesting, setIsTesting] = useState(false);
  const [bulkChannel, setBulkChannel] = useState<string>('');
  const [isBulkTesting, setIsBulkTesting] = useState(false);

  // Read provider from URL search params (when navigating from providers tab)
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const pid = params.get('provider');
    if (pid && providers.some((p) => p.id === pid)) {
      setSelectedProviderId(pid);
    }
  }, [providers]);

  const selectedProvider = providers.find((p) => p.id === selectedProviderId);
  const enabledProviders = useMemo(() => providers.filter((p) => p.is_enabled), [providers]);
  const allChannels = useMemo(() => Array.from(new Set(providers.map((p) => p.channel))), [providers]);

  const recipientPlaceholder = useMemo(() => {
    if (!selectedProvider) return t('NotificationProvidersPage.testing.selectProviderFirst');
    const ch = selectedProvider.channel;
    if (ch === 'email') return 'admin@example.com';
    if (ch === 'sms' || ch === 'whatsapp') return '+15551234567';
    if (ch === 'slack') return '#general';
    return 'https://hooks.example.com/hook';
  }, [selectedProvider, t]);

  const addLogEntry = (entry: Omit<TestLogEntry, 'id' | 'timestamp'>) => {
    setTestLog((prev) => [{
      ...entry,
      id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
      timestamp: new Date(),
    }, ...prev]);
  };

  const runTest = async () => {
    if (!selectedProvider || !recipient) return;
    setIsTesting(true);
    const start = performance.now();
    try {
      const resp = await notificationApi.testProvider(selectedProvider.id, recipient);
      const data = resp.data;
      addLogEntry({
        providerId: selectedProvider.id,
        providerName: selectedProvider.name,
        channel: selectedProvider.channel,
        recipient,
        success: data.success,
        message: data.message,
        details: data.details || undefined,
        durationMs: Math.round(performance.now() - start),
      });
    } catch (err: unknown) {
      addLogEntry({
        providerId: selectedProvider.id,
        providerName: selectedProvider.name,
        channel: selectedProvider.channel,
        recipient,
        success: false,
        message: getApiErrorMessage(err, t('NotificationProvidersPage.testing.testFailed')),
        details: undefined,
        durationMs: Math.round(performance.now() - start),
      });
    } finally {
      setIsTesting(false);
      tested();
    }
  };

  const runBulkTest = async () => {
    if (!bulkChannel || !recipient) return;
    setIsBulkTesting(true);
    const channelProviders = enabledProviders.filter((p) => p.channel === bulkChannel);
    for (const p of channelProviders) {
      const start = performance.now();
      try {
        const resp = await notificationApi.testProvider(p.id, recipient);
        const data = resp.data;
        addLogEntry({
          providerId: p.id,
          providerName: p.name,
          channel: p.channel,
          recipient,
          success: data.success,
          message: data.message,
          details: data.details || undefined,
          durationMs: Math.round(performance.now() - start),
        });
      } catch (err: unknown) {
        addLogEntry({
          providerId: p.id,
          providerName: p.name,
          channel: p.channel,
          recipient,
          success: false,
          message: getApiErrorMessage(err, t('NotificationProvidersPage.testing.testFailed')),
          details: undefined,
          durationMs: Math.round(performance.now() - start),
        });
      }
    }
    setIsBulkTesting(false);
    tested();
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
      {/* Left · Test Form */}
      <div className="lg:col-span-1 space-y-6">
        {/* Single Test */}
        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="text-base flex items-center gap-2">
              <Send className="h-4 w-4" /> {t('NotificationProvidersPage.testing.singleTitle')}
            </CardTitle>
            <CardDescription>{t('NotificationProvidersPage.testing.singleDesc')}</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="space-y-2">
              <Label className="text-xs">{t('NotificationProvidersPage.testing.providerLabel')}</Label>
              <Select value={selectedProviderId} onValueChange={setSelectedProviderId}>
                <SelectTrigger aria-label={t('NotificationProvidersPage.testing.providerLabel')}>
                  <SelectValue placeholder={t('NotificationProvidersPage.testing.selectProvider')} />
                </SelectTrigger>
                <SelectContent>
                  {/* A provider that is switched off can be tested too, from its row. */}
                  {providers.filter((p) => p.is_enabled || p.id === selectedProviderId).map((p) => {
                    const c = channelColor(p.channel);
                    return (
                      <SelectItem key={p.id} value={p.id}>
                        <span className="flex items-center gap-2">
                          <ChannelIcon channel={p.channel} className={cn('h-3.5 w-3.5', c.text)} />
                          {p.name}
                          <span className="text-muted-foreground text-xs">({channelLabel(p.channel, t)})</span>
                        </span>
                      </SelectItem>
                    );
                  })}
                </SelectContent>
              </Select>
            </div>

            <div className="space-y-2">
              <Label className="text-xs">{t('NotificationProvidersPage.testing.recipientLabel')}</Label>
              <Input aria-label={t('NotificationProvidersPage.testing.recipientLabel')}
                value={recipient}
                onChange={(e) => setRecipient(e.target.value)}
                placeholder={recipientPlaceholder}
                disabled={!selectedProvider}
              />
            </div>

            <Button
              onClick={runTest}
              disabled={!selectedProvider || !recipient || isTesting}
              className="w-full"
            >
              {isTesting ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <Play className="mr-2 h-4 w-4" />}
              {t('NotificationProvidersPage.testing.sendTest')}
            </Button>
          </CardContent>
        </Card>

        {/* Bulk Test */}
        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="text-base flex items-center gap-2">
              <Zap className="h-4 w-4" /> {t('NotificationProvidersPage.testing.bulkTitle')}
            </CardTitle>
            <CardDescription>{t('NotificationProvidersPage.testing.bulkDesc')}</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="space-y-2">
              <Label className="text-xs">{t('NotificationProvidersPage.testing.channelLabel')}</Label>
              <Select value={bulkChannel} onValueChange={setBulkChannel}>
                <SelectTrigger aria-label={t('NotificationProvidersPage.testing.channelLabel')}>
                  <SelectValue placeholder={t('NotificationProvidersPage.testing.selectChannel')} />
                </SelectTrigger>
                <SelectContent>
                  {allChannels.map((ch) => (
                    <SelectItem key={ch} value={ch}>
                      <span className="flex items-center gap-2">
                        <ChannelIcon channel={ch} className="h-3.5 w-3.5" />
                        {t('NotificationProvidersPage.testing.channelOption', { channel: channelLabel(ch, t), count: enabledProviders.filter((p) => p.channel === ch).length })}
                      </span>
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>

            <div className="space-y-2">
              <Label className="text-xs">{t('NotificationProvidersPage.testing.recipientLabel')}</Label>
              <Input aria-label={t('NotificationProvidersPage.testing.recipientLabel')}
                value={recipient}
                onChange={(e) => setRecipient(e.target.value)}
                placeholder={t('NotificationProvidersPage.testing.recipientAllPlaceholder')}
                disabled={!bulkChannel}
              />
            </div>

            <Button
              onClick={runBulkTest}
              disabled={!bulkChannel || !recipient || isBulkTesting}
              variant="secondary"
              className="w-full"
            >
              {isBulkTesting ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <Zap className="mr-2 h-4 w-4" />}
              {bulkChannel
                ? t('NotificationProvidersPage.testing.testAllChannel', { channel: channelLabel(bulkChannel, t) })
                : t('NotificationProvidersPage.testing.testAll')}
            </Button>
          </CardContent>
        </Card>
      </div>

      {/* Right · Test Log */}
      <div className="lg:col-span-2">
        <Card className="h-full">
          <CardHeader className="pb-3 flex flex-row items-center justify-between">
            <div>
              <CardTitle className="text-base flex items-center gap-2">
                <Bug className="h-4 w-4" /> {t('NotificationProvidersPage.testing.resultsTitle')}
              </CardTitle>
              <CardDescription>{t('NotificationProvidersPage.testing.resultsDesc')}</CardDescription>
            </div>
            {testLog.length > 0 && (
              <Button variant="ghost" size="sm" onClick={() => setTestLog([])}>
                {t('NotificationProvidersPage.testing.clearLog')}
              </Button>
            )}
          </CardHeader>
          <CardContent>
            {testLog.length === 0 ? (
              <div className="flex flex-col items-center justify-center py-16 text-center">
                <div className="flex h-12 w-12 items-center justify-center rounded-full bg-muted mb-3">
                  <Bug className="h-6 w-6 text-muted-foreground" />
                </div>
                <p className="text-sm text-muted-foreground">{t('NotificationProvidersPage.testing.emptyResults')}</p>
              </div>
            ) : (
              <div className="space-y-3 max-h-[600px] overflow-y-auto pr-1">
                <AnimatePresence initial={false}>
                  {testLog.map((entry) => (
                    <TestLogCard key={entry.id} entry={entry} />
                  ))}
                </AnimatePresence>
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

function TestLogCard({ entry }: { entry: TestLogEntry }) {
  const { t } = useTranslation('enterprise');
  const [expanded, setExpanded] = useState(false);
  const c = channelColor(entry.channel);

  return (
    <motion.div
      initial={{ opacity: 0, y: -10 }}
      animate={{ opacity: 1, y: 0 }}
      exit={{ opacity: 0, height: 0 }}
      transition={{ duration: 0.2 }}
    >
      <div className={cn(
        'rounded-lg border p-3 space-y-2',
        entry.success
          ? 'border-success/30 bg-success/5'
          : 'border-destructive/30 bg-destructive/5',
      )}>
        {/* Header */}
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2 min-w-0">
            {entry.success ? (
              <CheckCircle className="h-4 w-4 text-success shrink-0" />
            ) : (
              <XCircle className="h-4 w-4 text-destructive shrink-0" />
            )}
            <span title={entry.providerName} className="text-sm font-medium truncate">{entry.providerName}</span>
            <Badge className={cn('text-[10px] shrink-0', c.badge)} variant="outline">
              {channelLabel(entry.channel, t)}
            </Badge>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <span className="text-xs text-muted-foreground tabular-nums">{formatElapsedMs(entry.durationMs)}</span>
            <span className="text-xs text-muted-foreground">
              {format(entry.timestamp, 'HH:mm:ss')}
            </span>
          </div>
        </div>

        {/* Message */}
        <p className="text-xs text-muted-foreground">{entry.message}</p>
        <p className="text-xs text-muted-foreground">{t('NotificationProvidersPage.testing.toLabel')} <code className="font-mono">{entry.recipient}</code></p>

        {/* Expandable details */}
        {entry.details && Object.keys(entry.details).length > 0 && (
          <div>
            <button
              aria-expanded={expanded}
              type="button"
              onClick={() => setExpanded(!expanded)}
              className="text-xs text-primary hover:underline flex items-center gap-1"
            >
              <ChevronDown className={cn('h-3 w-3 transition-transform', expanded && 'rotate-180')} />
              {expanded ? t('NotificationProvidersPage.testing.hideDebug') : t('NotificationProvidersPage.testing.showDebug')}
            </button>
            {expanded && (
              <motion.div
                initial={{ height: 0, opacity: 0 }}
                animate={{ height: 'auto', opacity: 1 }}
                className="mt-2"
              >
                <ObjectView value={entry.details} />
              </motion.div>
            )}
          </div>
        )}
      </div>
    </motion.div>
  );
}

// ═══════════════════════════════════════════════════════════════════
// Tab 3 · Health & Diagnostics
// ═══════════════════════════════════════════════════════════════════

function HealthTab() {
  // Relative times ("5m ago") move on with the clock.
  useMinuteTick();
  const { t } = useTranslation('enterprise');
  const queryClient = useQueryClient();
  const { data: providers = [], isLoading, isError: providersFailed, refetch: refetchProviders } = useProviders();
  const { data: providerTypes = [] } = useProviderTypes();
  const [verifyingAll, setVerifyingAll] = useState(false);
  const [verifyResults, setVerifyResults] = useState<Record<string, { success: boolean; message: string }>>({});
  const [expandedConfigs, setExpandedConfigs] = useState<Set<string>>(new Set());

  const toggleConfig = (id: string) => {
    setExpandedConfigs((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id); else next.add(id);
      return next;
    });
  };

  const verifyAll = async () => {
    setVerifyingAll(true);
    setVerifyResults({});
    for (const p of providers.filter((p) => p.is_enabled)) {
      try {
        const resp = await notificationApi.verifyProvider(p.id);
        setVerifyResults((prev) => ({ ...prev, [p.id]: { success: resp.data.success, message: resp.data.message } }));
      } catch (err: unknown) {
        setVerifyResults((prev) => ({ ...prev, [p.id]: { success: false, message: getApiErrorMessage(err, t('NotificationProvidersPage.health.verifyFailed')) } }));
      }
    }
    setVerifyingAll(false);
    queryClient.invalidateQueries({ queryKey: ['notification-providers'] });
  };

  // Channel readiness
  const channelReadiness = useMemo(() => {
    const allChannels = Array.from(new Set(providerTypes.map((t) => t.channel)));
    return allChannels.map((ch) => {
      const chProviders = providers.filter((p) => p.channel === ch);
      const enabled = chProviders.filter((p) => p.is_enabled);
      const verified = enabled.filter((p) => p.is_verified);
      const hasDefault = enabled.some((p) => p.is_default);
      const hasError = enabled.some((p) => p.last_error);

      let status: 'ready' | 'warning' | 'unverified' | 'error' | 'unconfigured';
      if (enabled.length === 0) status = 'unconfigured';
      else if (verified.length > 0 && hasDefault && !hasError) status = 'ready';
      else if (verified.length > 0) status = 'warning';
      // Nobody has checked it yet: that is not a failure.
      else if (!hasError) status = 'unverified';
      else status = 'error';

      return { channel: ch, status, total: chProviders.length, enabled: enabled.length, verified: verified.length, hasDefault, hasError };
    });
  }, [providers, providerTypes]);

  const enabledProviders = useMemo(() => providers.filter((p) => p.is_enabled), [providers]);

  if (isLoading) {
    return <Skeleton className="h-96 w-full" />;
  }
  // A failed read is not "Not configured" for every channel.
  if (providersFailed && providers.length === 0) {
    return <ErrorState onRetry={() => void refetchProviders()} variant="card" />;
  }

  return (
    <div className="space-y-6">
      {/* Verify All Bar */}
      <Card>
        <CardContent noOffset className="flex items-center justify-between gap-4 py-4">
          <div className="space-y-0.5">
            <h2 className="text-sm font-semibold">{t('NotificationProvidersPage.health.connectivityCheck')}</h2>
            <p className="text-xs text-muted-foreground">
              {t('NotificationProvidersPage.health.connectivityDesc')}
              {enabledProviders.length > 0 && ` ${t('NotificationProvidersPage.health.providersToCheck', { count: enabledProviders.length })}`}
            </p>
          </div>
          <Button onClick={verifyAll} disabled={verifyingAll || enabledProviders.length === 0} size="sm">
            {verifyingAll ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <ShieldCheck className="mr-2 h-4 w-4" />}
            {t('NotificationProvidersPage.health.verifyAll', { count: enabledProviders.length })}
          </Button>
        </CardContent>
      </Card>

      {/* Channel Readiness Matrix */}
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="text-base">{t('NotificationProvidersPage.health.channelReadiness')}</CardTitle>
          <CardDescription>{t('NotificationProvidersPage.health.channelReadinessDesc')}</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
            {channelReadiness.map(({ channel, status, enabled, verified, hasDefault }) => {
              const c = channelColor(channel);
              const statusIcon = status === 'ready'
                ? <CheckCircle className="h-4 w-4 text-success" />
                : status === 'warning' || status === 'unverified'
                ? <AlertTriangle className="h-4 w-4 text-warning" />
                : status === 'error'
                ? <XCircle className="h-4 w-4 text-destructive" />
                : <Power className="h-4 w-4 text-muted-foreground" />;
              const statusLabel = status === 'ready' ? t('NotificationProvidersPage.health.statusReady') : status === 'warning' ? t('NotificationProvidersPage.health.statusPartial') : status === 'unverified' ? t('NotificationProvidersPage.status.unverified') : status === 'error' ? t('NotificationProvidersPage.health.statusFailing') : t('NotificationProvidersPage.health.statusNotConfigured');

              return (
                <div key={channel} className={cn(
                  'flex flex-col items-center gap-2 rounded-lg border p-4 text-center',
                  status === 'ready' && 'border-success/20 bg-success/5',
                  (status === 'warning' || status === 'unverified') && 'border-warning/20 bg-warning/5',
                  status === 'error' && 'border-destructive/20 bg-destructive/5',
                  status === 'unconfigured' && 'border-muted',
                )}>
                  <ChannelIcon channel={channel} className={cn('h-5 w-5', c.text)} />
                  <p className="text-sm font-medium">{channelLabel(channel, t)}</p>
                  <div className="flex items-center gap-1">
                    {statusIcon}
                    <span className="text-xs">{statusLabel}</span>
                  </div>
                  <div className="text-[10px] text-muted-foreground space-y-0.5">
                    <p>{t('NotificationProvidersPage.health.enabledVerified', { enabled, verified })}</p>
                    <p>{hasDefault ? t('NotificationProvidersPage.dashboard.defaultSet') : t('NotificationProvidersPage.dashboard.noDefault')}</p>
                  </div>
                </div>
              );
            })}
          </div>
        </CardContent>
      </Card>

      {/* Per-Provider Health Cards */}
      <div className="space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold">{t('NotificationProvidersPage.health.healthDetails')}</h2>
          <Badge variant="secondary" className="text-xs">{t('NotificationProvidersPage.health.providersCount', { count: providers.length })}</Badge>
        </div>

        {providers.length === 0 ? (
          <Card>
            <CardContent noOffset className="py-12 text-center text-muted-foreground">
              {t('NotificationProvidersPage.health.noProviders')}
            </CardContent>
          </Card>
        ) : (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
            {providers.map((p) => {
              const c = channelColor(p.channel);
              const vr = verifyResults[p.id];
              const configExpanded = expandedConfigs.has(p.id);
              const createdAt = p.created_at && isValid(new Date(p.created_at)) ? formatDateTime(new Date(p.created_at), 'dateTimeShort') : '-';
              const updatedAt = p.updated_at && isValid(new Date(p.updated_at)) ? relativeTime(new Date(p.updated_at), { style: 'long' }) : '-';
              const lastVerifiedAt = p.last_verified_at && isValid(new Date(p.last_verified_at))
                ? formatDateTime(new Date(p.last_verified_at), 'dateTimeShort')
                : t('NotificationProvidersPage.health.neverCapitalized');

              return (
                <Card key={p.id} className={cn('overflow-hidden', !p.is_enabled && 'border-dashed bg-muted/30')}>
                  <CardContent noOffset className="p-4 space-y-3">
                    {/* Header */}
                    <div className="flex items-center justify-between gap-3">
                      <div className="flex items-center gap-3 min-w-0">
                        <div className={cn('flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border', c.bg, c.border)}>
                          <ChannelIcon channel={p.channel} className={cn('h-4 w-4', c.text)} />
                        </div>
                        <div className="min-w-0">
                          <h3 title={p.name} className="text-sm font-medium truncate">{p.name}</h3>
                          <p className="text-xs text-muted-foreground">{providerTypeLabel(p.provider_type, providerTypes, t)}</p>
                        </div>
                      </div>
                      <div className="flex items-center gap-1.5 shrink-0">
                        {p.is_default && <Badge variant="secondary" className="text-[9px]">{t('NotificationProvidersPage.common.default')}</Badge>}
                        {p.is_enabled ? (
                          <Badge variant="outline" className="text-[9px] text-success">{t('NotificationProvidersPage.health.on')}</Badge>
                        ) : (
                          <Badge variant="outline" className="text-[9px] text-muted-foreground">{t('NotificationProvidersPage.health.off')}</Badge>
                        )}
                      </div>
                    </div>

                    {/* Health info grid */}
                    <div className="grid grid-cols-2 gap-x-4 gap-y-1 text-xs">
                      <div className="text-muted-foreground">{t('NotificationProvidersPage.health.verifiedLabel')}</div>
                      <div className="font-medium flex items-center gap-1">
                        {p.is_verified ? (
                          <><CheckCircle className="h-3 w-3 text-success" /> {t('NotificationProvidersPage.common.yes')}</>
                        ) : (
                          <><XCircle className="h-3 w-3 text-warning" /> {t('NotificationProvidersPage.common.no')}</>
                        )}
                      </div>
                      <div className="text-muted-foreground">{t('NotificationProvidersPage.health.lastVerifiedLabel')}</div>
                      <div className="font-medium">{lastVerifiedAt}</div>
                      <div className="text-muted-foreground">{t('NotificationProvidersPage.health.rateLimitsLabel')}</div>
                      <div className="font-medium">{sendLimits(p) || t('NotificationProvidersPage.common.noLimit')}</div>
                      <div className="text-muted-foreground">{t('NotificationProvidersPage.health.createdLabel')}</div>
                      <div className="font-medium">{createdAt}</div>
                      <div className="text-muted-foreground">{t('NotificationProvidersPage.health.updatedLabel')}</div>
                      <div className="font-medium">{updatedAt}</div>
                    </div>

                    {/* Error */}
                    {p.last_error && (
                      <div className="flex items-start gap-2 rounded-md border border-destructive/30 bg-destructive/5 p-2">
                        <XCircle className="h-4 w-4 text-destructive shrink-0 mt-0.5" />
                        <p className="text-xs text-destructive wrap-anywhere">{p.last_error}</p>
                      </div>
                    )}

                    {/* Verify result (from bulk verify) */}
                    {vr && (
                      <div className={cn(
                        'flex items-center gap-2 rounded-md border p-2 text-xs',
                        vr.success
                          ? 'border-success/30 bg-success/5 text-success'
                          : 'border-destructive/30 bg-destructive/5 text-destructive',
                      )}>
                        {vr.success ? <CheckCircle className="h-3.5 w-3.5 shrink-0" /> : <XCircle className="h-3.5 w-3.5 shrink-0" />}
                        {vr.message}
                      </div>
                    )}

                    {/* Config audit (expandable) */}
                    <div>
                      <button
                        type="button"
                        onClick={() => toggleConfig(p.id)}
                        aria-expanded={configExpanded}
                        aria-label={t('NotificationProvidersPage.health.configNamed', {
                          action: configExpanded ? t('NotificationProvidersPage.health.hideConfig') : t('NotificationProvidersPage.health.viewConfig'),
                          name: p.name,
                        })}
                        className="-my-1 flex items-center gap-1 py-2 text-xs text-primary hover:underline"
                      >
                        {configExpanded ? <EyeOff className="h-3 w-3" /> : <Eye className="h-3 w-3" />}
                        {configExpanded ? t('NotificationProvidersPage.health.hideConfig') : t('NotificationProvidersPage.health.viewConfig')}
                      </button>
                      {configExpanded && (
                        <div className="mt-2"><ObjectView value={summaryForDisplay(p.config_summary)} /></div>
                      )}
                    </div>
                  </CardContent>
                </Card>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}

// ═══════════════════════════════════════════════════════════════════
// Main Page Component
// ═══════════════════════════════════════════════════════════════════

/** The column's sort direction (faded up/down when the table is sorted by another column). */
function SortIcon({ active, dir }: { active: boolean; dir: 'asc' | 'desc' }) {
  if (!active) return <ArrowUpDown className="h-3 w-3 opacity-40" aria-hidden="true" />;
  return dir === 'asc' ? <ArrowUp className="h-3 w-3" aria-hidden="true" /> : <ArrowDown className="h-3 w-3" aria-hidden="true" />;
}

export function NotificationProvidersPage() {
  const { t } = useTranslation('enterprise');
  const { tab } = useParams<{ tab?: string }>();
  const navigate = useNavigate();
  const mayManage = useMayManage();
  const { data: providers = [], isLoading: providersLoading, isError: providersError } = useProviders();

  const activeTab: PageTab = PAGE_TABS.includes(tab as PageTab) ? (tab as PageTab) : 'providers';

  const handleTabChange = (value: string) => {
    navigate(`/notification-providers/${value}`, { replace: true });
  };

  // Stats for header
  const stats = useMemo(() => {
    const enabled = providers.filter((p) => p.is_enabled);
    const verified = providers.filter((p) => p.is_verified);
    const errors = providers.filter((p) => p.last_error && p.is_enabled);
    return [
      { title: t('NotificationProvidersPage.stats.total'), value: providers.length, icon: Zap },
      { title: t('NotificationProvidersPage.stats.enabled'), value: `${enabled.length} / ${providers.length}`, icon: Power },
      { title: t('NotificationProvidersPage.stats.verified'), value: `${verified.length} / ${providers.length}`, icon: ShieldCheck },
      { title: t('NotificationProvidersPage.stats.errors'), value: errors.length, icon: AlertTriangle, ...(errors.length > 0 ? { description: t('NotificationProvidersPage.stats.needsAttention') } : {}) },
    ];
  }, [providers, t]);

  return (
    <div className="space-y-6">
      <PageHeader
        icon={Zap}
        title={t('NotificationProvidersPage.header.title')}
        subtitle={t('NotificationProvidersPage.header.subtitle')}
        // The providers tab has its own button, which opens the form.
        actions={activeTab !== 'providers' && (mayManage ? (
          <Button asChild size="sm"><Link to="/notification-providers/providers">
            <Plus className="mr-2 h-4 w-4" /> {t('NotificationProvidersPage.toolbar.addProvider')}
          </Link></Button>
        ) : (
          <Button size="sm" disabled>
            <Plus className="mr-2 h-4 w-4" /> {t('NotificationProvidersPage.toolbar.addProvider')}
          </Button>
        ))}
      />

      {providersError && (
        <div role="alert" className="rounded-md bg-destructive/10 p-3 text-sm text-destructive">
          {t('NotificationProvidersPage.header.loadError')}
        </div>
      )}

      <StatsGrid stats={stats} columns={4} isLoading={providersLoading} unavailable={providersError && providers.length === 0} />

      <Tabs value={activeTab} onValueChange={handleTabChange}>
        <TabsList>
          {PAGE_TABS.map((tabKey) => {
            const meta = TAB_META[tabKey];
            return (
              <TabsTrigger key={tabKey} value={tabKey} className="flex items-center gap-1.5">
                <meta.icon className="h-3.5 w-3.5" />
                {t(`NotificationProvidersPage.${meta.labelKey}`)}
              </TabsTrigger>
            );
          })}
        </TabsList>

        <TabsContent value="providers" className="mt-6">
          <ProvidersTab />
        </TabsContent>

        <TabsContent value="testing" className="mt-6">
          <TestingTab />
        </TabsContent>

        <TabsContent value="health" className="mt-6">
          <HealthTab />
        </TabsContent>
      </Tabs>
    </div>
  );
}

export default NotificationProvidersPage;
