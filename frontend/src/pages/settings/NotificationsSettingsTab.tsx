// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Settings > Notifications.
 *
 * The stored preferences act on one thing today, the emailed SLA report (backend app/services/sla_report_delivery.py,
 * `preference_action`): "email" in the channel list, and the quiet hours, which are read in UTC. Alerts, in-app and
 * chat messages do not read them, so nothing here offers to change those.
 */

import { useState, useMemo } from 'react';
import { useTimeoutSlot } from '@/hooks/use-timeout-slot';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { humanizeValue } from '@/lib/statusText';
import { Link } from 'react-router-dom';
import {
  Bell,
  CheckCircle,
  ChevronDown,
  ChevronRight,
  Globe,
  Hash,
  Loader2,
  Mail,
  MessageCircle,
  MessageSquare,
  RefreshCw,
  Save,
  Smartphone,
  XCircle,
  Zap,
  AlertTriangle,
} from 'lucide-react';

import {
  getApiErrorMessage,
  notificationApi,
  type NotificationPreference,
  type NotificationPreferenceUpdate,
} from '@/lib/api';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Card, CardContent } from '@/components/ui/card';
import { EmptyState, ErrorState } from '@/components/ui/empty-state';
import { useAuthStore } from '@/stores/authStore';
import { formatDateTime } from '@/lib/formatLocale';
import { browserZone } from '@/lib/timezones';
import { Label } from '@/components/ui/label';
import { Skeleton } from '@/components/ui/skeleton';
import { Switch } from '@/components/ui/switch';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';

// ─── Icon & Color maps ──────────────────────────────────────────────────────

const CHANNEL_ICONS: Record<string, React.ElementType> = {
  mail: Mail,
  hash: Hash,
  'message-square': MessageSquare,
  globe: Globe,
  smartphone: Smartphone,
  'message-circle': MessageCircle,
};

function ChannelIcon({ icon, className }: { icon?: string; className?: string }) {
  const Icon = (icon && CHANNEL_ICONS[icon]) || Bell;
  return <Icon className={className} />;
}

// ─── Collapsible Section ─────────────────────────────────────────────────────

function SettingsSection({
  title,
  description,
  icon: Icon,
  defaultOpen = true,
  badge,
  children,
}: {
  title: string;
  description: string;
  icon: React.ElementType;
  defaultOpen?: boolean;
  badge?: React.ReactNode;
  children: React.ReactNode;
}) {
  const [open, setOpen] = useState(defaultOpen);

  return (
    <Card>
      <button
        aria-expanded={open}
        type="button"
        onClick={() => setOpen(!open)}
        className="flex items-center w-full gap-3 p-5 text-left hover:bg-muted/30 transition-colors rounded-t-lg"
      >
        <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-primary/10 text-primary">
          <Icon className="h-5 w-5" />
        </div>
        <div className="flex-1 min-w-0">
          <div className="flex items-center gap-2">
            <h3 className="font-semibold text-sm">{title}</h3>
            {badge}
          </div>
          <p className="text-xs text-muted-foreground mt-0.5">{description}</p>
        </div>
        {open ? (
          <ChevronDown className="h-4 w-4 text-muted-foreground shrink-0" />
        ) : (
          <ChevronRight className="h-4 w-4 text-muted-foreground shrink-0" />
        )}
      </button>
      {open && (
        <CardContent noOffset className="pt-0 pb-5 px-5 border-t">
          <div className="pt-4">{children}</div>
        </CardContent>
      )}
    </Card>
  );
}

// ─── Setting Row ─────────────────────────────────────────────────────────────

function SettingRow({
  label,
  description,
  children,
}: {
  label: string;
  description?: string;
  children: React.ReactNode;
}) {
  return (
    <div className="flex items-center justify-between gap-4 rounded-lg border p-4">
      <div className="space-y-0.5">
        <Label className="text-sm font-medium">{label}</Label>
        {description && <p className="text-xs text-muted-foreground">{description}</p>}
      </div>
      <div className="shrink-0">{children}</div>
    </div>
  );
}

const HOURS = Array.from({ length: 24 }, (_, hour) => hour);

/** An hour in UTC as today's time on the reader's clock. */
const utcHourHere = (hour: number) => formatDateTime(new Date(new Date().setUTCHours(hour, 0, 0, 0)), 'timeShort');

function HourSelect({ label, value, onChange }: { label: string; value: number; onChange: (hour: number) => void }) {
  return (
    <div className="space-y-2">
      <Label className="text-xs">{label}</Label>
      <Select value={String(value)} onValueChange={(v) => onChange(Number(v))}>
        <SelectTrigger aria-label={label}><SelectValue /></SelectTrigger>
        <SelectContent>
          {HOURS.map((hour) => (
            <SelectItem key={hour} value={String(hour)}>{`${String(hour).padStart(2, '0')}:00`}</SelectItem>
          ))}
        </SelectContent>
      </Select>
    </div>
  );
}

// ═════════════════════════════════════════════════════════════════════════════
// Delivery providers (summary and link to the full page)
// ═════════════════════════════════════════════════════════════════════════════

function ProvidersSection() {
  const { t } = useTranslation('settings');
  const { data, isLoading, isError: providersFailed, refetch: refetchProviders } = useQuery({
    queryKey: ['notification-providers'],
    queryFn: () => notificationApi.getProviders().then((r) => r.data),
    staleTime: 30_000,
  });
  const providers = useMemo(() => data ?? [], [data]);

  const channelStats = useMemo(() => {
    const map = new Map<string, { total: number; enabled: number; verified: number }>();
    for (const p of providers) {
      const s = map.get(p.channel) || { total: 0, enabled: 0, verified: 0 };
      s.total++;
      if (p.is_enabled) s.enabled++;
      if (p.is_verified) s.verified++;
      map.set(p.channel, s);
    }
    return Array.from(map.entries());
  }, [providers]);

  const errors = providers.filter((p) => p.last_error && p.is_enabled).length;
  const ownerChecks = providers.filter((p) => p.owner_check_pending === true).length;

  return (
    <SettingsSection
      title={t('NotificationsSettingsTab.providers.title')}
      description={t('NotificationsSettingsTab.providers.description')}
      icon={Zap}
      // Not while the list is loading or could not be read: it said "0 configured" then.
      badge={data && (
        <Badge variant="secondary" className="text-[10px]">
          {t('NotificationsSettingsTab.providers.configuredCount', { count: providers.length })}
        </Badge>
      )}
    >
      <div className="space-y-4">
        {isLoading ? (
          <div className="flex items-center justify-center py-8">
            <Loader2 className="h-5 w-5 animate-spin text-muted-foreground" />
          </div>
        ) : providers.length === 0 && providersFailed ? (
          <ErrorState variant="compact" onRetry={() => void refetchProviders()} />
        ) : providers.length === 0 ? (
          <EmptyState
            variant="compact"
            icon={Zap}
            title={t('NotificationsSettingsTab.providers.empty.title')}
            description={t('NotificationsSettingsTab.providers.empty.description')}
          />
        ) : (
          <>
            {/* Channel summary cards */}
            <div className="grid grid-cols-[repeat(auto-fill,minmax(min(100%,9rem),1fr))] gap-2">
              {channelStats.map(([ch, stats]) => (
                <div key={ch} className="flex items-center gap-2 rounded-lg border p-3">
                  <ChannelIcon icon={
                    ch === 'email' ? 'mail' : ch === 'slack' ? 'hash' : ch === 'teams' ? 'message-square' : ch === 'webhook' ? 'globe' : ch === 'sms' ? 'smartphone' : 'message-circle'
                  } className="h-4 w-4 text-muted-foreground" />
                  <div>
                    <p className="text-xs font-medium">{t(`NotificationsSettingsTab.channels.${ch}`, { defaultValue: humanizeValue(ch) })}</p>
                    <p className="text-[10px] text-muted-foreground">
                      {stats.enabled}/{stats.total} · {t('NotificationsSettingsTab.providers.verifiedCount', { count: stats.verified })}
                    </p>
                  </div>
                </div>
              ))}
            </div>

            {errors > 0 && (
              <div className="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/5 p-3 text-sm">
                <AlertTriangle className="h-4 w-4 text-destructive shrink-0" />
                <span className="text-destructive text-xs">
                  {errors === 1
                    ? t('NotificationsSettingsTab.providers.errors.one', { count: errors })
                    : t('NotificationsSettingsTab.providers.errors.other', { count: errors })}
                </span>
              </div>
            )}

            {ownerChecks > 0 && (
              <div role="status" className="flex items-start gap-2 rounded-md border border-warning/30 bg-warning/5 p-3">
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-warning" aria-hidden="true" />
                <div className="space-y-1 text-xs">
                  <p className="font-medium">
                    {t('NotificationsSettingsTab.providers.ownerCheck.title', { count: ownerChecks })}
                  </p>
                  <p className="text-muted-foreground">{t('NotificationsSettingsTab.providers.ownerCheck.description')}</p>
                  <Link to="/notification-providers" className="text-primary underline-offset-2 hover:underline">
                    {t('NotificationsSettingsTab.providers.ownerCheck.link')}
                  </Link>
                </div>
              </div>
            )}
          </>
        )}

        {/* Link to full providers page */}
        <Link
          to="/notification-providers"
          className="flex items-center justify-between gap-3 rounded-lg border border-primary/20 bg-primary/5 p-4 hover:bg-primary/10 transition-colors group"
        >
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-primary/10 text-primary">
              <Zap className="h-5 w-5" />
            </div>
            <div>
              <p className="text-sm font-medium">{t('NotificationsSettingsTab.providers.manage.title')}</p>
              <p className="text-xs text-muted-foreground">
                {t('NotificationsSettingsTab.providers.manage.description')}
              </p>
            </div>
          </div>
          <ChevronRight className="h-4 w-4 text-muted-foreground group-hover:text-foreground transition-colors" />
        </Link>
      </div>
    </SettingsSection>
  );
}

// ═════════════════════════════════════════════════════════════════════════════
// Main Tab Component
// ═════════════════════════════════════════════════════════════════════════════

/** What the page edits; everything else in the stored record is sent back as it was read. */
interface Draft {
  email: boolean;
  quiet: boolean;
  start: number;
  end: number;
}

const draftFrom = (stored: NotificationPreference): Draft => ({
  email: stored.enabled_channels.includes('email'),
  quiet: stored.quiet_hours !== null,
  start: stored.quiet_hours?.start ?? 22,
  end: stored.quiet_hours?.end ?? 7,
});

function buildPayload(stored: NotificationPreference, draft: Draft): NotificationPreferenceUpdate {
  const others = stored.enabled_channels.filter((channel) => channel !== 'email');
  const channels = draft.email ? ['email', ...others] : others;
  return {
    // The server stores an empty list as "every channel", email included. No reader looks at "in_app".
    enabled_channels: channels.length > 0 ? channels : ['in_app'],
    quiet_hours_start: draft.quiet ? draft.start : null,
    quiet_hours_end: draft.quiet ? draft.end : null,
    // Left out, the server would drop the muted categories stored here.
    category_settings: stored.category_settings ?? {},
  };
}

function PreferencesSection() {
  const { t } = useTranslation('settings');
  const queryClient = useQueryClient();
  const { data: stored, error, refetch } = useQuery({
    queryKey: ['notification-preferences'],
    queryFn: async () => {
      const { data } = await notificationApi.getPreferences();
      if (!Array.isArray(data?.enabled_channels)) throw new Error(t('NotificationsSettingsTab.loadError'));
      return data;
    },
    staleTime: 60_000,
  });
  const [edits, setEdits] = useState<Partial<Draft>>({});
  const [isSaving, setIsSaving] = useState(false);
  const [saveStatus, setSaveStatus] = useState<'idle' | 'success' | 'error'>('idle');
  // Why the save was refused, in the backend's words (a 422 names the value it will not take).
  const [saveError, setSaveError] = useState<string | null>(null);
  const settle = useTimeoutSlot();

  if (!stored) {
    return error ? (
      <ErrorState message={getApiErrorMessage(error, t('NotificationsSettingsTab.loadError'))} onRetry={() => void refetch()} variant="card" />
    ) : (
      <Skeleton className="h-64 w-full" />
    );
  }

  const draft = { ...draftFrom(stored), ...edits };
  const change = (patch: Partial<Draft>) => {
    setEdits((prev) => ({ ...prev, ...patch }));
    setSaveStatus('idle');
  };

  const handleSave = async () => {
    settle.cancel();
    setIsSaving(true);
    setSaveStatus('idle');
    try {
      await notificationApi.updatePreferences(buildPayload(stored, draft));
      await queryClient.invalidateQueries({ queryKey: ['notification-preferences'] });
      setEdits({});
      setSaveStatus('success');
      settle.schedule(() => setSaveStatus('idle'), 3000);
    } catch (err) {
      setSaveError(getApiErrorMessage(err, t('NotificationsSettingsTab.save.error')));
      setSaveStatus('error');
    } finally {
      setIsSaving(false);
    }
  };

  return (
    <SettingsSection
      title={t('NotificationsSettingsTab.reportMail.title')}
      description={t('NotificationsSettingsTab.reportMail.description')}
      icon={Mail}
    >
      <div className="space-y-4">
        <SettingRow
          label={t('NotificationsSettingsTab.reportMail.enable.label')}
          description={t('NotificationsSettingsTab.reportMail.enable.description')}
        >
          <Switch
            aria-label={t('NotificationsSettingsTab.reportMail.enable.label')}
            checked={draft.email}
            onCheckedChange={(email) => change({ email })}
          />
        </SettingRow>

        <SettingRow
          label={t('NotificationsSettingsTab.quietHours.enable.label')}
          description={t('NotificationsSettingsTab.quietHours.enable.description')}
        >
          <Switch
            aria-label={t('NotificationsSettingsTab.quietHours.enable.label')}
            checked={draft.quiet}
            disabled={!draft.email}
            onCheckedChange={(quiet) => change({ quiet })}
          />
        </SettingRow>

        {draft.email && draft.quiet && (
          <div className="grid max-w-md grid-cols-1 gap-4 sm:grid-cols-2">
            <HourSelect label={t('NotificationsSettingsTab.quietHours.startTime')} value={draft.start} onChange={(start) => change({ start })} />
            <HourSelect label={t('NotificationsSettingsTab.quietHours.endTime')} value={draft.end} onChange={(end) => change({ end })} />
            {draft.start === draft.end && (
              <p role="status" className="text-xs text-warning sm:col-span-2">{t('NotificationsSettingsTab.quietHours.sameHour')}</p>
            )}
            {draft.start !== draft.end && (
              <p className="text-xs text-muted-foreground sm:col-span-2">
                {t('NotificationsSettingsTab.quietHours.yours', { start: utcHourHere(draft.start), end: utcHourHere(draft.end), zone: browserZone() })}
              </p>
            )}
          </div>
        )}

        <div className="flex flex-wrap items-center justify-between gap-3 border-t pt-4">
          <div className="flex items-center gap-2 text-sm">
            {saveStatus === 'success' && (
              <>
                <CheckCircle className="h-4 w-4 text-success" />
                <span role="status" className="text-success">{t('NotificationsSettingsTab.save.success')}</span>
              </>
            )}
            {saveStatus === 'error' && (
              <>
                <XCircle className="h-4 w-4 text-destructive" />
                <span role="alert" className="text-destructive">{saveError ?? t('NotificationsSettingsTab.save.error')}</span>
              </>
            )}
            {saveStatus === 'idle' && Object.keys(edits).length > 0 && (
              <span className="text-muted-foreground">{t('NotificationsSettingsTab.save.idle')}</span>
            )}
          </div>
          <Button onClick={handleSave} disabled={isSaving} size="sm">
            {isSaving ? (
              <RefreshCw className="mr-2 h-4 w-4 animate-spin" />
            ) : (
              <Save className="mr-2 h-4 w-4" />
            )}
            {t('NotificationsSettingsTab.save.button')}
          </Button>
        </div>
      </div>
    </SettingsSection>
  );
}

export function NotificationsSettingsTab() {
  const isOrgAdmin = useAuthStore((s) => !!(s.user?.is_org_admin || s.user?.is_superuser));
  return (
    <div className="space-y-4">
      <PreferencesSection />
      {/* Only an organization admin may read the providers. */}
      {isOrgAdmin && <ProvidersSection />}
    </div>
  );
}

export default NotificationsSettingsTab;
