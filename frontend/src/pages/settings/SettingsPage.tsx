// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN - Settings Page
 *
 * Enterprise settings with categorized sidebar navigation and content area.
 * Layout: LEFT sidebar with grouped nav items, RIGHT content panel.
 */

import { useEffect, useRef, useState } from 'react';
import { useLocation, useParams, useNavigate, Link } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { statusText } from '@/lib/statusText';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useAdapterMaturity } from '@/hooks/useAdapterMaturity';
import { SUPPORTED_LOCALES, changeLanguage, type SupportedLocale } from '@/lib/i18n';

import {
  Settings,
  Bell,
  Palette,
  Database,
  Server,
  Save,
  RefreshCw,
  AlertCircle,
  CheckCircle,
  Moon,
  Sun,
  Monitor,
  Puzzle,
  Key,
  KeyRound,
  AppWindow,
  Brain,
  Clock,
  Activity,
  Layers,
  Cpu,
  Info,
  ShieldCheck,
  type LucideIcon,
} from 'lucide-react';
import { ModulesSettingsTab } from './ModulesSettingsTab';
import { NotificationsSettingsTab } from './NotificationsSettingsTab';
import { AboutSettingsTab } from './AboutSettingsTab';
import { APIKeysTab } from './APIKeysTab';
import { OAuth2AppsTab } from './OAuth2AppsTab';
import { AccessSettingsTab } from './AccessSettingsTab';
import { LockedNote } from './LockedNote';
// PluginsPage moved to top-level /plugins route
import AISettingsPage from './AISettingsPage';
import SSOSettingsPage from './SSOSettingsPage';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Switch } from '@/components/ui/switch';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Textarea } from '@/components/ui/textarea';
import { Badge } from '@/components/ui/badge';
import { cn } from '@/lib/utils';
import { PageHeader } from '@/components/layout';
import { ErrorState } from '@/components/ui/empty-state';
import { Skeleton } from '@/components/ui/skeleton';
import { useUIStore, ACCENT_PRESETS } from '@/stores';
import { useToast } from '@/hooks/use-toast';
import { api } from '@/lib/api';
import { UserProfile } from '@/components/auth';
import { useAuthStore } from '@/stores/authStore';
import { useMaySetUpAi } from '@/components/auth/writeAccess';
import { scrollBehavior } from '@/lib/motion';
import { formatSpan } from '@/lib/duration';
import { getApiErrorMessage } from '@/lib/api/errors';

// ---------------------------------------------------------------------------
// Sidebar section / item types
// ---------------------------------------------------------------------------
interface SettingsItem {
  id: string;
  label: string;
  icon: LucideIcon;
}

interface SettingsCategory {
  category: string;
  items: SettingsItem[];
}

// Accepts either i18next options or a string default value (the inline
// fallback form ``t('key', 'Default')``) so nav labels can ship before
// their locale entries land.
type TFunc = (key: string, options?: Record<string, unknown> | string) => string;

function buildSettingsSections(t: TFunc): SettingsCategory[] {
  return [
    {
      category: t('SettingsPage.nav.categories.organization'),
      items: [
        { id: 'general', label: t('SettingsPage.nav.items.general'), icon: Settings },
        { id: 'appearance', label: t('SettingsPage.nav.items.appearance'), icon: Palette },
      ],
    },
    {
      category: t('SettingsPage.nav.categories.securityAccess'),
      items: [
        { id: 'security', label: t('SettingsPage.nav.items.security'), icon: ShieldCheck },
        { id: 'access', label: t('SettingsPage.nav.items.access', 'Read-only / Write access'), icon: ShieldCheck },
        { id: 'sso', label: t('SettingsPage.nav.items.sso'), icon: KeyRound },
        { id: 'api-keys', label: t('SettingsPage.nav.items.apiKeys'), icon: Key },
        { id: 'oauth2-apps', label: t('SettingsPage.nav.items.oauth2Apps'), icon: AppWindow },
      ],
    },
    {
      category: t('SettingsPage.nav.categories.integrations'),
      items: [
        { id: 'ai', label: t('SettingsPage.nav.items.ai'), icon: Brain },
        { id: 'notifications', label: t('SettingsPage.nav.items.notifications'), icon: Bell },
      ],
    },
    {
      category: t('SettingsPage.nav.categories.system'),
      items: [
        { id: 'modules', label: t('SettingsPage.nav.items.modules'), icon: Puzzle },
        { id: 'system', label: t('SettingsPage.nav.items.system'), icon: Server },
        { id: 'about', label: t('SettingsPage.nav.items.about'), icon: Info },
      ],
    },
  ];
}

const VALID_TABS = ['general', 'appearance', 'security', 'access', 'sso', 'api-keys', 'oauth2-apps', 'ai', 'notifications', 'modules', 'system', 'about'];

// ---------------------------------------------------------------------------
// Shared helper components
// ---------------------------------------------------------------------------
function SettingSection({
  title,
  description,
  children,
}: {
  title: string;
  description?: string;
  children: React.ReactNode;
}) {
  return (
    <div className="space-y-4">
      <div>
        <h3 className="text-lg font-medium">{title}</h3>
        {description && (
          <p className="text-sm text-muted-foreground">{description}</p>
        )}
      </div>
      <div className="space-y-4">{children}</div>
    </div>
  );
}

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
        <Label className="text-base">{label}</Label>
        {description && (
          <p className="text-sm text-muted-foreground">{description}</p>
        )}
      </div>
      <div>{children}</div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// General Settings Tab
// ---------------------------------------------------------------------------
function GeneralSettingsTab() {
  const { t, i18n } = useTranslation('settings');
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const user = useAuthStore((state) => state.user);
  const orgId = user?.organization_id;
  // PATCH /organizations/{id} refuses everybody else.
  const canEdit = !!(user?.is_superuser || user?.is_org_admin);
  const organization = useQuery({
    queryKey: ['organizations', orgId, 'general'],
    queryFn: async () => {
      const { name, description } = (await api.get<{ name: string; description: string | null }>(`/organizations/${orgId}`)).data;
      return { name, description: description ?? '' };
    },
    enabled: !!orgId,
  });
  // Only what was typed: until the organization is read there is nothing to save.
  const [edits, setEdits] = useState<{ name?: string; description?: string }>({});
  const [isSaving, setIsSaving] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);

  const saved = organization.data;
  const name = edits.name ?? saved?.name ?? '';
  const description = edits.description ?? saved?.description ?? '';

  const handleSave = async () => {
    setIsSaving(true);
    setSaveError(null);
    try {
      await api.patch(`/organizations/${orgId}`, { name: name.trim(), description: description.trim() || null });
      await queryClient.invalidateQueries({ queryKey: ['organizations', orgId] });
      setEdits({});
      toast({ title: t('common:changesSaved') });
    } catch (err) {
      setSaveError(getApiErrorMessage(err, t('messages.saveFailed')));
    } finally {
      setIsSaving(false);
    }
  };

  const language = SUPPORTED_LOCALES.find((loc) => (i18n.resolvedLanguage || i18n.language || 'en').startsWith(loc.code))?.code ?? 'en';

  return (
    <div className="space-y-6">
      <SettingSection title={t('generalPage.organization.title')} description={t('generalPage.organization.description')}>
        {!orgId ? (
          <p className="text-sm text-muted-foreground">{t('messages.noOrganization')}</p>
        ) : organization.isError && !saved ? (
          <ErrorState
            message={getApiErrorMessage(organization.error, t('messages.loadFailed'))}
            onRetry={() => void organization.refetch()}
            variant="card"
          />
        ) : !saved ? (
          <div className="space-y-4" aria-busy="true">
            <Skeleton className="h-10 w-full" />
            <Skeleton className="h-20 w-full" />
          </div>
        ) : (
          <>
            {!canEdit && <LockedNote>{t('messages.orgAdminOnly')}</LockedNote>}
            <div className="grid gap-2">
              <Label htmlFor="organizationName">{t('generalPage.organization.nameLabel')}</Label>
              <Input
                id="organizationName"
                value={name}
                disabled={!canEdit}
                onChange={(e) => setEdits((prev) => ({ ...prev, name: e.target.value }))}
              />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="organizationDescription">{t('generalPage.organization.descriptionLabel')}</Label>
              <Textarea
                id="organizationDescription"
                placeholder={t('generalPage.organization.descriptionPlaceholder')}
                value={description}
                disabled={!canEdit}
                onChange={(e) => setEdits((prev) => ({ ...prev, description: e.target.value }))}
              />
            </div>
            {saveError && (
              <div role="alert" className="rounded-md border border-destructive/30 bg-destructive/10 p-3 text-sm text-destructive">
                {saveError}
              </div>
            )}
            <div className="flex justify-end">
              <Button onClick={handleSave} disabled={isSaving || !canEdit || !name.trim()}>
                {isSaving ? (
                  <RefreshCw className="mr-2 h-4 w-4 animate-spin" />
                ) : (
                  <Save className="mr-2 h-4 w-4" />
                )}
                {t('saveChanges')}
              </Button>
            </div>
          </>
        )}
      </SettingSection>

      <SettingSection title={t('generalPage.language.title')} description={t('generalPage.language.description')}>
        <div className="grid gap-2 sm:max-w-xs">
          <Label htmlFor="language">{t('generalPage.language.title')}</Label>
          {/* changeLanguage applies at once and is remembered in this browser, like the switch in the top bar. */}
          <Select value={language} onValueChange={(value) => void changeLanguage(value as SupportedLocale)}>
            <SelectTrigger id="language" aria-label={t('generalPage.language.title')}>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {SUPPORTED_LOCALES.map((loc) => (
                <SelectItem key={loc.code} value={loc.code}>
                  {loc.nativeName}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
      </SettingSection>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Appearance Settings Tab
// ---------------------------------------------------------------------------
function AppearanceSettingsTab() {
  const { t } = useTranslation('settings');
  const { theme, setTheme, accentColor, setAccentColor, animationsEnabled, setAnimationsEnabled } = useUIStore();

  const themeOptions = [
    { value: 'light' as const, label: t('SettingsPage.appearance.theme.light.label'), icon: Sun, desc: t('SettingsPage.appearance.theme.light.desc') },
    { value: 'dark' as const, label: t('SettingsPage.appearance.theme.dark.label'), icon: Moon, desc: t('SettingsPage.appearance.theme.dark.desc') },
    { value: 'system' as const, label: t('SettingsPage.appearance.theme.system.label'), icon: Monitor, desc: t('SettingsPage.appearance.theme.system.desc') },
  ];

  return (
    <div className="space-y-8">
      {/* Theme mode */}
      <SettingSection title={t('SettingsPage.appearance.theme.title')} description={t('SettingsPage.appearance.theme.description')}>
        <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-4">
          {themeOptions.map(option => (
            <button
              aria-pressed={theme === option.value}
              key={option.value}
              onClick={() => setTheme(option.value)}
              className={cn(
                'group flex flex-col items-center gap-2 rounded-lg border-2 p-4 transition-all',
                theme === option.value
                  ? 'border-primary bg-primary/5 shadow-sm'
                  : 'border-muted hover:border-muted-foreground/30'
              )}
            >
              <option.icon className={cn('h-6 w-6 transition-colors', theme === option.value ? 'text-primary' : 'text-muted-foreground group-hover:text-foreground')} />
              <span className="text-sm font-medium">{option.label}</span>
              <span className="text-[11px] text-muted-foreground leading-tight">{option.desc}</span>
            </button>
          ))}
        </div>
      </SettingSection>

      {/* Accent color */}
      <SettingSection title={t('SettingsPage.appearance.accent.title')} description={t('SettingsPage.appearance.accent.description')}>
        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3">
          {ACCENT_PRESETS.map(preset => {
            const isActive = accentColor === preset.id;
            return (
              <button
                aria-pressed={isActive}
                key={preset.id}
                onClick={() => setAccentColor(preset.id)}
                className={cn(
                  'group relative flex flex-col items-center gap-2 rounded-lg border-2 p-3 transition-all',
                  isActive
                    ? 'border-primary bg-primary/5 shadow-sm'
                    : 'border-muted hover:border-muted-foreground/30',
                )}
              >
                {/* Color swatch */}
                <div className={cn('h-8 w-8 rounded-full ring-2 ring-offset-2 ring-offset-background transition-all', preset.swatch, isActive ? 'ring-primary scale-110' : 'ring-transparent group-hover:ring-muted-foreground/30')} />
                <span className={cn('text-xs font-medium transition-colors', isActive ? 'text-primary' : 'text-muted-foreground group-hover:text-foreground')}>
                  {t(`SettingsPage.appearance.accent.presets.${preset.id}`, { defaultValue: preset.label })}
                </span>
                {/* Active indicator */}
                {isActive && (
                  <div className="absolute -top-1.5 -right-1.5 h-4 w-4 rounded-full bg-primary flex items-center justify-center">
                    <CheckCircle className="h-3 w-3 text-primary-foreground" />
                  </div>
                )}
              </button>
            );
          })}
        </div>
        {/* Live preview strip */}
        <Card className="mt-4">
          <CardContent noOffset className="p-4">
            <p className="text-xs text-muted-foreground mb-3 uppercase tracking-wider font-medium">{t('SettingsPage.appearance.preview.title')}</p>
            <div className="flex items-center gap-3 flex-wrap">
              <Button size="sm">{t('SettingsPage.appearance.preview.primaryButton')}</Button>
              <Button size="sm" variant="outline">{t('SettingsPage.appearance.preview.outline')}</Button>
              <Button size="sm" variant="secondary">{t('SettingsPage.appearance.preview.secondary')}</Button>
              <Badge>{t('SettingsPage.appearance.preview.activeBadge')}</Badge>
              <Badge variant="outline">{t('SettingsPage.appearance.preview.outlineBadge')}</Badge>
              <div className="flex items-center gap-2">
                <div className="h-3 w-3 rounded-full bg-primary" />
                <span className="text-sm text-primary font-medium">{t('SettingsPage.appearance.preview.primaryText')}</span>
              </div>
            </div>
          </CardContent>
        </Card>
      </SettingSection>

      {/* Display options */}
      <SettingSection title={t('SettingsPage.appearance.display.title')} description={t('SettingsPage.appearance.display.description')}>
        <SettingRow
          label={t('SettingsPage.appearance.display.animationsLabel')}
          description={t('SettingsPage.appearance.display.animationsDescription')}
        >
          <Switch aria-label={t('SettingsPage.appearance.display.animationsLabel')} checked={animationsEnabled} onCheckedChange={setAnimationsEnabled} />
        </SettingRow>
      </SettingSection>

      {/* Saved automatically via Zustand persist */}
      <div className="flex items-center gap-2 text-xs text-muted-foreground mt-2">
        <CheckCircle className="h-3.5 w-3.5 text-success" />
        <span>{t('SettingsPage.appearance.autoSaveNote')}</span>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// System Settings Tab · live infrastructure health
// ---------------------------------------------------------------------------

interface InfraComponent {
  name: string;
  status: string;
  latency_ms?: number;
  details?: Record<string, unknown>;
}

interface PlatformVersionInfo {
  app_version: string;
  python_version: string;
  fastapi_version: string;
  sqlalchemy_version: string;
  pydantic_version: string;
  cryptography_version: string;
  node_version: string | null;
  redis_version: string | null;
  postgres_version: string | null;
  /** "valkey" | "redis"; admins only. */
  cache_server?: string | null;
  /** The cache server's own version (Valkey's redis_version is a Redis-compat number). */
  cache_version?: string | null;
  /** Module ids this instance loaded; admins only. */
  modules_loaded?: string[] | null;
}

/** InfraDatabaseInfo: pool and schema count are admin-only (null otherwise); LogDB fields always set. */
interface InfraDatabaseInfo {
  logdb_configured: boolean;
  logdb_connected?: boolean | null;
  pool_size?: number | null;
  pool_max_overflow?: number | null;
  schema_count?: number | null;
}

interface InfraHealthData {
  status: string;
  uptime_seconds: number;
  components: InfraComponent[];
  platform: PlatformVersionInfo | null;
  database?: InfraDatabaseInfo | null;
}

const CACHE_SERVER_NAMES: Record<string, string> = { valkey: 'Valkey', redis: 'Redis' };

/** Without a status (not read) the dot is grey: red says that something failed. */
function StatusDot({ status }: { status: string | undefined }) {
  const color =
    status === 'healthy'
      ? 'bg-success'
      : status === 'degraded'
        ? 'bg-warning'
        : status
          ? 'bg-destructive'
          : 'bg-muted-foreground';
  return <span className={cn('inline-block h-2.5 w-2.5 rounded-full shrink-0', color)} />;
}

/** `detail` is a full-width second line under the row (for lists that would push the value down). */
function InfoRow({ label, value, icon, detail }: { label: string; value: React.ReactNode; icon?: React.ReactNode; detail?: React.ReactNode }) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 py-2.5 px-1">
      <span className="text-sm text-muted-foreground flex items-center gap-2">
        {icon}
        {label}
      </span>
      <span className="ml-auto min-w-0 text-sm font-medium text-right">{value}</span>
      {detail && <span className="basis-full break-words text-right text-xs text-muted-foreground">{detail}</span>}
    </div>
  );
}

function InfoCard({ title, icon, children, isLoading }: { title: string; icon: React.ReactNode; children: React.ReactNode; isLoading?: boolean }) {
  return (
    <Card>
      <CardHeader className="pb-3">
        <CardTitle className="text-sm font-semibold flex items-center gap-2">
          {icon}
          {title}
        </CardTitle>
      </CardHeader>
      <CardContent className="pt-0">
        {isLoading ? (
          <div className="space-y-3">
            {Array.from({ length: 4 }).map((_, i) => (
              <div key={i} className="flex items-center justify-between">
                <Skeleton className="h-4 w-24" />
                <Skeleton className="h-4 w-20" />
              </div>
            ))}
          </div>
        ) : (
          <div className="divide-y divide-border">{children}</div>
        )}
      </CardContent>
    </Card>
  );
}

function formatUptime(seconds: number): string {
  return formatSpan(seconds, { parts: 3 });
}

function SystemSettingsTab() {
  const { map: adapterMaturity } = useAdapterMaturity();
  const { t } = useTranslation('settings');
  const { data: infraHealth, isLoading: infraLoading, isError: infraError } = useQuery<InfraHealthData>({
    queryKey: ['infra-health'],
    queryFn: () => api.get('/enterprise/health/infrastructure').then((r) => r.data),
    refetchInterval: 30_000,
    retry: 1,
  });

  const dbComp = infraHealth?.components?.find((c) => c.name === 'database');
  const redisComp = infraHealth?.components?.find((c) => c.name === 'redis');
  const celeryComp = infraHealth?.components?.find((c) => c.name === 'celery');

  return (
    <div className="space-y-6">
      {infraError && (
        <div role="alert" className="rounded-md border border-warning/30 bg-warning/10 p-3 text-sm text-warning flex items-center gap-2">
          <AlertCircle className="h-4 w-4 shrink-0" />
          {t('SettingsPage.system.fetchError')}
        </div>
      )}

      <div className="grid gap-4 sm:grid-cols-2">
        {/* Platform */}
        <InfoCard title={t('SettingsPage.system.platform.title')} icon={<Server className="h-4 w-4 text-primary" />} isLoading={infraLoading}>
          <InfoRow
            label={t('SettingsPage.system.platform.version')}
            value={<Badge variant="secondary">{infraHealth?.platform?.app_version ?? '-'}</Badge>}
          />
          {/* The server keeps these from everybody but a super administrator: no row then, as for PostgreSQL below. */}
          {([
            ['Python', infraHealth?.platform?.python_version],
            ['FastAPI', infraHealth?.platform?.fastapi_version],
            ['SQLAlchemy', infraHealth?.platform?.sqlalchemy_version],
            ['Pydantic', infraHealth?.platform?.pydantic_version],
            ['Cryptography', infraHealth?.platform?.cryptography_version],
          ] as const).map(([label, version]) => (infraHealth?.platform && !version ? null : <InfoRow key={label} label={label} value={version ?? '-'} />))}
          <InfoRow label={t('SettingsPage.system.platform.license')} value="AGPL-3.0-only" />
          <InfoRow
            label={t('SettingsPage.system.platform.about')}
            value={
              <Link to="/settings/about" className="text-primary hover:underline">
                {t('SettingsPage.system.platform.aboutLink')}
              </Link>
            }
          />
        </InfoCard>

        {/* Database */}
        <InfoCard title={t('SettingsPage.system.database.title')} icon={<Database className="h-4 w-4 text-primary" />} isLoading={infraLoading}>
          <InfoRow
            label="PostgreSQL"
            value={
              <span className="flex items-center gap-2">
                <StatusDot status={dbComp?.status} />
                {dbComp?.status === 'healthy' ? t('SettingsPage.system.status.connected') : dbComp?.status ? statusText(t, dbComp.status) : t('SettingsPage.system.status.unknown')}
                {dbComp?.latency_ms != null && (
                  <span className="text-xs text-muted-foreground">({dbComp.latency_ms} ms)</span>
                )}
              </span>
            }
          />
          {infraHealth?.platform?.postgres_version && (
            <InfoRow label={t('SettingsPage.system.database.postgresVersion')} value={infraHealth.platform.postgres_version} />
          )}
          {infraHealth?.database?.pool_size != null && (
            <InfoRow
              label={t('SettingsPage.system.database.connectionPool')}
              value={t('SettingsPage.system.database.connectionPoolValue', {
                size: infraHealth.database.pool_size,
                overflow: infraHealth.database.pool_max_overflow ?? 0,
              })}
            />
          )}
          {infraHealth?.database?.schema_count != null && (
            <InfoRow label={t('SettingsPage.system.database.schemas')} value={infraHealth.database.schema_count} />
          )}
          {infraHealth?.database && (
            <InfoRow
              label="LogDB"
              value={
                !infraHealth.database.logdb_configured ? (
                  <span className="text-muted-foreground">{t('SettingsPage.system.database.logdbNotInstalled')}</span>
                ) : (
                  <span className="flex items-center gap-2">
                    <StatusDot status={infraHealth.database.logdb_connected ? 'healthy' : 'unhealthy'} />
                    {infraHealth.database.logdb_connected
                      ? t('SettingsPage.system.status.connected')
                      : t('SettingsPage.system.database.logdbNotAnswering')}
                  </span>
                )
              }
            />
          )}
        </InfoCard>

        {/* Cache & Queue */}
        <InfoCard title={t('SettingsPage.system.cacheQueue.title')} icon={<Layers className="h-4 w-4 text-primary" />} isLoading={infraLoading}>
          <InfoRow
            label={t('SettingsPage.system.cacheQueue.cache')}
            value={
              <span className="flex flex-wrap items-center gap-2">
                <StatusDot status={redisComp?.status} />
                {redisComp?.status === 'healthy' ? t('SettingsPage.system.status.connected') : redisComp?.status ? statusText(t, redisComp.status) : t('SettingsPage.system.status.unknown')}
                {infraHealth?.platform?.cache_server && (
                  <span className="text-xs text-muted-foreground">
                    {CACHE_SERVER_NAMES[infraHealth.platform.cache_server] ?? infraHealth.platform.cache_server}
                    {infraHealth.platform.cache_version ? ` ${infraHealth.platform.cache_version}` : ''}
                  </span>
                )}
              </span>
            }
          />
          <InfoRow
            label={t('SettingsPage.system.cacheQueue.celeryWorkers')}
            value={
              <span className="flex items-center gap-2">
                <StatusDot status={celeryComp?.status} />
                {/* Healthy without a number: they run, but a busy one did not answer the count in time. */}
                {celeryComp?.details?.workers != null
                  ? t('SettingsPage.system.cacheQueue.workersActive', { workers: celeryComp.details.workers as number, count: celeryComp.details.workers as number })
                  : celeryComp?.status === 'healthy'
                    ? t('SettingsPage.system.cacheQueue.running')
                    : celeryComp?.status === 'degraded'
                      ? t('SettingsPage.system.cacheQueue.noWorkers')
                      : t('SettingsPage.system.status.unknown')}
              </span>
            }
          />
          <InfoRow label={t('SettingsPage.system.cacheQueue.celeryBeat')} value={celeryComp?.status === 'healthy' ? t('SettingsPage.system.cacheQueue.running') : t('SettingsPage.system.status.unknown')} />
        </InfoCard>

        {/* Runtime */}
        <InfoCard title={t('SettingsPage.system.runtime.title')} icon={<Activity className="h-4 w-4 text-primary" />} isLoading={infraLoading}>
          <InfoRow
            label={t('SettingsPage.system.runtime.uptime')}
            icon={<Clock className="h-3.5 w-3.5" />}
            value={infraHealth?.uptime_seconds ? formatUptime(infraHealth.uptime_seconds) : '-'}
          />
          {infraHealth?.platform?.modules_loaded != null && (
            <InfoRow
              label={t('SettingsPage.system.runtime.modulesLoaded')}
              icon={<Cpu className="h-3.5 w-3.5" />}
              value={infraHealth.platform.modules_loaded.length}
              detail={
                infraHealth.platform.modules_loaded.length > 0
                  ? [...infraHealth.platform.modules_loaded].sort().join(', ')
                  : undefined
              }
            />
          )}
          <InfoRow label={t('SettingsPage.system.runtime.adapters')} value={adapterMaturity ? Object.keys(adapterMaturity).length : '-'} />
        </InfoCard>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Content renderer · maps tab id to the correct component
// ---------------------------------------------------------------------------
function SettingsContent({ tab }: { tab: string }) {
  const { t } = useTranslation('settings');

  switch (tab) {
    case 'general':
      return (
        <Card>
          <CardHeader>
            <CardTitle>{t('SettingsPage.content.general.title')}</CardTitle>
            <CardDescription>{t('generalPage.description')}</CardDescription>
          </CardHeader>
          <CardContent>
            <GeneralSettingsTab />
          </CardContent>
        </Card>
      );

    // The account-security tab. TopBar's "Enable MFA" button has always
    // navigated to /settings/security, 'security' was never in VALID_TABS, and
    // currentTab silently fell back to 'general' -- so the button landed the
    // operator on General settings with no MFA anywhere. The translations for
    // this nav item already existed in en/es/zh; only the wiring was missing.
    //
    // UserProfile is the ONLY component in the tree that calls PATCH /auth/me,
    // POST /auth/password and the three /auth/mfa/* endpoints, and nothing
    // rendered it, so changing your own password and enrolling MFA were both
    // unreachable from the shipped UI.
    case 'security':
      return <UserProfile />;

    case 'appearance':
      return (
        <Card>
          <CardHeader>
            <CardTitle>{t('SettingsPage.content.appearance.title')}</CardTitle>
            <CardDescription>{t('SettingsPage.content.appearance.description')}</CardDescription>
          </CardHeader>
          <CardContent>
            <AppearanceSettingsTab />
          </CardContent>
        </Card>
      );

    case 'access':
      return (
        <Card>
          <CardHeader>
            <CardTitle>{t('SettingsPage.content.access.title', 'Read-only / Write access')}</CardTitle>
            <CardDescription>
              {t('SettingsPage.content.access.description', 'Switch the platform between safe monitor-only (read-only) and full management (read-write).')}
            </CardDescription>
          </CardHeader>
          <CardContent>
            <AccessSettingsTab />
          </CardContent>
        </Card>
      );

    case 'sso':
      return <SSOSettingsPage embedded />;

    case 'api-keys':
      return <APIKeysTab />;

    case 'oauth2-apps':
      return <OAuth2AppsTab />;

    case 'ai':
      return (
        <Card>
          <CardHeader>
            <CardTitle>{t('SettingsPage.content.ai.title')}</CardTitle>
            <CardDescription>
              {t('SettingsPage.content.ai.description')}
            </CardDescription>
          </CardHeader>
          <CardContent>
            <AISettingsPage embedded />
          </CardContent>
        </Card>
      );

    case 'notifications':
      return (
        <Card>
          <CardHeader>
            <CardTitle>{t('SettingsPage.content.notifications.title')}</CardTitle>
            <CardDescription>
              {t('SettingsPage.content.notifications.description')}
            </CardDescription>
          </CardHeader>
          <CardContent>
            <NotificationsSettingsTab />
          </CardContent>
        </Card>
      );

    // Plugins moved to top-level /plugins route

    case 'modules':
      return (
        <Card>
          <CardHeader>
            <CardTitle>{t('SettingsPage.content.modules.title')}</CardTitle>
            <CardDescription>
              {t('SettingsPage.content.modules.description')}
            </CardDescription>
          </CardHeader>
          <CardContent>
            <p role="note" className="mb-4 text-sm text-muted-foreground">
              {t('SettingsPage.content.modules.enablementBoundary')}
            </p>
            <ModulesSettingsTab />
          </CardContent>
        </Card>
      );

    case 'system':
      return <SystemSettingsTab />;

    case 'about':
      return <AboutSettingsTab />;

    default:
      return null;
  }
}

// ---------------------------------------------------------------------------
// Main Settings Page
// ---------------------------------------------------------------------------
export function SettingsPage() {
  const { t } = useTranslation('settings');
  const { tab: tabParam } = useParams<{ tab?: string }>();
  const { pathname } = useLocation();
  // /settings/security is a route of its own (every signed-in user may open it),
  // so it has no `:tab` param.
  const tab = tabParam ?? (/^\/settings\/security\/?$/.test(pathname) ? 'security' : undefined);
  const navigate = useNavigate();
  const mobileNavRef = useRef<HTMLElement>(null);

  // The server reads the sign-in providers to organization admins only (sso.py) and the AI providers to them and to
  // who holds ai.admin. A site admin had both entries, and pages that could only say so.
  const isOrgAdmin = useAuthStore((state) => !state.user || state.user.is_superuser || state.user.is_org_admin);
  const maySetUpAi = useMaySetUpAi();
  const mayOpen = (id: string) => (id === 'sso' ? isOrgAdmin : id === 'ai' ? maySetUpAi : true);
  const tabOpens = !!tab && VALID_TABS.includes(tab) && mayOpen(tab);
  const currentTab = tabOpens ? tab : 'general';
  // i18next's TFunction supports every call form used inside buildSettingsSections
  // (t(key), t(key, 'default'), t(key, {opts})) but its overloaded type isn't
  // structurally assignable to the local TFunc alias — cast through unknown.
  // Without `settings:read` only the account page is open, so only that one is listed.
  const canReadSettings = useAuthStore((state) => state.hasPermission('settings:read'));
  const allSections = buildSettingsSections(t as unknown as TFunc);
  const settingsSections = canReadSettings
    ? allSections.map((section) => ({ ...section, items: section.items.filter((item) => mayOpen(item.id)) }))
    : [];
  const currentLabel = allSections.flatMap((section) => section.items).find((item) => item.id === currentTab)?.label;

  // On a phone the menu is one row wider than the screen: bring the open page's
  // entry into view. Only the row scrolls, never the page (as in TabsList).
  useEffect(() => {
    const row = mobileNavRef.current;
    const current = row?.querySelector<HTMLElement>('[aria-current="page"]');
    if (!row || !current || typeof row.scrollTo !== 'function') return;
    const from = row.getBoundingClientRect();
    const to = current.getBoundingClientRect();
    const left = row.scrollLeft + (to.left - from.left) - (row.clientWidth - to.width) / 2;
    row.scrollTo({ left: Math.max(0, left), behavior: scrollBehavior() });
  }, [currentTab]);

  // Redirect bare /settings (and invalid tab values) to /settings/general,
  // but ONLY for the routes this page actually owns: bare `/settings` and
  // `/settings/<tab>`. Two distinct hazards make a naive guard misfire,
  // because <AnimatePresence mode="wait"> in MainLayout keeps this page
  // mounted through its exit animation while the router context has ALREADY
  // advanced to the next URL — so `useParams` here reads the NEXT route's
  // params (i.e. `tab === undefined`) and this effect re-runs against a URL
  // this page no longer controls:
  //   1. Navigating AWAY from settings entirely (e.g. /dashboard) — excluded
  //      by the `/settings` prefix check.
  //   2. Navigating DEEPER within settings to a foreign route that merely
  //      shares the prefix — specifically /settings/modules/:moduleId
  //      (rendered by ModuleDetailPage, NOT this page). `modules` is both a
  //      valid tab AND a literal route segment, so clicking a module row
  //      (/settings/modules → /settings/modules/:id) would otherwise see
  //      `tab === undefined` and bounce the user back to /settings/general.
  //      Excluded by the segment-count check: this page only owns 1- or
  //      2-segment settings paths.
  useEffect(() => {
    const segments = window.location.pathname.split('/').filter(Boolean);
    if (segments[0] !== 'settings' || segments.length > 2) return;
    if (!tabOpens) {
      navigate('/settings/general', { replace: true });
    }
  }, [tab, tabOpens, navigate]);

  return (
    <div className="space-y-6">
      <PageHeader
        icon={Settings}
        title={t('title')}
        subtitle={t('subtitle')}
      />

      <div className="flex flex-col lg:flex-row gap-6">
        {/* ---- Sidebar (desktop: fixed left column, mobile: horizontal scroll) ---- */}
        {settingsSections.length > 0 && (
        <aside className="shrink-0 lg:w-60">
          {/* Mobile: horizontal scrollable nav */}
          <nav ref={mobileNavRef} className="flex lg:hidden gap-1 overflow-x-auto pb-2 -mx-1 px-1">
            {settingsSections.flatMap((section) =>
              section.items.map((item) => (
                <Link to={`/settings/${item.id}`} replace
                  aria-current={currentTab === item.id ? 'page' : undefined}
                  key={item.id}

                  className={cn(
                    'flex items-center gap-2 whitespace-nowrap rounded-md px-3 py-2 text-sm transition-colors',
                    currentTab === item.id
                      ? 'bg-accent text-accent-foreground font-medium'
                      : 'text-muted-foreground hover:bg-muted hover:text-foreground'
                  )}
                >
                  <item.icon className="h-4 w-4 shrink-0" />
                  {item.label}
                </Link>
              ))
            )}
          </nav>

          {/* Desktop: categorized sidebar */}
          <div className="hidden lg:block space-y-6">
            {settingsSections.map((section) => (
              <div key={section.category}>
                <h2 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground mb-2 px-3">
                  {section.category}
                </h2>
                <nav className="space-y-1">
                  {section.items.map((item) => (
                    <Link to={`/settings/${item.id}`} replace
                      aria-current={currentTab === item.id ? 'page' : undefined}
                      key={item.id}

                      className={cn(
                        'w-full flex items-center gap-3 px-3 py-2 text-sm rounded-md transition-colors',
                        currentTab === item.id
                          ? 'bg-accent text-accent-foreground font-medium'
                          : 'text-muted-foreground hover:bg-muted hover:text-foreground'
                      )}
                    >
                      <item.icon className="h-4 w-4 shrink-0" />
                      {item.label}
                    </Link>
                  ))}
                </nav>
              </div>
            ))}
          </div>
        </aside>
        )}

        {/* ---- Content area ---- */}
        <section aria-label={currentLabel} className="flex-1 min-w-0">
          <SettingsContent tab={currentTab} />
        </section>
      </div>
    </div>
  );
}

export default SettingsPage;
