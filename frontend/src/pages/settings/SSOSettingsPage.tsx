// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * SSO Admin Settings Page · CRUD management for SSO/OIDC/SAML/LDAP identity providers.
 */

import { distinctLabel } from '@/lib/distinctLabel';
import { useState, useEffect, useCallback, useId } from 'react';
import { Link } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { ssoApi, type SSOProvider } from '@/lib/ssoApi';
import { getApiErrorMessage } from '@/lib/api';
import { useAuthStore } from '@/stores/authStore';
import { useConfirm } from '@/hooks';
import { PageHeader } from '@/components/layout';
import { CapabilityMaturityBadge } from '@/components/ui/capability-maturity-badge';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label, RequiredMark } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';
import { Switch } from '@/components/ui/switch';
import { Card, CardContent } from '@/components/ui/card';
import { Skeleton } from '@/components/ui/skeleton';
import { EmptyState, ErrorState } from '@/components/ui/empty-state';
import { StatusBadge } from '@/components/ui/status-indicator';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  AlertTriangle,
  Shield,
  Plus,
  Pencil,
  Trash2,
  CheckCircle,
  XCircle,
  Loader2,
  ArrowLeft,
  FlaskConical,
  RefreshCw,
} from 'lucide-react';
import { ROLE_LEVELS, assignableRolesFor } from '@/pages/users/roleLevels';
import { cn } from '@/lib/utils';
import { TableScroller } from '@/components/ui/table';

type PageView = 'list' | 'create' | 'edit';

interface FormData {
  name: string;
  slug: string;
  protocol: 'oidc' | 'saml' | 'ldap';
  is_enabled: boolean;
  /** The provider's status when the form opened: a provider under test stays in testing unless switched on. */
  saved_status?: 'active' | 'inactive' | 'testing';
  // OIDC
  client_id: string;
  client_secret: string;
  issuer_url: string;
  discovery_url: string;
  scopes: string;
  // SAML
  entity_id: string;
  sso_url: string;
  slo_url: string;
  certificate: string;
  // LDAP
  ldap_url: string;
  ldap_base_dn: string;
  ldap_bind_dn: string;
  ldap_bind_password: string;
  ldap_user_filter: string;
  ldap_use_ssl: boolean;
  ldap_ca_cert: string;
  // Behavior
  auto_create_users: boolean;
  default_role: string;
  /** The stored one, while a provider is edited. */
  saved_default_role?: string;
}

/** The filter the server uses when none is stored (`SSOProviderBase.ldap_user_search_filter`). */
const DEFAULT_LDAP_FILTER = '(&(objectClass=user)(sAMAccountName={username}))';

/** The server puts the sign-in name in place of `{username}`: without it, or with doubled braces, the search is wrong. */
const ldapFilterOk = (filter: string) =>
  !filter.trim() || (filter.includes('{username}') && !filter.includes('{{username}}'));

/** An address without a scheme is ldap:// to the server (`_ldap_server`). */
const isLdaps = (url: string) => /^\s*ldaps:\/\//i.test(url);

const emptyForm: FormData = {
  name: '',
  slug: '',
  protocol: 'oidc',
  is_enabled: true,
  client_id: '',
  client_secret: '',
  issuer_url: '',
  discovery_url: '',
  scopes: 'openid profile email',
  entity_id: '',
  sso_url: '',
  slo_url: '',
  certificate: '',
  ldap_url: '',
  ldap_base_dn: '',
  ldap_bind_dn: '',
  ldap_bind_password: '',
  ldap_user_filter: DEFAULT_LDAP_FILTER,
  ldap_use_ssl: true,
  ldap_ca_cert: '',
  auto_create_users: true,
  default_role: 'viewer',
};

const protocolLabels: Record<string, string> = {
  oidc: 'OpenID Connect',
  saml: 'SAML 2.0',
  ldap: 'LDAP / Active Directory',
};

const statusBadge = (status: string, t: (key: string) => string) =>
  status === 'testing' ? (
    <StatusBadge variant="warning" hideIcon size="sm">
      <FlaskConical className="h-3 w-3 mr-1" /> {t('SSOSettingsPage.status.testing')}
    </StatusBadge>
  ) : status === 'active' ? (
    <StatusBadge variant="success" hideIcon size="sm">
      <CheckCircle className="h-3 w-3 mr-1" /> {t('SSOSettingsPage.status.active')}
    </StatusBadge>
  ) : (
    <StatusBadge variant="neutral" hideIcon size="sm">
      <XCircle className="h-3 w-3 mr-1" /> {t('SSOSettingsPage.status.disabled')}
    </StatusBadge>
  );

export default function SSOSettingsPage({ embedded }: { embedded?: boolean } = {}) {
  const { t } = useTranslation('settings');
  const confirm = useConfirm();
  const { user } = useAuthStore();
  const [view, setView] = useState<PageView>('list');
  const [providers, setProviders] = useState<SSOProvider[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<unknown>(null);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState<string | null>(null);
  const [testResult, setTestResult] = useState<{ id: string; ok: boolean; msg: string } | null>(null);
  const [error, setError] = useState('');
  const [editId, setEditId] = useState<string | null>(null);
  const [form, setForm] = useState<FormData>(emptyForm);
  // "Admin" was offered to an organization admin too, and refused; "Site admin" was missing.
  const roleChoices = Array.from(new Set([form.default_role, form.saved_default_role ?? form.default_role, ...assignableRolesFor(user?.role)]))
    .sort((a, b) => (ROLE_LEVELS[a] ?? 0) - (ROLE_LEVELS[b] ?? 0));

  const loadProviders = useCallback(async () => {
    setLoading(true);
    try {
      const { data } = await ssoApi.listProviders();
      setProviders(data);
      setLoadError(null);
    } catch (e: unknown) {
      setLoadError(e ?? new Error());
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadProviders();
  }, [loadProviders]);

  const setField = <K extends keyof FormData>(key: K, val: FormData[K]) =>
    setForm((f) => ({ ...f, [key]: val }));

  const openCreate = () => {
    setForm(emptyForm);
    setError('');
    setEditId(null);
    setView('create');
  };

  const openEdit = (p: SSOProvider) => {
    setForm({
      name: p.name,
      slug: p.slug,
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      protocol: p.protocol as any,
      is_enabled: p.status === 'active',
      saved_status: p.status,
      client_id: p.oidc_client_id || '',
      client_secret: '', // Never echoed from server
      issuer_url: p.oidc_issuer || '',
      discovery_url: p.oidc_discovery_url || '',
      scopes: p.oidc_scopes || '',
      entity_id: p.saml_entity_id || '',
      sso_url: p.saml_sso_url || '',
      slo_url: p.saml_slo_url || '',
      certificate: '', // Sensitive, not returned from API
      ldap_url: p.ldap_url || '',
      ldap_base_dn: p.ldap_base_dn || '',
      ldap_bind_dn: p.ldap_bind_dn || '',
      ldap_bind_password: '', // Never echoed
      ldap_user_filter: p.ldap_user_search_filter || '',
      ldap_use_ssl: p.ldap_use_tls ?? true,
      ldap_ca_cert: '', // The reply does not say whether one is stored
      auto_create_users: p.jit_provisioning ?? true,
      default_role: p.default_role || 'viewer',
      saved_default_role: p.default_role,
    });
    setError('');
    setEditId(p.id);
    setView('edit');
  };

  const handleSave = async () => {
    setSaving(true);
    setError('');
    try {
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const payload: any = {
        name: form.name,
        slug: form.slug,
        protocol: form.protocol,
        status: form.is_enabled ? 'active' : form.saved_status === 'testing' ? 'testing' : 'inactive',
        jit_provisioning: form.auto_create_users,
      };
      // The server refuses a role that is not below the caller's own, also one that was there before and stays.
      if (!editId || form.default_role !== form.saved_default_role) payload.default_role = form.default_role;

      // SSOProviderCreate requires organization_id; the create endpoint scopes
      // it to the current user's org. Include it so 'Add Provider' doesn't 422.
      if (!editId && user?.organization_id) {
        payload.organization_id = user.organization_id;
      }

      // An emptied field that has a stored value goes as null; left out, the server keeps the old one.
      const stored = editId ? providers.find((p) => p.id === editId) : undefined;
      const orCleared = (text: string, before: string | null | undefined) => text.trim() || (before ? null : undefined);

      if (form.protocol === 'oidc') {
        payload.oidc_client_id = form.client_id;
        if (form.client_secret) payload.oidc_client_secret = form.client_secret;
        payload.oidc_issuer = form.issuer_url;
        payload.oidc_discovery_url = form.discovery_url.trim() || null;
        payload.oidc_scopes = orCleared(form.scopes, stored?.oidc_scopes);
      } else if (form.protocol === 'saml') {
        payload.saml_entity_id = form.entity_id;
        payload.saml_sso_url = form.sso_url;
        payload.saml_slo_url = orCleared(form.slo_url, stored?.saml_slo_url);
        if (form.certificate) payload.saml_certificate = form.certificate;
      } else if (form.protocol === 'ldap') {
        payload.ldap_url = form.ldap_url;
        payload.ldap_base_dn = form.ldap_base_dn;
        payload.ldap_bind_dn = form.ldap_bind_dn;
        if (form.ldap_bind_password) payload.ldap_bind_password = form.ldap_bind_password;
        // Empty means the server's default; a provider that has none stored is left as it is.
        payload.ldap_user_search_filter = orCleared(form.ldap_user_filter, stored?.ldap_user_search_filter);
        payload.ldap_use_tls = form.ldap_use_ssl;
        if (form.ldap_ca_cert.trim()) payload.ldap_tls_ca_cert = form.ldap_ca_cert.trim();
      }

      if (editId) {
        await ssoApi.updateProvider(editId, payload);
      } else {
        await ssoApi.createProvider(payload);
      }

      setView('list');
      await loadProviders();
    } catch (e: unknown) {
      setError(getApiErrorMessage(e, t('SSOSettingsPage.errors.saveFailed')));
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async (provider: SSOProvider) => {
    const ok = await confirm({
      title: t('SSOSettingsPage.confirmDelete', { name: provider.name }),
      description: t('SSOSettingsPage.confirmDeleteDescription'),
      items: [provider.name],
      confirmLabel: t('SSOSettingsPage.confirmDeleteAction'),
      destructive: true,
    });
    if (!ok) return;
    try {
      await ssoApi.deleteProvider(provider.id);
      await loadProviders();
    } catch (e: unknown) {
      setError(getApiErrorMessage(e, t('SSOSettingsPage.errors.deleteFailed')));
    }
  };

  const handleTest = async (id: string) => {
    setTesting(id);
    setTestResult(null);
    try {
      const { data } = await ssoApi.testProvider(id);
      setTestResult({ id, ok: data.success, msg: data.message || (data.success ? t('SSOSettingsPage.test.ok') : t('SSOSettingsPage.test.failed')) });
    } catch (e: unknown) {
      setTestResult({ id, ok: false, msg: getApiErrorMessage(e, t('SSOSettingsPage.test.connectionFailed')) });
    } finally {
      setTesting(null);
    }
  };

  // ------------------------------------------------------------------
  // Provider list view
  // ------------------------------------------------------------------
  if (view === 'list') {
    return (
      <div className="space-y-6">
        {!embedded && (
          <>
            <Link to="/settings/security" className="inline-flex items-center gap-1 text-sm text-muted-foreground hover:text-foreground">
              <ArrowLeft className="h-3.5 w-3.5" />
              {t('SSOSettingsPage.backToSecurity')}
            </Link>

            <PageHeader
              icon={Shield}
              title={t('SSOSettingsPage.header.title')}
              subtitle={t('SSOSettingsPage.header.subtitle')}
              titleBadge={<CapabilityMaturityBadge capabilityId="sso" />}
              onRefresh={loadProviders}
              refreshing={loading}
              primaryAction={{
                label: t('SSOSettingsPage.actions.addProvider'),
                icon: Plus,
                onClick: openCreate,
              }}
            />
          </>
        )}
        {embedded && (
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-lg font-semibold">{t('SSOSettingsPage.header.title')}</h3>
              <p className="text-sm text-muted-foreground">{t('SSOSettingsPage.header.subtitle')}</p>
            </div>
            <div className="flex items-center gap-2">
              <Button variant="outline" size="sm" onClick={loadProviders} disabled={loading}>
                <RefreshCw className={cn('h-4 w-4 mr-1', loading && 'animate-spin')} />
                {t('SSOSettingsPage.actions.refresh')}
              </Button>
              <Button size="sm" onClick={openCreate}>
                <Plus className="h-4 w-4 mr-1" />
                {t('SSOSettingsPage.actions.addProvider')}
              </Button>
            </div>
          </div>
        )}

        {error && (
          <div className="rounded-md bg-destructive/10 p-3 text-sm text-destructive">
            {error}
          </div>
        )}

        {loading ? (
          <div className="space-y-4">
            <Skeleton className="h-10 w-full" />
            <Skeleton className="h-16 w-full" />
            <Skeleton className="h-16 w-full" />
          </div>
        ) : loadError ? (
          <ErrorState message={getApiErrorMessage(loadError, t('SSOSettingsPage.errors.loadFailed'))} onRetry={loadProviders} variant="card" />
        ) : providers.length === 0 ? (
          <EmptyState
            icon={Shield}
            title={t('SSOSettingsPage.empty.title')}
            description={t('SSOSettingsPage.empty.description')}
            action={{ label: t('SSOSettingsPage.empty.action'), onClick: openCreate, icon: Plus }}
            variant="card"
          />
        ) : (
          <Card>
            <CardContent className="p-0">
              <TableScroller>
              <table className="ui-table min-w-full divide-y divide-border">
                <thead className="bg-muted/50">
                  <tr>
                    <th className="px-4 py-3 text-left text-xs font-medium uppercase text-muted-foreground">
                      {t('SSOSettingsPage.columns.provider')}
                    </th>
                    <th className="px-4 py-3 text-left text-xs font-medium uppercase text-muted-foreground">
                      {t('SSOSettingsPage.columns.protocol')}
                    </th>
                    <th className="px-4 py-3 text-left text-xs font-medium uppercase text-muted-foreground">
                      {t('SSOSettingsPage.columns.status')}
                    </th>
                    <th className="px-4 py-3 text-right text-xs font-medium uppercase text-muted-foreground">
                      {t('SSOSettingsPage.columns.actions')}
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {providers.map((p) => (
                    <tr key={p.id}>
                      <td className="whitespace-nowrap px-4 py-3 text-sm font-medium text-foreground">
                        {p.name}
                        {distinctLabel(p.name, p.slug) && <span className="ml-2 text-xs text-muted-foreground">({p.slug})</span>}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 text-sm text-muted-foreground">
                        {protocolLabels[p.protocol] || p.protocol?.toUpperCase() || '-'}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 text-sm">
                        {statusBadge(p.status, t)}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 text-right text-sm">
                        <div className="inline-flex items-center gap-1">
                          <Button
                            variant="ghost"
                            size="icon"
                            onClick={() => handleTest(p.id)}
                            disabled={testing === p.id}
                            aria-label={t('SSOSettingsPage.actions.testConnection')}
                            title={t('SSOSettingsPage.actions.testConnection')}
                          >
                            {testing === p.id ? (
                              <Loader2 className="h-4 w-4 animate-spin" />
                            ) : (
                              <FlaskConical className="h-4 w-4" />
                            )}
                          </Button>
                          <Button
                            variant="ghost"
                            size="icon"
                            onClick={() => openEdit(p)}
                            aria-label={t('SSOSettingsPage.actions.edit')} title={t('SSOSettingsPage.actions.edit')}
                          >
                            <Pencil className="h-4 w-4" />
                          </Button>
                          <Button
                            variant="ghost"
                            size="icon"
                            onClick={() => handleDelete(p)}
                            aria-label={t('SSOSettingsPage.actions.delete')} title={t('SSOSettingsPage.actions.delete')}
                            className="text-destructive hover:text-destructive/80 hover:bg-destructive/10"
                          >
                            <Trash2 className="h-4 w-4" />
                          </Button>
                        </div>
                        {testResult?.id === p.id && (
                          <div className={`mt-1 text-xs ${testResult.ok ? 'text-success' : 'text-destructive'}`}>
                            {testResult.msg}
                          </div>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              </TableScroller>
            </CardContent>
          </Card>
        )}
      </div>
    );
  }

  // ------------------------------------------------------------------
  // Create / Edit form view
  // ------------------------------------------------------------------
  return (
    <div className="space-y-6">
      <Button
        variant="ghost"
        size="sm"
        onClick={() => setView('list')}
        className="gap-1"
      >
        <ArrowLeft className="h-4 w-4" />
        {t('SSOSettingsPage.backToProviders')}
      </Button>

      <h2 className="text-xl font-bold text-foreground">
        {editId ? t('SSOSettingsPage.form.editTitle') : t('SSOSettingsPage.form.addTitle')}
      </h2>

      {error && (
        <div className="rounded-md bg-destructive/10 p-3 text-sm text-destructive">
          {error}
        </div>
      )}

      <Card>
        <CardContent noOffset className="space-y-6 p-6">
        {/* Basic Info */}
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div className="space-y-2">
              <Label>{t('SSOSettingsPage.fields.providerName')}<RequiredMark /></Label>
              <Input required aria-required="true" aria-label={t('SSOSettingsPage.fields.providerName')}
                value={form.name}
                onChange={(e) => {
                  setField('name', e.target.value);
                  if (!editId) {
                    setField('slug', e.target.value.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/(^-|-$)/g, ''));
                  }
                }}
                placeholder={t('SSOSettingsPage.fields.providerNamePlaceholder')}
              />
            </div>
            <div className="space-y-2">
              <Label>{t('SSOSettingsPage.fields.slug')}<RequiredMark /></Label>
              <Input required verbatim aria-required="true" aria-label={t('SSOSettingsPage.fields.slug')}
                value={form.slug}
                disabled={!!editId}
                onChange={(e) => setField('slug', e.target.value)}
                placeholder="company-azure-ad"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div className="space-y-2">
              <Label>{t('SSOSettingsPage.fields.protocol')}<RequiredMark /></Label>
              <Select
                value={form.protocol}
                // eslint-disable-next-line @typescript-eslint/no-explicit-any
                onValueChange={(v) => setField('protocol', v as any)}
                disabled={!!editId}
              >
                <SelectTrigger aria-required="true" aria-label={t('SSOSettingsPage.fields.protocol')}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="oidc">OpenID Connect (OIDC)</SelectItem>
                  {/* SAML callback is not yet implemented (returns 501) - the XSW-safe
                      validator is still pending, so SAML is disabled to avoid offering a
                      login path that can't complete. OIDC + LDAP are fully working. */}
                  <SelectItem value="saml" disabled>{t('SSOSettingsPage.saml.comingSoon')}</SelectItem>
                  <SelectItem value="ldap">LDAP / Active Directory</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="flex items-end gap-3 pb-1">
              <div className="flex items-center gap-2">
                <Switch
                  aria-label={t('SSOSettingsPage.fields.enabled')}
                  checked={form.is_enabled}
                  onCheckedChange={(v) => setField('is_enabled', v)}
                />
                <Label>{t('SSOSettingsPage.fields.enabled')}</Label>
              </div>
            </div>
          </div>

        {/* OIDC Fields */}
        {form.protocol === 'oidc' && (
          <fieldset className="space-y-4 border-t border-border pt-4">
            <legend className="text-sm font-semibold text-foreground">
              {t('SSOSettingsPage.oidc.legend')}
            </legend>
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <Field required label={t('SSOSettingsPage.oidc.clientId')} value={form.client_id} onChange={(v) => setField('client_id', v)} />
              <Field label={t('SSOSettingsPage.oidc.clientSecret')} value={form.client_secret} onChange={(v) => setField('client_secret', v)} type="password" placeholder={editId ? t('SSOSettingsPage.placeholders.unchanged') : ''} />
              <Field required label={t('SSOSettingsPage.oidc.issuerUrl')} value={form.issuer_url} onChange={(v) => setField('issuer_url', v)} placeholder="https://accounts.google.com" />
              <Field label={t('SSOSettingsPage.oidc.scopes')} value={form.scopes} onChange={(v) => setField('scopes', v)} />
              <Field label={t('SSOSettingsPage.oidc.discoveryUrl')} value={form.discovery_url} onChange={(v) => setField('discovery_url', v)} placeholder="https://idp.example.com/.well-known/openid-configuration" hint={t('SSOSettingsPage.oidc.discoveryUrlHint')} />
            </div>
          </fieldset>
        )}

        {/* SAML Fields */}
        {form.protocol === 'saml' && (
          <fieldset className="space-y-4 border-t border-border pt-4">
            <legend className="text-sm font-semibold text-foreground">
              {t('SSOSettingsPage.saml.legend')}
            </legend>
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <Field required label={t('SSOSettingsPage.saml.entityId')} value={form.entity_id} onChange={(v) => setField('entity_id', v)} />
              <Field required label={t('SSOSettingsPage.saml.ssoUrl')} value={form.sso_url} onChange={(v) => setField('sso_url', v)} />
              <Field label={t('SSOSettingsPage.saml.sloUrl')} value={form.slo_url} onChange={(v) => setField('slo_url', v)} />
            </div>
            <div className="space-y-2">
              <Label>{t('SSOSettingsPage.saml.certificate')}<RequiredMark /></Label>
              <Textarea spellCheck={false} aria-required="true" aria-label={t('SSOSettingsPage.saml.certificate')}
                value={form.certificate}
                onChange={(e) => setField('certificate', e.target.value)}
                rows={5}
                className="font-mono text-xs"
                placeholder="-----BEGIN CERTIFICATE-----"
              />
            </div>
          </fieldset>
        )}

        {/* LDAP Fields */}
        {form.protocol === 'ldap' && (
          <fieldset className="space-y-4 border-t border-border pt-4">
            <legend className="text-sm font-semibold text-foreground">
              {t('SSOSettingsPage.ldap.legend')}
            </legend>
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <Field required label={t('SSOSettingsPage.ldap.url')} value={form.ldap_url} onChange={(v) => setField('ldap_url', v)} placeholder="ldaps://ldap.example.com:636" />
              <Field required label={t('SSOSettingsPage.ldap.baseDn')} value={form.ldap_base_dn} onChange={(v) => setField('ldap_base_dn', v)} placeholder="dc=example,dc=com" />
              <Field required label={t('SSOSettingsPage.ldap.bindDn')} value={form.ldap_bind_dn} onChange={(v) => setField('ldap_bind_dn', v)} placeholder="cn=admin,dc=example,dc=com" />
              <Field label={t('SSOSettingsPage.ldap.bindPassword')} value={form.ldap_bind_password} onChange={(v) => setField('ldap_bind_password', v)} type="password" placeholder={editId ? t('SSOSettingsPage.placeholders.unchanged') : ''} />
              <Field label={t('SSOSettingsPage.ldap.userFilter')} value={form.ldap_user_filter} onChange={(v) => setField('ldap_user_filter', v)}
                hint={t('SSOSettingsPage.ldap.userFilterHint')}
                error={ldapFilterOk(form.ldap_user_filter) ? undefined : t('SSOSettingsPage.ldap.userFilterInvalid')} />
            </div>
            <div className="space-y-2">
              <div className="flex items-center gap-2">
                <Switch
                  aria-label={t('SSOSettingsPage.ldap.useSsl')}
                  checked={form.ldap_use_ssl}
                  onCheckedChange={(v) => setField('ldap_use_ssl', v)}
                />
                <Label>{t('SSOSettingsPage.ldap.useSsl')}</Label>
              </div>
              {form.ldap_use_ssl ? (
                <p className="text-xs text-muted-foreground">{t('SSOSettingsPage.ldap.useSslHint')}</p>
              ) : form.ldap_url.trim() ? (
                <p role="alert" className="flex items-start gap-2 rounded-md border border-warning/40 bg-warning/10 px-3 py-2 text-sm">
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-warning" aria-hidden="true" />
                  <span className="min-w-0 break-words">
                    {t(isLdaps(form.ldap_url) ? 'SSOSettingsPage.ldap.certificateNotChecked' : 'SSOSettingsPage.ldap.notEncrypted')}
                  </span>
                </p>
              ) : null}
            </div>
            {form.ldap_use_ssl && (
              <div className="space-y-2">
                <Label>{t('SSOSettingsPage.ldap.caCert')}</Label>
                <Textarea spellCheck={false} aria-label={t('SSOSettingsPage.ldap.caCert')}
                  aria-describedby="ldap-ca-cert-hint"
                  value={form.ldap_ca_cert}
                  onChange={(e) => setField('ldap_ca_cert', e.target.value)}
                  rows={5}
                  className="font-mono text-xs"
                  placeholder="-----BEGIN CERTIFICATE-----"
                />
                <p id="ldap-ca-cert-hint" className="text-xs text-muted-foreground">
                  {t('SSOSettingsPage.ldap.caCertHint')}{editId ? ` ${t('SSOSettingsPage.ldap.caCertKept')}` : ''}
                </p>
              </div>
            )}
          </fieldset>
        )}

        {/* Provisioning */}
        <fieldset className="space-y-4 border-t border-border pt-4">
          <legend className="text-sm font-semibold text-foreground">
            {t('SSOSettingsPage.provisioning.legend')}
          </legend>
          <div className="flex items-center gap-2">
            <Switch
              aria-label={t('SSOSettingsPage.provisioning.autoCreate')}
              checked={form.auto_create_users}
              onCheckedChange={(v) => setField('auto_create_users', v)}
            />
            <Label>
              {t('SSOSettingsPage.provisioning.autoCreate')}
            </Label>
          </div>
          <div className="max-w-xs space-y-2">
            <Label>{t('SSOSettingsPage.provisioning.defaultRole')}</Label>
            <Select
              value={form.default_role}
              onValueChange={(v) => setField('default_role', v)}
            >
              <SelectTrigger aria-label={t('SSOSettingsPage.provisioning.defaultRole')}>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {roleChoices.map((role) => (
                  <SelectItem key={role} value={role}>{t(`SSOSettingsPage.roles.${role}`)}</SelectItem>
                ))}
              </SelectContent>
            </Select>
            {form.default_role === 'site_admin' && (
              <p className="text-xs text-muted-foreground">{t('SSOSettingsPage.provisioning.siteAdminHint')}</p>
            )}
          </div>
        </fieldset>

        {/* Actions */}
        <div className="flex justify-end gap-3 border-t border-border pt-4">
          <Button variant="outline" onClick={() => setView('list')}>
            {t('SSOSettingsPage.actions.cancel')}
          </Button>
          <Button
            onClick={handleSave}
            disabled={saving || !form.name || !form.slug || (form.protocol === 'ldap' && !ldapFilterOk(form.ldap_user_filter))}
          >
            {saving && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}
            {editId ? t('SSOSettingsPage.actions.updateProvider') : t('SSOSettingsPage.actions.createProvider')}
          </Button>
        </div>
        </CardContent>
      </Card>
    </div>
  );
}

// Simple reusable text field
function Field({
  label,
  value,
  onChange,
  type = 'text',
  placeholder = '',
  required = false,
  hint,
  error,
}: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  type?: string;
  placeholder?: string;
  required?: boolean;
  hint?: string;
  error?: string;
}) {
  const id = useId();
  return (
    <div className="space-y-2">
      <Label>{label}{required && <RequiredMark />}</Label>
      <Input aria-label={label}
        aria-required={required || undefined}
        aria-describedby={hint || error ? id : undefined}
        aria-invalid={error ? true : undefined}
        type={type}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
      />
      {error ? (
        <p id={id} role="alert" className="text-xs text-destructive">{error}</p>
      ) : hint ? (
        <p id={id} className="text-xs text-muted-foreground break-words">{hint}</p>
      ) : null}
    </div>
  );
}
