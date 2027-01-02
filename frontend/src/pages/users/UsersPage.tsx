// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN · Users Management Page
 *
 * Canonical list-page pattern.
 */
/* eslint-disable @typescript-eslint/no-explicit-any */

import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { z } from 'zod';
import {
  MoreHorizontal,
  User,
  Users,
  Shield,
  Key,
  CheckCircle,
  XCircle,
  Trash2,
  Edit,
  UserPlus,
  Lock,
  Unlock,
  MapPin,
  Download,
} from 'lucide-react';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Checkbox } from '@/components/ui/checkbox';
import { useConfirm } from '@/components/ui/confirm-dialog';
import { Skeleton } from '@/components/ui/skeleton';
import { SearchBar } from '@/components/ui/search-bar';
import { StatsGrid } from '@/components/ui/stats-grid';
import { StatusBadge, type StatusVariant } from '@/components/ui/status-indicator';
import { BulkActionsBar } from '@/components/ui/bulk-actions-bar';
import { ErrorState, FailedRead, type ReadState, StaleReadBanner } from '@/components/ui/empty-state';
import { ListCapNote } from '@/components/ui/list-cap-note';
import { PageHeader, PageToolbar } from '@/components/layout';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { FormDialog } from '@/components/ui/form-dialog';
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog';
import {
  FormControl,
  FormDescription,
  FormField,
  FormItem,
  FormLabel,
  FormMessage,
} from '@/components/ui/form';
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
import { useToast } from '@/hooks/use-toast';
import { useBulkRun } from '@/hooks/useBulkRun';
import { usersApi, sitesApi, api, type UserAccount, type UserUpdatePayload } from '@/lib/api';
import { useAuthStore } from '@/stores/authStore';
import { downloadCsv, escapeCell } from '@/lib/csv';
import { getApiErrorMessage } from '@/lib/api/errors';
import { formatDateTime } from '@/lib/formatLocale';
import { useMinuteTick } from '@/hooks/useMinuteTick';
import { useRememberedState } from '@/hooks/useRememberedState';
import { localDate } from '@/lib/localInput';
import { ROLE_LEVELS, assignableRolesFor, mayChangeAccount, mayChangeRole } from './roleLevels';

type TFn = (key: string, options?: Record<string, unknown>) => string;

// Role label map, key suffixes translated at the render site
const ROLE_LABEL_KEYS: Record<string, string> = {
  super_admin: 'roles.super_admin',
  admin: 'roles.admin',
  org_admin: 'roles.org_admin',
  site_admin: 'roles.site_admin',
  operator: 'roles.operator',
  viewer: 'roles.viewer',
  guest: 'roles.guest',
  api_key: 'roles.api_key',
};

/**
 * Who registered, or came back through single sign-on after a delete, waits switched off for an administrator.
 * `is_verified` says nothing here: an account made on this page never has it, and signs in all the same.
 */
const neverUsed = (user: UserAccount) => !user.is_active && !user.last_login;

function userStatusVariant(user: UserAccount, t: TFn): { variant: StatusVariant; label: string } {
  if (user.is_active) return { variant: 'success', label: t('UsersPage.status.active') };
  if (neverUsed(user)) return { variant: 'pending', label: t('UsersPage.status.pending') };
  return { variant: 'disabled', label: t('UsersPage.status.inactive') };
}

function formatRelativeTime(timestamp: string | null, t: TFn): string {
  if (!timestamp) return t('UsersPage.time.never');
  const date = new Date(timestamp);
  const diff = Date.now() - date.getTime();
  const minutes = Math.floor(diff / 60000);
  const hours = Math.floor(diff / 3600000);
  const days = Math.floor(diff / 86400000);
  if (minutes < 1) return t('UsersPage.time.justNow');
  if (minutes < 60) return t('UsersPage.time.minutesAgo', { n: minutes });
  if (hours < 24) return t('UsersPage.time.hoursAgo', { n: hours });
  if (days < 7) return t('UsersPage.time.daysAgo', { n: days });
  return formatDateTime(date, 'date');
}

/* ============================================================
   Site Access Dialog (kept inline)
   ============================================================ */

/** The server's largest page of users, and a guard of 10,000 accounts against a reply that never ends. */
const USERS_PAGE = 200;
const MAX_USER_PAGES = 50;

/** Every account the caller may see: the search, filters, cards and export work on the rows in memory. */
async function readAllUsers(): Promise<{ items: UserAccount[]; total: number }> {
  const byId = new Map<string, UserAccount>();
  let total = 0;
  for (let page = 1; page <= MAX_USER_PAGES; page++) {
    const { data } = await usersApi.list({ page, per_page: USERS_PAGE });
    const items: UserAccount[] = data.items ?? [];
    for (const u of items) byId.set(u.id, u);
    total = data.total ?? byId.size;
    if (items.length < USERS_PAGE || page * USERS_PAGE >= total) break;
  }
  return { items: [...byId.values()], total };
}

type SiteOption = { id: string; name: string; slug: string };
/** `site_deleted` comes from newer servers: the site is gone, the entry opens nothing and still limits the user. */
type SiteGrant = { id: string; site_id: string; access_level?: string | null; site_deleted?: boolean };

/** The site list is paged at 100. 50 pages is 5,000 sites, a guard against a reply that never ends. */
const SITES_PAGE = 100;
const MAX_SITE_PAGES = 50;

async function readAllSites(organizationId: string): Promise<SiteOption[]> {
  const byId = new Map<string, SiteOption>();
  for (let page = 1; page <= MAX_SITE_PAGES; page++) {
    const { data } = await sitesApi.getAll({ page, per_page: SITES_PAGE, organization_id: organizationId });
    const items: SiteOption[] = data.items ?? [];
    for (const s of items) byId.set(s.id, { id: s.id, name: s.name, slug: s.slug });
    if (items.length < SITES_PAGE || page * SITES_PAGE >= (data.total ?? 0)) break;
  }
  return [...byId.values()];
}

const LEVEL_KEYS: Record<string, string> = { read: 'read', write: 'write', admin: 'full', full: 'full' };

/** The roles no site limit holds for (organizations.py `_would_open_every_site`). */
const UNLIMITED_ROLES = ['super_admin', 'admin', 'org_admin'];

/**
 * Saving replaces ALL grants of the user, and a user with no grant reaches every site. So "all sites" is a choice of
 * its own, and no ticked site is no choice at all: it cannot be saved. The choice and the boxes start only from a
 * grants read made after this opening (never the cached one, which may be another admin's past), Save waits for it,
 * a grant whose site is not in the list is kept and counted, and a save that widens access is asked first.
 */
function SiteAccessDialog({
  user,
  orgId,
  open,
  onOpenChange,
}: {
  user: UserAccount;
  orgId: string | null;
  open: boolean;
  onOpenChange: (v: boolean) => void;
}) {
  const { t } = useTranslation('users');
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const confirm = useConfirm();
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [everySite, setEverySite] = useState(false);
  // The grants the choice and the boxes were filled from; null until they are.
  const [granted, setGranted] = useState<SiteGrant[] | null>(null);
  const targetOrgId = user.organization_id || orgId;

  const sitesQuery = useQuery<SiteOption[]>({
    queryKey: ['sites', 'for-access', targetOrgId],
    queryFn: () => readAllSites(targetOrgId as string),
    enabled: open && !!targetOrgId,
  });
  const accessQuery = useQuery<SiteGrant[]>({
    queryKey: ['user-site-access', user.id],
    queryFn: async () => {
      const r = await api.get(`/organizations/${targetOrgId}/site-access`, {
        // Without it a newer server leaves out grants on deleted sites, and a user who can use no site looks unlimited.
        params: { user_id: user.id, include_deleted: true },
      });
      return r.data;
    },
    enabled: open && !!targetOrgId,
    staleTime: 0,
    refetchOnMount: 'always',
  });

  const freshAccess = accessQuery.isSuccess && accessQuery.isFetchedAfterMount && !accessQuery.isFetching;
  if (freshAccess && granted === null) {
    setGranted(accessQuery.data);
    setEverySite(accessQuery.data.length === 0);
    setSelected(new Set(accessQuery.data.filter((a) => !a.site_deleted).map((a) => a.site_id)));
  }

  const loadError = sitesQuery.isError || (accessQuery.isError && granted === null);
  const ready = granted !== null && sitesQuery.isSuccess;
  const allSites = sitesQuery.data ?? [];
  // Any grant limits the user, also one on a deleted site; only the others open something and go back with a save.
  const wasLimited = (granted ?? []).length > 0;
  const usable = (granted ?? []).filter((g) => !g.site_deleted);
  const deletedCount = (granted ?? []).length - usable.length;
  const levelOf = new Map(usable.map((g) => [g.site_id, g.access_level ?? null]));
  const listed = new Set(allSites.map((s) => s.id));
  const notListed = ready ? usable.map((g) => g.site_id).filter((id) => !listed.has(id)) : [];
  const noneChosen = !everySite && selected.size === 0;
  const isAdmin = UNLIMITED_ROLES.includes(user.role);

  const levelText = (level: string | null) =>
    level === null
      ? t('UsersPage.siteAccess.level.role')
      : LEVEL_KEYS[level]
        ? t(`UsersPage.siteAccess.level.${LEVEL_KEYS[level]}`)
        : level;

  const setTicked = (ids: string[], on: boolean) => {
    setSelected((prev) => {
      const next = new Set(prev);
      for (const id of ids) {
        if (on) next.add(id);
        else next.delete(id);
      }
      return next;
    });
  };

  const saveMutation = useMutation({
    mutationFn: async () => {
      await api.put(`/organizations/${targetOrgId}/site-access/bulk`, {
        user_id: user.id,
        // An empty list opens every site, so it never goes without saying so.
        ...(everySite ? { site_ids: [], all_sites: true } : { site_ids: Array.from(selected) }),
      });
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['user-site-access', user.id] });
      onOpenChange(false);
    },
    onError: (err: any) => {
      toast({ title: t('UsersPage.toast.errorTitle'), description: getApiErrorMessage(err, t('UsersPage.siteAccess.saveError')), variant: 'destructive' });
    },
  });

  const handleSave = async () => {
    if (granted === null || noneChosen) return;
    const same = everySite
      ? !wasLimited
      : wasLimited && usable.length === selected.size && usable.every((g) => selected.has(g.site_id));
    if (same) {
      onOpenChange(false);
      return;
    }
    if (everySite) {
      const ok = await confirm({
        title: t('UsersPage.siteAccess.confirmAll.title', { name: user.full_name || user.username }),
        description: t('UsersPage.siteAccess.confirmAll.description'),
        confirmLabel: t('UsersPage.siteAccess.confirmAll.confirm'),
        destructive: true,
      });
      if (!ok) return;
    } else {
      // The save sends site ids only. A server that marks deleted sites keeps the level of a kept site; an older one
      // stores every kept grant without it.
      const losing = granted.filter((g) => !('site_deleted' in g) && g.access_level && selected.has(g.site_id));
      if (losing.length > 0) {
        const nameOf = new Map(allSites.map((s) => [s.id, s.name]));
        const ok = await confirm({
          title: t('UsersPage.siteAccess.confirmLevels.title'),
          description: t('UsersPage.siteAccess.confirmLevels.description'),
          items: losing.map((g) => `${nameOf.get(g.site_id) ?? g.site_id} (${levelText(g.access_level ?? null)})`),
          confirmLabel: t('UsersPage.siteAccess.confirmLevels.confirm'),
          destructive: true,
        });
        if (!ok) return;
      }
    }
    saveMutation.mutate();
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-[480px]">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2 pr-6 sm:pr-0">
            <MapPin className="h-4 w-4 shrink-0" />
            {t('UsersPage.siteAccess.title', { name: user.full_name || user.username })}
          </DialogTitle>
          <DialogDescription>
            {isAdmin
              ? t('UsersPage.siteAccess.adminDescription')
              : t('UsersPage.siteAccess.userDescription')}
          </DialogDescription>
        </DialogHeader>
        {ready && !loadError && (
          <div className="space-y-2 text-sm">
            {!isAdmin && (
              <p>
                <span className="font-medium">{t('UsersPage.siteAccess.now.label')}</span>{' '}
                {!wasLimited
                  ? t('UsersPage.siteAccess.now.all')
                  : usable.length > 0
                    ? t('UsersPage.siteAccess.now.some', { count: usable.length })
                    : t('UsersPage.siteAccess.now.none')}
              </p>
            )}
            {deletedCount > 0 && usable.length > 0 && (
              <p className="text-xs text-muted-foreground">
                {t('UsersPage.siteAccess.deletedSites', { count: deletedCount })}
              </p>
            )}
            <fieldset className="space-y-2">
              <legend className="sr-only">{t('UsersPage.siteAccess.choice.label')}</legend>
              {(['all', 'only'] as const).map((value) => (
                <label
                  key={value}
                  className="flex items-start gap-3 rounded-md border px-3 py-2 cursor-pointer hover:bg-muted/30 transition-colors has-[:checked]:border-primary"
                >
                  <input
                    type="radio"
                    name="site-access-choice"
                    className="mt-1 accent-primary"
                    checked={everySite === (value === 'all')}
                    onChange={() => setEverySite(value === 'all')}
                  />
                  <span className="min-w-0">
                    <span className="block font-medium">{t(`UsersPage.siteAccess.choice.${value}.title`)}</span>
                    <span className="block text-xs text-muted-foreground">
                      {t(`UsersPage.siteAccess.choice.${value}.description`)}
                    </span>
                  </span>
                </label>
              ))}
            </fieldset>
          </div>
        )}
        <div className="space-y-3 max-h-[320px] overflow-y-auto py-2">
          {!targetOrgId ? (
            <p className="py-4 text-center text-sm text-muted-foreground">
              {t('UsersPage.siteAccess.noOrganization')}
            </p>
          ) : loadError ? (
            <ErrorState
              message={getApiErrorMessage(sitesQuery.error ?? accessQuery.error, t('UsersPage.siteAccess.loadError'))}
              onRetry={() => {
                if (sitesQuery.isError) void sitesQuery.refetch();
                if (accessQuery.isError) void accessQuery.refetch();
              }}
            />
          ) : !ready ? (
            <div className="space-y-3">
              {Array.from({ length: 3 }).map((_, i) => (
                <Skeleton key={i} className="h-14 w-full" />
              ))}
            </div>
          ) : everySite ? null : allSites.length === 0 && notListed.length === 0 ? (
            <p className="py-4 text-center text-sm text-muted-foreground">
              {t('UsersPage.siteAccess.noSites')}
            </p>
          ) : (
            <>
              <div className="flex items-center justify-between px-1">
                <span className="text-xs text-muted-foreground">
                  {t('UsersPage.siteAccess.selectedCount', {
                    selected: allSites.filter((s) => selected.has(s.id)).length,
                    total: allSites.length,
                  })}
                </span>
                <div className="flex gap-2">
                  <Button variant="link" size="sm" className="h-auto px-0 py-1.5 text-xs" onClick={() => setTicked(allSites.map((s) => s.id), true)}>
                    {t('UsersPage.siteAccess.selectAll')}
                  </Button>
                  <Button variant="link" size="sm" className="h-auto px-0 py-1.5 text-xs" onClick={() => setSelected(new Set())}>
                    {t('UsersPage.siteAccess.clear')}
                  </Button>
                </div>
              </div>
              {notListed.length > 0 && (
                <label className="flex items-center gap-3 rounded-md border border-warning/40 px-3 py-2 cursor-pointer hover:bg-muted/30 transition-colors">
                  <Checkbox
                    checked={notListed.some((id) => selected.has(id))}
                    onCheckedChange={(on) => setTicked(notListed, on === true)}
                  />
                  <div>
                    <div className="text-sm font-medium">{t('UsersPage.siteAccess.notListed', { count: notListed.length })}</div>
                    <div className="text-xs text-muted-foreground">{t('UsersPage.siteAccess.notListedHint')}</div>
                  </div>
                </label>
              )}
              {allSites.map((site) => (
                <label
                  key={site.id}
                  className="flex items-center gap-3 rounded-md border px-3 py-2 cursor-pointer hover:bg-muted/30 transition-colors"
                >
                  <Checkbox
                    checked={selected.has(site.id)}
                    onCheckedChange={(on) => setTicked([site.id], on === true)}
                  />
                  <div className="min-w-0">
                    <div className="text-sm font-medium">{site.name}</div>
                    <div className="text-xs text-muted-foreground">{site.slug}</div>
                  </div>
                  {selected.has(site.id) && (
                    <span className="ml-auto shrink-0 text-xs text-muted-foreground">
                      {levelText(levelOf.get(site.id) ?? null)}
                    </span>
                  )}
                </label>
              ))}
            </>
          )}
        </div>
        {ready && !loadError && noneChosen && (
          <p role="status" className="text-sm text-warning">{t('UsersPage.siteAccess.chooseOne')}</p>
        )}
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            {t('UsersPage.siteAccess.cancel')}
          </Button>
          <Button onClick={() => void handleSave()} disabled={saveMutation.isPending || !ready || noneChosen}>
            {saveMutation.isPending ? t('UsersPage.siteAccess.saving') : t('UsersPage.siteAccess.save')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

/* ============================================================
   Add User Dialog
   ============================================================ */

const buildAddUserSchema = (t: TFn, needsOrganization: boolean) =>
  z.object({
    email: z.string().trim().email(t('UsersPage.addUser.validation.email')),
    username: z.string().trim().min(3, t('UsersPage.addUser.validation.username')),
    full_name: z.string(),
    role: z.enum(['super_admin', 'org_admin', 'site_admin', 'operator', 'viewer']),
    password: z.string().min(12, t('UsersPage.addUser.validation.password')),
    organization_id: needsOrganization
      ? z.string().min(1, t('UsersPage.addUser.validation.organization'))
      : z.string(),
  });
type AddUserFormValues = z.infer<ReturnType<typeof buildAddUserSchema>>;

function AddUserDialog({
  open,
  onOpenChange,
  onAdd,
  assignableRoles,
  showOrgSelector,
  organizations,
  organizationsRead,
}: {
  open: boolean;
  onOpenChange: (v: boolean) => void;
  onAdd: (user: AddUserFormValues) => Promise<unknown> | unknown;
  assignableRoles: readonly string[];
  showOrgSelector: boolean;
  organizations: { id: string; name: string }[];
  organizationsRead: ReadState;
}) {
  const { t } = useTranslation('users');
  const addUserSchema = buildAddUserSchema(t, showOrgSelector);
  // Default role = the lowest-privilege assignable role (last in the list).
  const defaultRole = (assignableRoles[assignableRoles.length - 1] ?? 'viewer') as AddUserFormValues['role'];
  return (
    <FormDialog<AddUserFormValues>
      noValidate
      open={open}
      onOpenChange={onOpenChange}
      title={t('UsersPage.addUser.title')}
      description={t('UsersPage.addUser.description')}
      schema={addUserSchema}
      defaultValues={{ email: '', username: '', full_name: '', role: defaultRole, password: '', organization_id: '' }}
      submitLabel={t('UsersPage.addUser.submit')}
      onSubmit={async (values) => {
        await onAdd(values);
      }}
    >
      {(form) => (
        <>
          <FormField
            control={form.control}
            name="email"
            render={({ field }) => (
              <FormItem>
                <FormLabel>{t('UsersPage.addUser.fields.email')}</FormLabel>
                <FormControl>
                  <Input type="email" placeholder="user@example.com" {...field} />
                </FormControl>
                <FormMessage />
              </FormItem>
            )}
          />
          <FormField
            control={form.control}
            name="username"
            render={({ field }) => (
              <FormItem>
                <FormLabel>{t('UsersPage.addUser.fields.username')}</FormLabel>
                <FormControl>
                  <Input placeholder={t('common:examplePlaceholders.username')} autoComplete="off" {...field} />
                </FormControl>
                <FormMessage />
              </FormItem>
            )}
          />
          <FormField
            control={form.control}
            name="full_name"
            render={({ field }) => (
              <FormItem>
                <FormLabel>{t('UsersPage.addUser.fields.fullName')}</FormLabel>
                <FormControl>
                  <Input placeholder={t('common:examplePlaceholders.fullName')} {...field} />
                </FormControl>
                <FormMessage />
              </FormItem>
            )}
          />
          <FormField
            control={form.control}
            name="password"
            render={({ field }) => (
              <FormItem>
                <FormLabel>{t('UsersPage.addUser.fields.password')}</FormLabel>
                <FormControl>
                  <Input
                    type="password"
                    placeholder={t('UsersPage.addUser.fields.passwordPlaceholder')}
                    autoComplete="new-password"
                    {...field}
                  />
                </FormControl>
                <FormDescription>{t('UsersPage.addUser.fields.passwordHint')}</FormDescription>
                <FormMessage />
              </FormItem>
            )}
          />
          <FormField
            control={form.control}
            name="role"
            render={({ field }) => (
              <FormItem>
                <FormLabel>{t('UsersPage.addUser.fields.role')}</FormLabel>
                <Select value={field.value} onValueChange={field.onChange}>
                  <FormControl>
                    <SelectTrigger>
                      <SelectValue placeholder={t('UsersPage.addUser.fields.rolePlaceholder')} />
                    </SelectTrigger>
                  </FormControl>
                  <SelectContent className="max-w-[calc(100vw-1.5rem)]">
                    {assignableRoles.map((r) => (
                      <SelectItem key={r} value={r}>
                        {t(`UsersPage.addUser.roleOptions.${r}`)}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                {field.value === 'site_admin' && (
                  <FormDescription>{t('UsersPage.addUser.siteAdminHint')}</FormDescription>
                )}
                <FormMessage />
              </FormItem>
            )}
          />
          {showOrgSelector && (
            <FormField
              control={form.control}
              name="organization_id"
              render={({ field }) => (
                <FormItem>
                  <FormLabel>{t('UsersPage.addUser.fields.organization')}</FormLabel>
                  <Select value={field.value} onValueChange={field.onChange}>
                    <FormControl>
                      <SelectTrigger>
                        <SelectValue placeholder={t('UsersPage.addUser.validation.organization')} />
                      </SelectTrigger>
                    </FormControl>
                    <SelectContent>
                      {organizations.map((o) => (
                        <SelectItem key={o.id} value={o.id}>
                          {o.name}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  <FailedRead read={organizationsRead} />
                  <FormMessage />
                </FormItem>
              )}
            />
          )}
        </>
      )}
    </FormDialog>
  );
}

/* ============================================================
   Edit User Dialog
   ============================================================ */

/**
 * An address or a name that the account has already is no mistake of this form: the directory or an older version gave
 * it ("jo", "jo@corp"), and it is not sent back. Only a new one has to follow the rules for new accounts.
 */
const buildEditUserSchema = (t: TFn, user: Pick<UserAccount, 'email' | 'username'>) =>
  z.object({
    email: z.string().trim().refine((v) => v === user.email || z.email().safeParse(v).success, t('UsersPage.addUser.validation.email')),
    username: z.string().trim().refine((v) => v === user.username || v.length >= 3, t('UsersPage.addUser.validation.username')),
    full_name: z.string(),
    role: z.enum(['super_admin', 'admin', 'org_admin', 'site_admin', 'operator', 'viewer', 'guest']),
    is_active: z.boolean(),
    organization_id: z.string(),
  });
type EditUserFormValues = z.infer<ReturnType<typeof buildEditUserSchema>>;

/**
 * An account that registered itself where there are several organizations. It sees nothing until it has one; a super
 * admin works for all of them and has none.
 */
const withoutOrganization = (u: UserAccount) => u.organization_id === null && u.role !== 'super_admin';

function EditUserDialog({
  user,
  open,
  onOpenChange,
  onSave,
  assignableRoles,
  roleLocked,
  isSelf,
  organizations,
  organizationsRead,
}: {
  user: UserAccount;
  open: boolean;
  onOpenChange: (v: boolean) => void;
  onSave: (id: string, values: UserUpdatePayload) => Promise<unknown>;
  assignableRoles: readonly string[];
  /** The server refuses to change this account's role, whatever the new one. */
  roleLocked: boolean;
  isSelf: boolean;
  /** Given for an account without an organization, when the caller may give it one. */
  organizations?: { id: string; name: string }[];
  organizationsRead: ReadState;
}) {
  const { t } = useTranslation('users');
  const { toast } = useToast();
  const editUserSchema = buildEditUserSchema(t, user);
  // Show the user's current role even if it isn't in the assignable set (so we
  // never silently change it on save), plus the roles the caller may assign.
  const roleOptions = Array.from(new Set([user.role, ...assignableRoles])).sort(
    (a, b) => (ROLE_LEVELS[b] ?? 0) - (ROLE_LEVELS[a] ?? 0),
  );
  const initial: EditUserFormValues = {
    email: user.email,
    username: user.username,
    full_name: user.full_name ?? '',
    role: user.role as EditUserFormValues['role'],
    is_active: user.is_active,
    organization_id: '',
  };
  return (
    <FormDialog<EditUserFormValues>
      noValidate
      open={open}
      onOpenChange={onOpenChange}
      title={t('UsersPage.actions.edit')}
      description={t('UsersPage.header.description')}
      schema={editUserSchema}
      defaultValues={initial}
      onSubmit={async (values) => {
        // Only what changed: `role` or `is_active` in the body ends the user's sessions and is checked against the
        // caller's own role, even when the value is the one already stored.
        const changed = Object.fromEntries(
          Object.entries(values).filter(([key, value]) => value !== initial[key as keyof EditUserFormValues]),
        ) as UserUpdatePayload;
        if (Object.keys(changed).length === 0) {
          onOpenChange(false);
          toast({ title: t('UsersPage.toast.nothingChanged') });
          return;
        }
        await onSave(user.id, changed);
      }}
    >
      {(form) => (
        <>
          <FormField
            control={form.control}
            name="email"
            render={({ field }) => (
              <FormItem>
                <FormLabel>{t('UsersPage.addUser.fields.email')}</FormLabel>
                <FormControl>
                  <Input type="email" placeholder="user@example.com" {...field} />
                </FormControl>
                <FormMessage />
              </FormItem>
            )}
          />
          <FormField
            control={form.control}
            name="username"
            render={({ field }) => (
              <FormItem>
                <FormLabel>{t('UsersPage.addUser.fields.username')}</FormLabel>
                <FormControl>
                  <Input placeholder={t('common:examplePlaceholders.username')} autoComplete="off" {...field} />
                </FormControl>
                <FormMessage />
              </FormItem>
            )}
          />
          <FormField
            control={form.control}
            name="full_name"
            render={({ field }) => (
              <FormItem>
                <FormLabel>{t('UsersPage.addUser.fields.fullName')}</FormLabel>
                <FormControl>
                  <Input placeholder={t('common:examplePlaceholders.fullName')} {...field} />
                </FormControl>
                <FormMessage />
              </FormItem>
            )}
          />
          <FormField
            control={form.control}
            name="role"
            render={({ field }) => (
              <FormItem>
                <FormLabel>{t('UsersPage.addUser.fields.role')}</FormLabel>
                <Select value={field.value} onValueChange={field.onChange} disabled={roleLocked}>
                  <FormControl>
                    <SelectTrigger>
                      <SelectValue placeholder={t('UsersPage.addUser.fields.rolePlaceholder')} />
                    </SelectTrigger>
                  </FormControl>
                  <SelectContent>
                    {roleOptions.map((r) => (
                      <SelectItem key={r} value={r}>
                        {ROLE_LABEL_KEYS[r] ? t(`UsersPage.${ROLE_LABEL_KEYS[r]}`) : r}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                {roleLocked ? (
                  <FormDescription>{t('UsersPage.roleNotBelow.roleLocked')}</FormDescription>
                ) : field.value === 'site_admin' && (
                  <FormDescription>{t('UsersPage.addUser.siteAdminHint')}</FormDescription>
                )}
                <FormMessage />
              </FormItem>
            )}
          />
          <FormField
            control={form.control}
            name="is_active"
            render={({ field }) => (
              <FormItem className="flex flex-row items-center gap-3 space-y-0">
                <FormControl>
                  <Checkbox checked={field.value} onCheckedChange={field.onChange} disabled={isSelf} />
                </FormControl>
                <FormLabel className="!mt-0">{t('UsersPage.status.active')}</FormLabel>
                <FormMessage />
              </FormItem>
            )}
          />
          {organizations && (
            <FormField
              control={form.control}
              name="organization_id"
              render={({ field }) => (
                <FormItem>
                  <FormLabel>{t('UsersPage.addUser.fields.organization')}</FormLabel>
                  <Select value={field.value} onValueChange={field.onChange}>
                    <FormControl>
                      <SelectTrigger>
                        <SelectValue placeholder={t('UsersPage.addUser.validation.organization')} />
                      </SelectTrigger>
                    </FormControl>
                    <SelectContent>
                      {organizations.map((o) => (
                        <SelectItem key={o.id} value={o.id}>
                          {o.name}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  <FormDescription>{t('UsersPage.addUser.noOrganizationHint')}</FormDescription>
                  <FailedRead read={organizationsRead} />
                  <FormMessage />
                </FormItem>
              )}
            />
          )}
        </>
      )}
    </FormDialog>
  );
}

/* ============================================================
   Page
   ============================================================ */

export function UsersPage() {
  // Relative times ("5m ago") move on with the clock.
  useMinuteTick();
  const { t } = useTranslation('users');
  const { t: tc } = useTranslation('common');
  const [searchQuery, setSearchQuery] = useState('');
  const [roleFilter, setRoleFilter] = useRememberedState<string>('roleFilter', 'all');
  const [statusFilter, setStatusFilter] = useRememberedState<string>('statusFilter', 'all');
  const [siteAccessUser, setSiteAccessUser] = useState<UserAccount | null>(null);
  // Account deletion is irreversible, so it is confirmed in an in-app dialog
  // that names exactly who is being deleted. The bulk path used the browser's
  // confirm() with the plural item name as the "name": 'Delete user "users"?',
  // which never said how many accounts were about to go.
  const [pendingDelete, setPendingDelete] = useState<{ users: UserAccount[]; bulk: boolean } | null>(null);
  const [editUser, setEditUser] = useState<UserAccount | null>(null);
  const [addOpen, setAddOpen] = useState(false);
  const [selectedUsers, setSelectedUsers] = useState<UserAccount[]>([]);
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const bulkRun = useBulkRun();
  const { user: currentUser } = useAuthStore();

  const isSuperAdmin = currentUser?.role === 'super_admin';

  // Roles a caller may assign: strictly below the caller's own level, and never
  // super_admin (the backend always rejects assigning it, see
  // validate_role_assignment in core/dependencies.py).
  const assignableRoles = assignableRolesFor(currentUser?.role);

  // Fetch users
  const { data, isLoading, error, isLoadingError, isRefetchError, dataUpdatedAt, refetch } = useQuery({
    queryKey: ['users'],
    queryFn: readAllUsers,
  });

  // Org list (super_admin only, needed to pick the target org when creating, or for an account that has none).
  const joins = isSuperAdmin && !!editUser && withoutOrganization(editUser);
  const organizationsQuery = useQuery<{ id: string; name: string; is_active?: boolean }[]>({
    queryKey: ['organizations', 'for-user-create'],
    queryFn: async () => {
      const r = await api.get('/organizations', { params: { per_page: 200 } });
      const items = Array.isArray(r.data) ? r.data : (r.data.items ?? []);
      return items.map((o: any) => ({ id: o.id, name: o.name, is_active: o.is_active }));
    },
    enabled: isSuperAdmin && (addOpen || joins),
  });

  const users: UserAccount[] = data?.items ?? [];

  // Mutations
  const createMutation = useMutation({
    mutationFn: (payload: { email: string; username: string; full_name: string; role: string; password: string; organization_id?: string }) =>
      usersApi.create(payload),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['users'] });
      setAddOpen(false);
    },
    onError: (err: any) => {
      toast({ title: t('UsersPage.toast.errorTitle'), description: getApiErrorMessage(err, t('UsersPage.toast.createError')), variant: 'destructive' });
    },
  });

  const updateMutation = useMutation({
    mutationFn: ({ id, values }: { id: string; values: UserUpdatePayload }) =>
      usersApi.update(id, values),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['users'] });
      setEditUser(null);
    },
    onError: (err: any) => {
      toast({ title: t('UsersPage.toast.errorTitle'), description: getApiErrorMessage(err, t('UsersPage.toast.updateError')), variant: 'destructive' });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => usersApi.delete(id),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['users'] }),
    onError: (err: any) => {
      toast({ title: t('UsersPage.toast.errorTitle'), description: getApiErrorMessage(err, t('UsersPage.toast.deleteError')), variant: 'destructive' });
    },
  });

  const toggleActiveMutation = useMutation({
    mutationFn: ({ id, is_active }: { id: string; is_active: boolean }) =>
      usersApi.update(id, { is_active }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['users'] }),
    onError: (err: any) => {
      toast({ title: t('UsersPage.toast.errorTitle'), description: getApiErrorMessage(err, t('UsersPage.toast.updateError')), variant: 'destructive' });
    },
  });

  // Filter
  const filteredUsers = users.filter((u) => {
    if (searchQuery) {
      const q = searchQuery.toLowerCase();
      const matches =
        (u.full_name ?? '').toLowerCase().includes(q) ||
        u.username.toLowerCase().includes(q) ||
        u.email.toLowerCase().includes(q);
      if (!matches) return false;
    }
    if (roleFilter !== 'all' && u.role !== roleFilter) return false;
    if (statusFilter === 'active' && !u.is_active) return false;
    if (statusFilter === 'inactive' && u.is_active) return false;
    if (statusFilter === 'pending' && !neverUsed(u)) return false;
    return true;
  });

  // Two roles no account can be given here any more; an older account may still have one.
  const has = (role: string) => roleFilter === role || users.some((u) => u.role === role);

  // Stats
  const stats = {
    total: users.length,
    active: users.filter((u) => u.is_active).length,
    admins: users.filter((u) => UNLIMITED_ROLES.includes(u.role)).length,
    mfaEnabled: users.filter((u) => u.mfa_enabled).length,
  };

  const hasActiveFilters = searchQuery !== '' || roleFilter !== 'all' || statusFilter !== 'all';
  const handleClearFilters = () => {
    setSearchQuery('');
    setRoleFilter('all');
    setStatusFilter('all');
  };

  // Client-side CSV export of the currently-filtered rows (no backend needed,
  // the rows are already loaded in memory).
  const handleExport = () => {
    const rows = filteredUsers;
    const headers = ['username', 'email', 'full_name', 'role', 'is_active', 'is_verified', 'mfa_enabled', 'last_login'];
    // Route through the shared guarded escaper: it adds the spreadsheet
    // formula-injection neutralisation this local copy
    // lacked, and also quotes on a bare CR.
    const esc = (v: unknown) => escapeCell(v);
    const lines = [
      headers.join(','),
      ...rows.map((u) =>
        [u.username, u.email, u.full_name ?? '', u.role, u.is_active, u.is_verified, u.mfa_enabled, u.last_login ?? '']
          .map(esc)
          .join(','),
      ),
    ];
    downloadCsv(`users-${localDate()}.csv`, lines.join('\n'));
  };

  const afterBulk = () => {
    queryClient.invalidateQueries({ queryKey: ['users'] });
    setSelectedUsers([]);
  };

  // Bulk disable: loop the per-row update mutation, then a single summary toast.
  // Your own account and those whose role is not below yours are left out: the server refuses to disable or delete them.
  const changeable = (list: UserAccount[]) => {
    const others = list.filter((u) => u.id !== currentUser?.id);
    if (others.length < list.length) {
      toast({ title: t('UsersPage.ownAccount.skippedTitle'), description: t('UsersPage.ownAccount.reason') });
    }
    const below = others.filter((u) => mayChangeAccount(currentUser?.role, u.role));
    if (below.length < others.length) {
      toast({ title: t('UsersPage.roleNotBelow.skippedTitle'), description: t('UsersPage.roleNotBelow.reason') });
    }
    return below;
  };

  const handleBulkDisable = async () => {
    const targets = changeable(selectedUsers.filter((u) => u.is_active));
    if (targets.length === 0) {
      setSelectedUsers([]);
      return;
    }
    await bulkRun(targets, (u) => u.username, (u) => usersApi.update(u.id, { is_active: false }), afterBulk, {
      title: t('UsersPage.bulk.disableTitle'),
      description: tc('BatchProgressDialog.stats.success', { count: targets.length }),
    });
  };

  // Bulk delete: gated behind a confirm (matches the per-row delete convention).
  const handleBulkDelete = () => {
    const targets = changeable(selectedUsers);
    if (targets.length === 0) {
      setSelectedUsers([]);
      return;
    }
    setPendingDelete({ users: targets, bulk: true });
  };

  const confirmDelete = async () => {
    const pending = pendingDelete;
    setPendingDelete(null);
    if (!pending || pending.users.length === 0) return;
    if (!pending.bulk) {
      deleteMutation.mutate(pending.users[0].id);
      return;
    }
    await bulkRun(pending.users, (u) => u.username, (u) => usersApi.delete(u.id), afterBulk, {
      title: t('UsersPage.bulk.deleteTitle'),
      description: tc('BulkDelete.allDeleted', { count: pending.users.length }),
    });
  };

  // Columns
  const columns: DataTableColumn<UserAccount>[] = [
    {
      id: 'user',
      header: t('UsersPage.columns.user'),
      accessorFn: (u) => u.full_name || u.username,
      cell: (u) => (
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-full bg-primary/10 flex-shrink-0">
            <User className="h-5 w-5 text-primary" />
          </div>
          <div className="min-w-0">
            <div title={u.full_name || u.username} className="font-medium truncate">{u.full_name || u.username}</div>
            <div title={u.email} className="text-sm text-muted-foreground truncate">{u.email}</div>
            {withoutOrganization(u) && <div className="text-xs text-warning">{t('UsersPage.status.noOrganization')}</div>}
          </div>
        </div>
      ),
    },
    {
      id: 'role',
      header: t('UsersPage.columns.role'),
      accessorKey: 'role',
      cell: (u) => (
        <span className="inline-flex items-center gap-1 text-sm">
          <Shield className="h-3.5 w-3.5 text-muted-foreground" />
          {ROLE_LABEL_KEYS[u.role] ? t(`UsersPage.${ROLE_LABEL_KEYS[u.role]}`) : u.role}
        </span>
      ),
    },
    {
      id: 'status',
      header: t('UsersPage.columns.status'),
      accessorFn: (u) => userStatusVariant(u, t).label,
      cell: (u) => {
        const { variant, label } = userStatusVariant(u, t);
        return <StatusBadge variant={variant}>{label}</StatusBadge>;
      },
    },
    {
      id: 'mfa',
      header: t('UsersPage.columns.mfa'),
      accessorFn: (u) => (u.mfa_enabled ? 'enabled' : 'disabled'),
      cell: (u) => (
        <span
          className={cn(
            'inline-flex items-center gap-1 text-sm',
            u.mfa_enabled ? 'text-success' : 'text-muted-foreground',
          )}
        >
          <Key className="h-4 w-4" />
          {u.mfa_enabled ? t('UsersPage.mfa.enabled') : t('UsersPage.mfa.disabled')}
        </span>
      ),
    },
    {
      id: 'last_login',
      header: t('UsersPage.columns.lastLogin'),
      accessorFn: (u) => u.last_login ?? '',
      cell: (u) => (
        <span className="text-sm text-muted-foreground">
          {formatRelativeTime(u.last_login, t)}
        </span>
      ),
    },
    {
      id: 'actions',
      header: '',
      sortable: false,
      cell: (u) => {
        const isOwn = u.id === currentUser?.id;
        const refused = !isOwn && !mayChangeAccount(currentUser?.role, u.role);
        return (
        <div className="flex justify-end" onClick={(e) => e.stopPropagation()}>
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button variant="ghost" size="icon" className="h-8 w-8" aria-label={t('UsersPage.actions.menuLabel', { name: u.username })}>
                <MoreHorizontal className="h-4 w-4" />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end">
              <DropdownMenuItem disabled={refused} onClick={() => setEditUser(u)}>
                <Edit className="mr-2 h-4 w-4" />
                {t('UsersPage.actions.edit')}
              </DropdownMenuItem>
              <DropdownMenuItem onClick={() => setSiteAccessUser(u)}>
                <MapPin className="mr-2 h-4 w-4" />
                {t('UsersPage.actions.manageSiteAccess')}
              </DropdownMenuItem>
              {/* 'Send Password Reset' removed, there is no admin-trigger reset
                  endpoint (the only reset flow is the public self-service
                  /auth/password/reset-request, which an admin cannot invoke on a
                  user's behalf). Wiring it would fake an action that can't run. */}
              {!u.is_active ? (
                <DropdownMenuItem disabled={toggleActiveMutation.isPending || refused} onClick={() => toggleActiveMutation.mutate({ id: u.id, is_active: true })}>
                  <Unlock className="mr-2 h-4 w-4" />
                  {t('UsersPage.actions.enableAccount')}
                </DropdownMenuItem>
              ) : (
                <DropdownMenuItem disabled={toggleActiveMutation.isPending || isOwn || refused} onClick={() => toggleActiveMutation.mutate({ id: u.id, is_active: false })}>
                  <Lock className="mr-2 h-4 w-4" />
                  {t('UsersPage.actions.disableAccount')}
                </DropdownMenuItem>
              )}
              <DropdownMenuSeparator />
              <DropdownMenuItem
                className="text-destructive focus:text-destructive"
                disabled={isOwn || refused}
                onClick={() => setPendingDelete({ users: [u], bulk: false })}
              >
                <Trash2 className="mr-2 h-4 w-4" />
                {t('UsersPage.actions.delete')}
              </DropdownMenuItem>
              {(isOwn || refused) && (
                <p className="max-w-56 px-2 py-1.5 text-xs text-muted-foreground">
                  {isOwn ? t('UsersPage.ownAccount.reason') : t('UsersPage.roleNotBelow.reason')}
                </p>
              )}
            </DropdownMenuContent>
          </DropdownMenu>
        </div>
        );
      },
    },
  ];

  if (isLoadingError) {
    return (
      <div className="space-y-6">
        <PageHeader
          icon={Users}
          title={t('UsersPage.header.title')}
          description={t('UsersPage.header.description')}
        />
        <ErrorState
          message={getApiErrorMessage(error, t('UsersPage.loadError'))}
          onRetry={() => refetch()}
        />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <PageHeader
        icon={Users}
        title={t('UsersPage.header.title')}
        description={t('UsersPage.header.description')}
        onRefresh={() => refetch()}
        refreshing={isLoading}
        secondaryActions={[
          { label: t('UsersPage.header.export'), icon: Download, onClick: handleExport, disabled: filteredUsers.length === 0 },
        ]}
        primaryAction={{
          label: t('UsersPage.header.addUser'),
          icon: UserPlus,
          onClick: () => setAddOpen(true),
          hidden: assignableRoles.length === 0,
        }}
      />
      <StaleReadBanner show={isRefetchError} updatedAt={dataUpdatedAt} onRetry={() => void refetch()} />

      {/* Stats */}
      <StatsGrid
        columns={4}
        isLoading={isLoading}
        stats={[
          {
            title: t('UsersPage.stats.totalUsers'),
            value: stats.total,
            icon: Users,
            variant: 'default',
            description: t('UsersPage.stats.registeredAccounts'),
          },
          {
            title: t('UsersPage.stats.active'),
            value: stats.active,
            icon: CheckCircle,
            variant: 'success',
            description:
              stats.total > 0
                ? t('UsersPage.stats.percentActive', { percent: Math.round((stats.active / stats.total) * 100) })
                : t('UsersPage.stats.noUsers'),
          },
          {
            title: t('UsersPage.stats.administrators'),
            value: stats.admins,
            icon: Shield,
            variant: 'info',
            description: t('UsersPage.stats.orgSuperAdmins'),
          },
          {
            title: t('UsersPage.stats.mfaEnabled'),
            value: stats.mfaEnabled,
            icon: Key,
            variant: 'success',
            description:
              stats.total > 0
                ? t('UsersPage.stats.percentSecured', { percent: Math.round((stats.mfaEnabled / stats.total) * 100) })
                : t('UsersPage.stats.noUsers'),
          },
        ]}
      />

      {/* Toolbar */}
      <PageToolbar>
        <SearchBar
          value={searchQuery}
          resultCount={filteredUsers.length}
          resultsPending={isLoading}
          onChange={setSearchQuery}
          placeholder={t('UsersPage.toolbar.searchPlaceholder')}
          className="w-full sm:w-auto"
        />
        <Select value={roleFilter} onValueChange={setRoleFilter}>
          <SelectTrigger aria-label={t('common:filterLabels.role')} className="w-full sm:w-auto sm:min-w-[160px]">
            <SelectValue placeholder={t('UsersPage.toolbar.allRoles')} />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{t('UsersPage.toolbar.allRoles')}</SelectItem>
            <SelectItem value="super_admin">{t('UsersPage.roles.super_admin')}</SelectItem>
            {has('admin') && <SelectItem value="admin">{t('UsersPage.roles.admin')}</SelectItem>}
            <SelectItem value="org_admin">{t('UsersPage.roles.org_admin')}</SelectItem>
            <SelectItem value="site_admin">{t('UsersPage.roles.site_admin')}</SelectItem>
            <SelectItem value="operator">{t('UsersPage.roles.operator')}</SelectItem>
            <SelectItem value="viewer">{t('UsersPage.roles.viewer')}</SelectItem>
            {has('guest') && <SelectItem value="guest">{t('UsersPage.roles.guest')}</SelectItem>}
          </SelectContent>
        </Select>
        <Select value={statusFilter} onValueChange={setStatusFilter}>
          <SelectTrigger aria-label={t('common:filterLabels.status')} className="w-full sm:w-auto sm:min-w-[160px]">
            <SelectValue placeholder={t('UsersPage.toolbar.allStatuses')} />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{t('UsersPage.toolbar.allStatuses')}</SelectItem>
            <SelectItem value="active">{t('UsersPage.status.active')}</SelectItem>
            <SelectItem value="pending">{t('UsersPage.status.pending')}</SelectItem>
            <SelectItem value="inactive">{t('UsersPage.status.inactive')}</SelectItem>
          </SelectContent>
        </Select>
        {hasActiveFilters && (
          <Button variant="ghost" size="sm" onClick={handleClearFilters}>
            {t('UsersPage.toolbar.clearFilters')}
          </Button>
        )}
      </PageToolbar>

      <ListCapNote shown={users.length} total={data?.total} />

      {/* Table */}
      <DataTable
        data={filteredUsers} searchQuery={searchQuery}
        columns={columns}
        isLoading={isLoading}
        selectable
        onSelectionChange={setSelectedUsers}
        selectedRows={selectedUsers}
        searchable={false}
        itemName={t('UsersPage.itemNamePlural')}
        getRowId={(u) => u.id}
        getRowLabel={(u) => u.full_name || u.username}
      />

      {/* Bulk actions */}
      <BulkActionsBar
        selectedCount={selectedUsers.length}
        itemName={t('UsersPage.itemNameSingular')}
        onClear={() => setSelectedUsers([])}
        actions={[
          // 'Send Invite' removed, there is no invite endpoint to back it.
          {
            label: t('UsersPage.bulk.disable'),
            icon: XCircle,
            onClick: handleBulkDisable,
          },
          {
            label: t('UsersPage.bulk.delete'),
            icon: Trash2,
            variant: 'destructive',
            onClick: handleBulkDelete,
          },
        ]}
      />

      {/* Add User Dialog */}
      <AddUserDialog
        open={addOpen}
        onOpenChange={setAddOpen}
        assignableRoles={assignableRoles}
        showOrgSelector={isSuperAdmin}
        organizations={organizationsQuery.data ?? []}
        organizationsRead={organizationsQuery}
        onAdd={(d) =>
          createMutation.mutateAsync({
            ...d,
            // org_admins (and other non-super callers) can only create users in
            // their own org, the backend 403s otherwise, so default it here.
            organization_id: isSuperAdmin
              ? d.organization_id
              : (currentUser?.organization_id ?? undefined),
          })
        }
      />

      {/* Edit User Dialog */}
      {editUser && (
        <EditUserDialog
          user={editUser}
          open
          onOpenChange={(v) => !v && setEditUser(null)}
          assignableRoles={assignableRoles}
          roleLocked={!mayChangeRole(currentUser?.role, editUser.role)}
          isSelf={editUser.id === currentUser?.id}
          // One that is switched off is refused.
          organizations={joins ? (organizationsQuery.data ?? []).filter((o) => o.is_active !== false) : undefined}
          organizationsRead={organizationsQuery}
          onSave={(id, values) => updateMutation.mutateAsync({ id, values })}
        />
      )}

      {/* Delete confirmation (single and bulk) */}
      <AlertDialog open={pendingDelete !== null} onOpenChange={(open) => !open && setPendingDelete(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {pendingDelete && pendingDelete.users.length > 1
                ? t('UsersPage.deleteDialog.titleMany', { count: pendingDelete.users.length })
                : t('UsersPage.deleteDialog.titleOne')}
            </AlertDialogTitle>
            <AlertDialogDescription asChild>
              <div className="space-y-2">
                <p>
                  {pendingDelete && pendingDelete.users.length > 1
                    ? t('UsersPage.deleteDialog.descriptionMany', { count: pendingDelete.users.length })
                    : t('UsersPage.actions.deleteConfirm', {
                        name: pendingDelete?.users[0]?.username || pendingDelete?.users[0]?.email || '',
                      })}
                </p>
                {pendingDelete && pendingDelete.users.length > 1 && (
                  <ul className="max-h-40 list-disc space-y-0.5 overflow-y-auto pl-5 text-foreground">
                    {pendingDelete.users.slice(0, 10).map((u) => (
                      <li key={u.id} className="wrap-anywhere">{u.username || u.email}</li>
                    ))}
                    {pendingDelete.users.length > 10 && (
                      <li className="list-none text-muted-foreground">
                        {t('UsersPage.deleteDialog.more', { count: pendingDelete.users.length - 10 })}
                      </li>
                    )}
                  </ul>
                )}
              </div>
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('UsersPage.deleteDialog.cancel')}</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => void confirmDelete()}
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
            >
              {pendingDelete && pendingDelete.users.length > 1
                ? t('UsersPage.deleteDialog.confirmMany', { count: pendingDelete.users.length })
                : t('UsersPage.actions.delete')}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Site Access Dialog */}
      {siteAccessUser && (
        <SiteAccessDialog
          user={siteAccessUser}
          orgId={currentUser?.organization_id ?? null}
          open
          onOpenChange={(v) => !v && setSiteAccessUser(null)}
        />
      )}
    </div>
  );
}

export default UsersPage;
