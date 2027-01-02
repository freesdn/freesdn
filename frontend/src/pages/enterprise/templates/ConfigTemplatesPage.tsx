// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN Enterprise · Config Templates CRUD
 *
 * Full template management with scope-based filtering, JSON config editing,
 * and preview of template hierarchy resolution.
 */

import { useState, useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { z } from 'zod';
import { typedNumber } from '@/lib/typedNumber';
import {
  FileCode2,
  Plus,
  Pencil,
  Trash2,
  Filter,
  Building2,
  Layers,
  Server,
  Eye,
  Copy,
} from 'lucide-react';
import { formatCount } from '@/lib/formatLocale';
import { useMayWrite, useMayWriteAt, useSiteLimited, ViewOnlyNote } from '@/components/auth/writeAccess';
import { PageHeader, PageToolbar } from '@/components/layout';
import { StatsGrid } from '@/components/ui/stats-grid';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Input } from '@/components/ui/input';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { FormDialog } from '@/components/ui/form-dialog';
import { FormControl, FormField, FormItem, FormLabel, FormMessage } from '@/components/ui/form';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import { StatusBadge } from '@/components/ui/status-indicator';
import { TypeBadge, typeLabel } from '@/components/ui/type-badge';
import { BulkActionsBar } from '@/components/ui/bulk-actions-bar';
import { ErrorState, StaleReadBanner } from '@/components/ui/empty-state';
import { SearchBar } from '@/components/ui/search-bar';
import { enterpriseApi, type ConfigTemplate } from '@/lib/api';
import { changedChoice, changedDescription } from '@/lib/changedDescription';
import { useBulkRun } from '@/hooks/useBulkRun';
import { useToast } from '@/hooks/use-toast';
import { useConfirm } from '@/hooks';
import { getApiErrorMessage } from '@/lib/api/errors';
import { jsonProblem, pasteOverEmpty, readJson } from '@/lib/jsonText';
import { useRememberedState } from '@/hooks/useRememberedState';
import { RecordsOnlyNote } from '../components/RecordsOnlyNote';
import { ScopeTargetSelect } from '../components/ScopeTargetSelect';

const SCOPE_ICONS: Record<string, React.ElementType> = {
  organization: Building2,
  site_group: Layers,
  site: Building2,
  device_group: Server,
};

/** The most templates the server gives in one answer. */
const TEMPLATES_READ = 500;

export default function ConfigTemplatesPage() {
  const { t } = useTranslation('enterprise');
  const { toast } = useToast();
  const confirm = useConfirm();
  const scopeLabel = (scope?: string) =>
    scope ? t(`ConfigTemplatesPage.scopes.${scope}`, { defaultValue: scope }) : '';
  const [showCreateDialog, setShowCreateDialog] = useState(false);
  const [editingTemplate, setEditingTemplate] = useState<ConfigTemplate | null>(null);
  const [viewingTemplate, setViewingTemplate] = useState<ConfigTemplate | null>(null);
  const [filterScope, setFilterScope] = useRememberedState<string>('filterScope', 'all');
  const [search, setSearch] = useState('');
  const [selectedTemplates, setSelectedTemplates] = useState<ConfigTemplate[]>([]);
  const queryClient = useQueryClient();

  // Schema validates name + JSON-parseable config payload (cross-field).
  const templateSchema = z
    .object({
      name: z.string().trim().min(1, t('ConfigTemplatesPage.validation.nameRequired')),
      description: z.string(),
      scope: z.enum(['organization', 'site_group', 'site', 'device_group']),
      scope_id: z.string(),
      device_type: z.string(),
      config: z.string(),
      priority: typedNumber((n) => n.int().min(0).max(999)),
    })
    .superRefine((data, ctx) => {
      if (data.scope !== 'organization' && !data.scope_id) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['scope_id'],
          message: t('ConfigTemplatesPage.validation.targetRequired'),
        });
      }
      const problem = jsonProblem(data.config, 'object');
      if (problem) ctx.addIssue({ code: z.ZodIssueCode.custom, path: ['config'], message: problem });
    });
  type TemplateFormValues = z.infer<typeof templateSchema>;

  // The server refuses an account that is limited to some sites a template for the organization or for a site group.
  const siteLimited = useSiteLimited();
  const templateDefaults: TemplateFormValues = editingTemplate
    ? {
        name: editingTemplate.name,
        description: editingTemplate.description ?? '',
        scope: editingTemplate.scope,
        scope_id: editingTemplate.scope_id ?? '',
        device_type: editingTemplate.device_type ?? '',
        config: JSON.stringify(editingTemplate.config, null, 2),
        priority: editingTemplate.priority,
      }
    : {
        name: '',
        description: '',
        scope: siteLimited ? 'site' : 'organization',
        scope_id: '',
        device_type: '',
        config: '{}',
        priority: 100,
      };

  const { data: templates, isLoading, error: failure, isLoadingError, isRefetchError, dataUpdatedAt, refetch } = useQuery({
    // As many as the server gives (its default is 100), and the scope filter in the page: the cards count them all.
    queryKey: ['enterprise', 'templates'],
    queryFn: () => enterpriseApi.listTemplates({ limit: TEMPLATES_READ }).then(r => r.data),
  });

  // Centralised error helper, the 3 mutations below previously had no
  // ``onError`` so a 4xx from the backend left the form closed and the
  // user assumed success. Surface the server detail via toast.
  const errToast = (title: string) => (err: unknown) => {
    const detail = getApiErrorMessage(err, t('ConfigTemplatesPage.errors.unknown'));
    toast({ variant: 'destructive', title, description: String(detail) });
  };

  // The server's own rule for every template change (enterprise.py).
  const mayWrite = useMayWrite('config:write');
  // A template for one site takes "write" at that site as well.
  const mayWriteAt = useMayWriteAt();
  const mayChange = (row: ConfigTemplate) =>
    mayWriteAt('config:write', row.scope === 'site' ? row.scope_id : null) &&
    !(siteLimited && (row.scope === 'organization' || row.scope === 'site_group'));

  const createMutation = useMutation({
    mutationFn: (data: Parameters<typeof enterpriseApi.createTemplate>[0]) =>
      enterpriseApi.createTemplate(data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['enterprise', 'templates'] });
      setShowCreateDialog(false);
    },
    onError: errToast(t('ConfigTemplatesPage.errors.createFailed')),
  });

  const updateMutation = useMutation({
    mutationFn: ({ id, data }: { id: string; data: Partial<ConfigTemplate> }) =>
      enterpriseApi.updateTemplate(id, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['enterprise', 'templates'] });
      setEditingTemplate(null);
    },
    onError: errToast(t('ConfigTemplatesPage.errors.updateFailed')),
  });

  const bulkRun = useBulkRun();
  const templatesChanged = () => queryClient.invalidateQueries({ queryKey: ['enterprise', 'templates'] });
  const deleteMutation = useMutation({
    mutationFn: (id: string) => enterpriseApi.deleteTemplate(id),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['enterprise', 'templates'] }),
    onError: errToast(t('ConfigTemplatesPage.errors.deleteFailed')),
  });

  function openEdit(t: ConfigTemplate) {
    setEditingTemplate(t);
  }

  const allTemplates = useMemo(() => templates ?? [], [templates]);
  const filtered = useMemo(() => {
    return allTemplates.filter(t =>
      (filterScope === 'all' || t.scope === filterScope)
      && (!search || t.name.toLowerCase().includes(search.toLowerCase())
        || t.description?.toLowerCase().includes(search.toLowerCase())),
    );
  }, [allTemplates, search, filterScope]);

  // The server names no total: a full answer may be a cut one, so the cards say "500+" and the list says why.
  const cut = allTemplates.length >= TEMPLATES_READ;
  const counted = (n: number) => (cut ? `${formatCount(n)}+` : n);
  const byScope = allTemplates.reduce(
    (acc, t) => {
      acc[t.scope] = (acc[t.scope] || 0) + 1;
      return acc;
    },
    {} as Record<string, number>,
  );

  const hasActiveFilters = search !== '' || filterScope !== 'all';

  const columns: DataTableColumn<ConfigTemplate>[] = [
    {
      id: 'name',
      header: t('ConfigTemplatesPage.columns.name'),
      accessorKey: 'name',
      cell: (row) => (
        <div>
          <span className="font-medium text-foreground">{row.name}</span>
          {row.description && <p title={row.description} className="text-xs text-muted-foreground mt-0.5 truncate max-w-xs">{row.description}</p>}
        </div>
      ),
      sortable: true,
    },
    {
      id: 'scope',
      header: t('ConfigTemplatesPage.columns.scope'),
      accessorKey: 'scope',
      cell: (row) => {
        const Icon = SCOPE_ICONS[row.scope] ?? Layers;
        return (
          <div className="flex items-center gap-2">
            <Icon className="h-4 w-4 text-muted-foreground" />
            <span>{scopeLabel(row.scope)}</span>
          </div>
        );
      },
      sortable: true,
    },
    {
      id: 'device_type',
      header: t('ConfigTemplatesPage.columns.deviceType'),
      accessorKey: 'device_type',
      cell: (row) => row.device_type ? <TypeBadge type={row.device_type} /> : <span className="text-muted-foreground">{t('ConfigTemplatesPage.deviceType.all')}</span>,
    },
    {
      id: 'priority',
      header: t('ConfigTemplatesPage.columns.priority'),
      accessorKey: 'priority',
      cell: (row) => <span className="font-mono text-sm">{row.priority}</span>,
      sortable: true,
    },
    {
      id: 'status',
      header: t('ConfigTemplatesPage.columns.status'),
      accessorKey: 'is_active',
      cell: (row) => (
        <StatusBadge variant={row.is_active ? 'success' : 'neutral'}>
          {row.is_active ? t('ConfigTemplatesPage.status.active') : t('ConfigTemplatesPage.status.inactive')}
        </StatusBadge>
      ),
    },
    {
      id: 'actions',
      header: '',
      sortable: false,
      cell: (row) => (
        <div className="flex items-center gap-1 justify-end">
          <Button aria-label={t('common:viewNamed', { name: row.name })} variant="ghost" size="icon" className="h-8 w-8" onClick={() => setViewingTemplate(row)}>
            <Eye className="h-4 w-4" />
          </Button>
          <Button aria-label={t('common:editNamed', { name: row.name })} variant="ghost" size="icon" className="h-8 w-8" disabled={!mayChange(row)} onClick={() => openEdit(row)}>
            <Pencil className="h-4 w-4" />
          </Button>
          <Button aria-label={t('common:deleteNamed', { name: row.name })}
            variant="ghost"
            size="icon"
            className="h-8 w-8 text-destructive"
            disabled={!mayChange(row)}
            onClick={async () => {
              // The bulk Delete confirms but the row-level trash icon was a
              // single click = silent destroy. Mirror the bulk path so a
              // misclick can't lose a template.
              const ok = await confirm({
                title: t('ConfigTemplatesPage.confirm.deleteOne', { name: row.name }),
                description: t('ConfigTemplatesPage.confirm.deleteOneDescription'),
                items: [row.name],
                confirmLabel: t('ConfigTemplatesPage.confirm.deleteOneAction'),
                destructive: true,
              });
              if (ok) deleteMutation.mutate(row.id);
            }}
          >
            <Trash2 className="h-4 w-4" />
          </Button>
        </div>
      ),
    },
  ];

  if (isLoadingError) {
    return (
      <div className="space-y-6">
        <PageHeader icon={FileCode2} title={t('ConfigTemplatesPage.header.title')} description={t('ConfigTemplatesPage.header.descriptionShort')} />
        <ErrorState error={failure} message={t('ConfigTemplatesPage.errors.loadFailed')} onRetry={() => refetch()} />
      </div>
    );
  }

  const isDialogOpen = showCreateDialog || !!editingTemplate;

  return (
    <div className="space-y-6">
      <PageHeader
        icon={FileCode2}
        title={t('ConfigTemplatesPage.header.title')}
        description={t('ConfigTemplatesPage.header.description')}
        onRefresh={() => refetch()}
        refreshing={isLoading}
        primaryAction={{ label: t('ConfigTemplatesPage.actions.newTemplate'), icon: Plus, onClick: () => setShowCreateDialog(true), disabled: !mayWrite }}
      />
      <StaleReadBanner show={isRefetchError} updatedAt={dataUpdatedAt} onRetry={() => void refetch()} />

      <ViewOnlyNote show={!mayWrite} />

      <RecordsOnlyNote page="templates" />

      <StatsGrid
        columns={4}
        isLoading={isLoading}
        stats={[
          { title: t('ConfigTemplatesPage.stats.total.title'), value: counted(allTemplates.length), icon: FileCode2, variant: 'default', description: t('ConfigTemplatesPage.stats.total.description') },
          { title: t('ConfigTemplatesPage.stats.organization.title'), value: counted(byScope.organization ?? 0), icon: Building2, variant: 'default', description: t('ConfigTemplatesPage.stats.organization.description') },
          { title: t('ConfigTemplatesPage.stats.siteGroup.title'), value: counted(byScope.site_group ?? 0), icon: Layers, variant: 'default', description: t('ConfigTemplatesPage.stats.siteGroup.description') },
          { title: t('ConfigTemplatesPage.stats.siteDevice.title'), value: counted((byScope.site ?? 0) + (byScope.device_group ?? 0)), icon: Server, variant: 'default', description: t('ConfigTemplatesPage.stats.siteDevice.description') },
        ]}
      />

      <PageToolbar>
        <SearchBar
          value={search}
          resultCount={filtered.length}
          onChange={setSearch}
          placeholder={t('ConfigTemplatesPage.search.placeholder')}
          className="w-full sm:w-80"
        />
        <Select value={filterScope} onValueChange={setFilterScope}>
          <SelectTrigger aria-label={t('common:filterLabels.scope')} className="w-full sm:w-auto sm:min-w-[180px] sm:max-w-[280px]">
            <Filter className="h-4 w-4 mr-2 text-muted-foreground" />
            <SelectValue placeholder={t('ConfigTemplatesPage.filter.scopePlaceholder')} />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{t('ConfigTemplatesPage.filter.allScopes')}</SelectItem>
            <SelectItem value="organization">{t('ConfigTemplatesPage.scopes.organization')}</SelectItem>
            <SelectItem value="site_group">{t('ConfigTemplatesPage.scopes.site_group')}</SelectItem>
            <SelectItem value="site">{t('ConfigTemplatesPage.scopes.site')}</SelectItem>
            <SelectItem value="device_group">{t('ConfigTemplatesPage.scopes.device_group')}</SelectItem>
          </SelectContent>
        </Select>
        {hasActiveFilters && (
          <Button variant="ghost" size="sm" onClick={() => { setSearch(''); setFilterScope('all'); }}>
            {t('ConfigTemplatesPage.actions.clearFilters')}
          </Button>
        )}
      </PageToolbar>

      {cut && (
        <p role="note" className="text-sm text-muted-foreground">
          {t('common:ListCapNote.first', { shown: formatCount(allTemplates.length) })}
        </p>
      )}

      <DataTable
        data={filtered} searchQuery={search}
        columns={columns}
        isLoading={isLoading}
        selectable={mayWrite}
        onSelectionChange={setSelectedTemplates}
        selectedRows={selectedTemplates}
        getRowLabel={(r) => r.name}
        searchable={false}
        paginated
        defaultPageSize={25}
        itemName={t('ConfigTemplatesPage.tableItemName')}
        getRowId={(r) => r.id}
      />

      <BulkActionsBar
        selectedCount={selectedTemplates.length}
        onClear={() => setSelectedTemplates([])}
        actions={[
          {
            label: t('ConfigTemplatesPage.bulk.duplicate'),
            icon: Copy,
            onClick: () => {
              // Cloned by the server: only it has the real config, this page has "***REDACTED***" in its place.
              void bulkRun(selectedTemplates, (tpl) => tpl.name, (tpl) => enterpriseApi.duplicateTemplate(tpl.id), templatesChanged);
              setSelectedTemplates([]);
            },
          },
          {
            label: t('ConfigTemplatesPage.bulk.delete'),
            icon: Trash2,
            variant: 'destructive',
            onClick: async () => {
              const ok = await confirm({
                title: t('ConfigTemplatesPage.confirm.deleteMany', { count: selectedTemplates.length }),
                description: t('ConfigTemplatesPage.confirm.deleteManyDescription'),
                count: selectedTemplates.length,
                items: selectedTemplates.map((tpl) => tpl.name),
                confirmLabel: t('ConfigTemplatesPage.confirm.deleteManyAction'),
                destructive: true,
              });
              if (ok) {
                void bulkRun(selectedTemplates, (tpl) => tpl.name, (tpl) => enterpriseApi.deleteTemplate(tpl.id), templatesChanged);
                setSelectedTemplates([]);
              }
            },
          },
        ]}
      />

      {/* Create / Edit Dialog */}
      <FormDialog<TemplateFormValues>
        open={isDialogOpen}
        onOpenChange={(open) => {
          if (!open) {
            setShowCreateDialog(false);
            setEditingTemplate(null);
          }
        }}
        title={editingTemplate ? t('ConfigTemplatesPage.dialog.editTitle') : t('ConfigTemplatesPage.dialog.createTitle')}
        description={t('ConfigTemplatesPage.dialog.description')}
        schema={templateSchema}
        defaultValues={templateDefaults}
        submitLabel={editingTemplate ? t('ConfigTemplatesPage.dialog.saveChanges') : t('ConfigTemplatesPage.dialog.createSubmit')}
        contentClassName="max-w-2xl max-h-[90vh] overflow-y-auto"
        onSubmit={async (values) => {
          // eslint-disable-next-line @typescript-eslint/no-explicit-any
          const config: Record<string, any> = readJson(values.config); // schema-validated
          // An organization template has no target: the server refuses one.
          const scopeId = values.scope === 'organization' ? '' : values.scope_id;
          const payload = {
            name: values.name,
            description: editingTemplate
              ? changedDescription(values.description, editingTemplate.description)
              : values.description || undefined,
            scope: values.scope,
            scope_id: scopeId || undefined,
            device_type: values.device_type || undefined,
            config,
            priority: values.priority,
          };
          if (editingTemplate) {
            // "All device types" and an emptied scope id are sent as null; left out, the server keeps the old value.
            await updateMutation.mutateAsync({
              id: editingTemplate.id,
              data: {
                ...payload,
                scope_id: changedChoice(scopeId, editingTemplate.scope_id),
                device_type: changedChoice(values.device_type, editingTemplate.device_type),
              },
            });
          } else {
            await createMutation.mutateAsync(payload);
          }
        }}
      >
        {(form) => {
          const scope = form.watch('scope');
          return (
          <>
            <div className="grid gap-4 md:grid-cols-2">
              <FormField
                control={form.control}
                name="name"
                render={({ field }) => (
                  <FormItem>
                    <FormLabel>{t('ConfigTemplatesPage.form.name')}</FormLabel>
                    <FormControl>
                      <Input placeholder={t('ConfigTemplatesPage.form.namePlaceholder')} {...field} />
                    </FormControl>
                    <FormMessage />
                  </FormItem>
                )}
              />
              <FormField
                control={form.control}
                name="priority"
                render={({ field }) => (
                  <FormItem>
                    <FormLabel>{t('ConfigTemplatesPage.form.priority')}</FormLabel>
                    <FormControl>
                      <Input type="number" min={0} max={999} {...field} />
                    </FormControl>
                    <FormMessage />
                  </FormItem>
                )}
              />
            </div>

            <FormField
              control={form.control}
              name="description"
              render={({ field }) => (
                <FormItem>
                  <FormLabel>{t('ConfigTemplatesPage.form.description')}</FormLabel>
                  <FormControl>
                    <Input placeholder={t('ConfigTemplatesPage.form.descriptionPlaceholder')} {...field} />
                  </FormControl>
                  <FormMessage />
                </FormItem>
              )}
            />

            <div className="grid gap-4 md:grid-cols-3">
              <FormField
                control={form.control}
                name="scope"
                render={({ field }) => (
                  <FormItem>
                    <FormLabel>{t('ConfigTemplatesPage.form.scope')}</FormLabel>
                    <Select
                      value={field.value}
                      onValueChange={(v) => {
                        field.onChange(v);
                        form.setValue('scope_id', '');
                        form.clearErrors('scope_id');
                      }}
                    >
                      <FormControl>
                        <SelectTrigger><SelectValue /></SelectTrigger>
                      </FormControl>
                      <SelectContent>
                        <SelectItem value="organization" disabled={siteLimited}>{t('ConfigTemplatesPage.scopes.organization')}</SelectItem>
                        <SelectItem value="site_group" disabled={siteLimited}>{t('ConfigTemplatesPage.scopes.site_group')}</SelectItem>
                        <SelectItem value="site">{t('ConfigTemplatesPage.scopes.site')}</SelectItem>
                        <SelectItem value="device_group">{t('ConfigTemplatesPage.scopes.device_group')}</SelectItem>
                      </SelectContent>
                    </Select>
                    <FormMessage />
                  </FormItem>
                )}
              />
              {scope !== 'organization' && (
                <FormField
                  control={form.control}
                  name="scope_id"
                  render={({ field }) => (
                    <FormItem>
                      <FormLabel>{scopeLabel(scope)}</FormLabel>
                      <FormControl>
                        <ScopeTargetSelect
                          key={scope}
                          kind={scope}
                          value={field.value}
                          onChange={(id) => { field.onChange(id); form.clearErrors('scope_id'); }}
                          label={scopeLabel(scope)}
                        />
                      </FormControl>
                      <FormMessage />
                    </FormItem>
                  )}
                />
              )}
              <FormField
                control={form.control}
                name="device_type"
                render={({ field }) => (
                  <FormItem>
                    <FormLabel>{t('ConfigTemplatesPage.form.deviceType')}</FormLabel>
                    <Select
                      value={field.value || '_all'}
                      onValueChange={(v) => field.onChange(v === '_all' ? '' : v)}
                    >
                      <FormControl>
                        <SelectTrigger><SelectValue /></SelectTrigger>
                      </FormControl>
                      <SelectContent>
                        <SelectItem value="_all">{t('ConfigTemplatesPage.deviceTypes.all')}</SelectItem>
                        <SelectItem value="access_point">{t('ConfigTemplatesPage.deviceTypes.accessPoint')}</SelectItem>
                        <SelectItem value="switch">{t('ConfigTemplatesPage.deviceTypes.switch')}</SelectItem>
                        <SelectItem value="router">{t('ConfigTemplatesPage.deviceTypes.router')}</SelectItem>
                        <SelectItem value="gateway">{t('ConfigTemplatesPage.deviceTypes.gateway')}</SelectItem>
                        {/* A template made through the API may be for another type: the field was empty then. */}
                        {editingTemplate?.device_type && !['access_point', 'switch', 'router', 'gateway'].includes(editingTemplate.device_type) && (
                          <SelectItem value={editingTemplate.device_type}>{typeLabel(editingTemplate.device_type)}</SelectItem>
                        )}
                      </SelectContent>
                    </Select>
                    <FormMessage />
                  </FormItem>
                )}
              />
            </div>

            <FormField
              control={form.control}
              name="config"
              render={({ field }) => (
                <FormItem>
                  <FormLabel>{t('ConfigTemplatesPage.form.config')}</FormLabel>
                  <FormControl>
                    <textarea
                      className="w-full h-64 font-mono text-sm bg-background border border-border rounded-lg p-3 resize-y focus:outline-none focus:ring-2 focus:ring-primary"
                      spellCheck={false}
                      onPaste={pasteOverEmpty}
                      {...field}
                    />
                  </FormControl>
                  <FormMessage />
                </FormItem>
              )}
            />
          </>
          );
        }}
      </FormDialog>

      {/* View Dialog */}
      <Dialog open={!!viewingTemplate} onOpenChange={open => { if (!open) setViewingTemplate(null); }}>
        <DialogContent className="max-w-2xl max-h-[80vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle>{viewingTemplate?.name}</DialogTitle>
            <DialogDescription>{viewingTemplate?.description}</DialogDescription>
          </DialogHeader>
          <div className="space-y-3 py-4">
            <div className="flex items-center gap-4 flex-wrap">
              <Badge variant="outline">{scopeLabel(viewingTemplate?.scope)}</Badge>
              {viewingTemplate?.device_type && <TypeBadge type={viewingTemplate.device_type} />}
              <Badge variant="outline">{t('ConfigTemplatesPage.view.priority', { priority: viewingTemplate?.priority })}</Badge>
              <StatusBadge variant={viewingTemplate?.is_active ? 'success' : 'neutral'}>
                {viewingTemplate?.is_active ? t('ConfigTemplatesPage.status.active') : t('ConfigTemplatesPage.status.inactive')}
              </StatusBadge>
            </div>
            <pre className="bg-muted rounded-lg p-4 text-sm font-mono overflow-auto max-h-96">
              {JSON.stringify(viewingTemplate?.config, null, 2)}
            </pre>
          </div>
        </DialogContent>
      </Dialog>
    </div>
  );
}
