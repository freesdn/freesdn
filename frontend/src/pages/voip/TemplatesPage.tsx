// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN · Config Templates Page
 *
 * CRUD for provisioning config templates with:
 *  - Template list / DataTable
 *  - Create / Edit dialog with SIP, network, custom settings JSON
 *  - Vendor / model targeting
 */
/* eslint-disable @typescript-eslint/no-explicit-any */

import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { useSiteStore } from '@/stores/siteStore';
import { useSiteAtOpening } from '@/hooks/useSiteAtOpening';
import {
  FileText, Plus, Pencil, Trash2, Copy, Settings, AlertTriangle,
  Loader2,
} from 'lucide-react';
import { useMayWrite, useMayWriteAt, ViewOnlyNote } from '@/components/auth/writeAccess';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import {
  Dialog, DialogContent, DialogDescription, DialogFooter,
  DialogHeader, DialogTitle,
} from '@/components/ui/dialog';
import {
  Select, SelectContent, SelectItem, SelectTrigger, SelectValue,
} from '@/components/ui/select';
import {
  DropdownMenu, DropdownMenuContent, DropdownMenuItem,
  DropdownMenuTrigger, DropdownMenuSeparator,
} from '@/components/ui/dropdown-menu';
import { voipApi } from '@/lib/api';
import { PageHeader } from '@/components/layout';
import { useToast } from '@/hooks/use-toast';
import { useConfirm } from '@/hooks';
import { VendorLabel, formatTimeAgo } from './components';
import type { ConfigTemplate } from './types';
import { getApiErrorMessage } from '@/lib/api/errors';
import { jsonProblem, pasteOverEmpty, readJson } from '@/lib/jsonText';
import { useMinuteTick } from '@/hooks/useMinuteTick';
import { everyPhoneTemplate } from './voipQueries';

interface TemplateForm {
  name: string;
  description: string;
  vendor: string;
  model_pattern: string;
  is_default: boolean;
  sip_settings: string;
  network_settings: string;
}

const emptyForm: TemplateForm = {
  name: '',
  description: '',
  vendor: 'grandstream',
  model_pattern: '',
  is_default: false,
  sip_settings: '{}',
  network_settings: '{}',
};

export default function TemplatesPage() {
  // Relative times ("5m ago") move on with the clock.
  useMinuteTick();
  const { t } = useTranslation('voip');
  // The server's own rule for every change here (modules/voip/api.py).
  const mayWrite = useMayWrite('voip.manage_phones');
  // A row goes by its own site; a copy is made at the site of its original.
  const mayWriteAt = useMayWriteAt();
  const confirm = useConfirm();
  const queryClient = useQueryClient();
  const { toast } = useToast();

  const [showDialog, setShowDialog] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  // The template a new one is a copy of: the form shows only some of its settings, Save sends the rest too.
  const [copyOf, setCopyOf] = useState<ConfigTemplate | null>(null);
  const [form, setForm] = useState<TemplateForm>({ ...emptyForm });

  // Site context
  const selectedSiteId = useSiteStore((s) => s.selectedSiteId);
  const newTemplateSite = useSiteAtOpening(showDialog);

  // ── Queries ──

  const { data: templatesRes, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['voip-templates', { siteId: selectedSiteId }],
    queryFn: () => everyPhoneTemplate(selectedSiteId),
    staleTime: 30_000,
  });

  const templates: ConfigTemplate[] = templatesRes?.data?.items ?? [];

  // ── Mutations ──

  const createMutation = useMutation({
    mutationFn: (data: any) => voipApi.createTemplate(data),
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ['voip-templates'] }); closeDialog(); },
    onError: (err: any) => { toast({ title: t('VoipTemplatesPage.toast.errorTitle'), description: getApiErrorMessage(err, t('VoipTemplatesPage.toast.createFailed')), variant: 'destructive' }); },
  });

  const updateMutation = useMutation({
    mutationFn: ({ id, data }: { id: string; data: any }) => voipApi.updateTemplate(id, data),
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ['voip-templates'] }); closeDialog(); },
    onError: (err: any) => { toast({ title: t('VoipTemplatesPage.toast.errorTitle'), description: getApiErrorMessage(err, t('VoipTemplatesPage.toast.updateFailed')), variant: 'destructive' }); },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => voipApi.deleteTemplate(id),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['voip-templates'] }),
    onError: (err: any) => { toast({ title: t('VoipTemplatesPage.toast.errorTitle'), description: getApiErrorMessage(err, t('VoipTemplatesPage.toast.deleteFailed')), variant: 'destructive' }); },
  });

  // ── Helpers ──

  function openCreate() {
    setEditingId(null);
    setCopyOf(null);
    setForm({ ...emptyForm });
    setShowDialog(true);
  }

  function openEdit(t: ConfigTemplate) {
    setEditingId(t.id);
    setCopyOf(null);
    setForm({
      name: t.name,
      description: t.description || '',
      vendor: t.vendor || 'grandstream',
      model_pattern: t.model_pattern || '',
      is_default: t.is_default ?? false,
      sip_settings: JSON.stringify(t.sip_settings || {}, null, 2),
      network_settings: JSON.stringify(t.network_settings || {}, null, 2),
    });
    setShowDialog(true);
  }

  function closeDialog() {
    setShowDialog(false);
    setEditingId(null);
    setForm({ ...emptyForm });
  }

  function handleSave() {
    // On an edit an emptied description or model pattern is sent empty, which the server stores as cleared; leaving
    // it out kept the old value while the dialog closed as saved.
    const optional = (v: string) => (editingId ? v.trim() : v.trim() || undefined);
    const payload = {
      name: form.name,
      description: optional(form.description),
      vendor: form.vendor,
      model_pattern: optional(form.model_pattern),
      is_default: form.is_default,
      sip_settings: readJson(form.sip_settings),
      network_settings: readJson(form.network_settings),
    };
    if (editingId) {
      updateMutation.mutate({ id: editingId, data: payload });
    } else {
      createMutation.mutate({
        ...(copyOf && {
          provisioning_settings: copyOf.provisioning_settings,
          feature_settings: copyOf.feature_settings,
          line_key_settings: copyOf.line_key_settings,
          raw_overrides: copyOf.raw_overrides,
          firmware_version: copyOf.firmware_version ?? undefined,
        }),
        ...payload,
        site_id: copyOf?.site_id ?? newTemplateSite ?? undefined,
      });
    }
  }

  // ── Column Defs ──

  const columns: DataTableColumn<ConfigTemplate>[] = [
    {
      id: 'name',
      header: t('VoipTemplatesPage.columns.template'),
      cell: (row) => (
        <div className="flex flex-col">
          <div className="flex items-center gap-2">
            <span className="font-medium">{row.name}</span>
            {row.is_default && <Badge variant="secondary" className="text-xs">{t('VoipTemplatesPage.badges.default')}</Badge>}
          </div>
          {row.description && (
            <span title={row.description} className="text-xs text-muted-foreground truncate max-w-[300px]">{row.description}</span>
          )}
        </div>
      ),
      sortable: true,
    },
    {
      id: 'vendor',
      header: t('VoipTemplatesPage.columns.vendor'),
      cell: (row) => <VendorLabel vendor={row.vendor} />,
    },
    {
      id: 'model_pattern',
      header: t('VoipTemplatesPage.columns.modelPattern'),
      cell: (row) => <span className="text-sm font-mono">{row.model_pattern || '*'}</span>,
    },
    {
      id: 'phones_using',
      header: t('VoipTemplatesPage.columns.phones'),
      cell: (row) => <Badge variant="outline">{row.phones_count ?? 0}</Badge>,
    },
    {
      id: 'updated',
      header: t('VoipTemplatesPage.columns.updated'),
      cell: (row) => <span className="text-sm text-muted-foreground">{formatTimeAgo(row.updated_at)}</span>,
    },
    {
      id: 'actions',
      header: '',
      cell: (row) => (
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button aria-label={t('VoipTemplatesPage.actions.menuFor', { name: row.name })} title={t('VoipTemplatesPage.actions.menuFor', { name: row.name })} variant="ghost" size="icon" className="h-8 w-8">
              <Settings className="h-4 w-4" />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end">
            <DropdownMenuItem disabled={!mayWriteAt('voip.manage_phones', row.site_id)} onClick={() => openEdit(row)}>
              <Pencil className="h-4 w-4 mr-2" /> {t('VoipTemplatesPage.actions.edit')}
            </DropdownMenuItem>
            <DropdownMenuItem disabled={!mayWriteAt('voip.manage_phones', row.site_id)} onClick={() => {
              setEditingId(null);
              setCopyOf(row);
              setForm({
                ...emptyForm,
                name: t('VoipTemplatesPage.duplicateName', { name: row.name }),
                description: row.description || '',
                vendor: row.vendor || 'grandstream',
                model_pattern: row.model_pattern || '',
                sip_settings: JSON.stringify(row.sip_settings || {}, null, 2),
                network_settings: JSON.stringify(row.network_settings || {}, null, 2),
              });
              setShowDialog(true);
            }}>
              <Copy className="h-4 w-4 mr-2" /> {t('VoipTemplatesPage.actions.duplicate')}
            </DropdownMenuItem>
            <DropdownMenuSeparator />
            <DropdownMenuItem disabled={!mayWriteAt('voip.manage_phones', row.site_id) || deleteMutation.isPending} onClick={async () => {
              const ok = await confirm({
                title: t('VoipTemplatesPage.confirmDelete.title', { name: row.name }),
                description: t('VoipTemplatesPage.confirmDelete.description'),
                confirmLabel: t('VoipTemplatesPage.confirmDelete.action'),
                destructive: true,
              });
              if (ok) deleteMutation.mutate(row.id);
            }} className="text-destructive">
              <Trash2 className="h-4 w-4 mr-2" /> {t('VoipTemplatesPage.actions.delete')}
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      ),
    },
  ];

  const sipProblem = jsonProblem(form.sip_settings, 'object');
  const netProblem = jsonProblem(form.network_settings, 'object');
  const formValid = form.name.trim() && !sipProblem && !netProblem;

  return (
    <div className="space-y-6">
      <PageHeader
        icon={FileText}
        title={t('VoipTemplatesPage.header.title')}
        subtitle={t('VoipTemplatesPage.header.subtitle', { count: templatesRes ? templates.length : ('-' as unknown as number) })}
        onRefresh={() => refetch()}
        refreshing={isLoading}
        primaryAction={{ label: t('VoipTemplatesPage.actions.newTemplate'), icon: Plus, onClick: openCreate, disabled: !mayWrite }}
      />

      <ViewOnlyNote show={!mayWrite} />

      {isError && (
        <Card role="alert" className="border-destructive">
          <CardContent noOffset className="p-4 flex items-center gap-3">
            <AlertTriangle className="h-5 w-5 text-destructive" />
            <span className="text-sm">{t('VoipTemplatesPage.errorBanner')}</span>
          </CardContent>
        </Card>
      )}

      <DataTable
        data={templates}
        columns={columns}
        isLoading={isLoading}
        error={isError ? error : undefined}
        onRetry={() => void refetch()}
        searchable
        itemName={t('VoipTemplatesPage.itemName')}
        paginated
        defaultPageSize={15}
        emptyState={
          <div className="flex flex-col items-center gap-3 py-12">
            <FileText className="h-12 w-12 text-muted-foreground/30" />
            <p className="text-muted-foreground">{t('VoipTemplatesPage.empty.title')}</p>
            <Button disabled={!mayWrite} onClick={openCreate}>
              <Plus className="h-4 w-4 mr-2" /> {t('VoipTemplatesPage.empty.createFirst')}
            </Button>
          </div>
        }
      />

      {/* Create/Edit Dialog */}
      <Dialog open={showDialog} onOpenChange={(o) => { if (!(createMutation.isPending || updateMutation.isPending)) setShowDialog(o); }}>
        <DialogContent className="sm:max-w-[700px] max-h-[85vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle>{editingId ? t('VoipTemplatesPage.dialog.editTitle') : t('VoipTemplatesPage.dialog.createTitle')}</DialogTitle>
            <DialogDescription>
              {editingId ? t('VoipTemplatesPage.dialog.editDescription') : t('VoipTemplatesPage.dialog.createDescription')}
            </DialogDescription>
          </DialogHeader>
          <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); handleSave(); }}>
          {copyOf && (
            <p className="text-sm text-muted-foreground">{t('VoipTemplatesPage.dialog.duplicateNote', { name: copyOf.name })}</p>
          )}

          <div className="grid gap-4 py-4">
            {/* Basic Info */}
            <div className="grid grid-cols-2 gap-4">
              <div className="grid gap-2">
                <Label>{t('VoipTemplatesPage.form.nameLabel')}</Label>
                <Input aria-required="true" aria-label={t('VoipTemplatesPage.form.nameLabel')} placeholder={t('VoipTemplatesPage.form.namePlaceholder')} value={form.name}
                  onChange={(e) => setForm({ ...form, name: e.target.value })} />
              </div>
              <div className="grid gap-2">
                <Label>{t('VoipTemplatesPage.form.vendorLabel')}</Label>
                <Select value={form.vendor} onValueChange={(v) => setForm({ ...form, vendor: v })}>
                  <SelectTrigger aria-label={t('VoipTemplatesPage.form.vendorLabel')}><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="grandstream">Grandstream</SelectItem>
                    <SelectItem value="yealink">Yealink</SelectItem>
                    <SelectItem value="polycom">Polycom</SelectItem>
                    <SelectItem value="cisco">Cisco</SelectItem>
                    <SelectItem value="fanvil">Fanvil</SelectItem>
                    <SelectItem value="generic">{t('VoipTemplatesPage.vendors.generic')}</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>

            <div className="grid grid-cols-2 items-start gap-4">
              <div className="grid gap-2">
                <Label>{t('VoipTemplatesPage.form.modelPatternLabel')}</Label>
                <Input aria-label={t('VoipTemplatesPage.form.modelPatternLabel')} placeholder="GRP26*" value={form.model_pattern}
                  onChange={(e) => setForm({ ...form, model_pattern: e.target.value })} />
                <p className="text-xs text-muted-foreground">{t('VoipTemplatesPage.form.modelPatternHelp')}</p>
              </div>
              <div className="grid gap-2">
                <Label>{t('VoipTemplatesPage.form.descriptionLabel')}</Label>
                <Input aria-label={t('VoipTemplatesPage.form.descriptionLabel')} placeholder={t('VoipTemplatesPage.form.descriptionPlaceholder')} value={form.description}
                  onChange={(e) => setForm({ ...form, description: e.target.value })} />
              </div>
            </div>

            {/* SIP Settings */}
            <div className="grid gap-2">
              <div className="flex items-center justify-between">
                <Label>{t('VoipTemplatesPage.form.sipSettingsLabel')}</Label>
              </div>
              <Textarea spellCheck={false} aria-label={t('VoipTemplatesPage.form.sipSettingsLabel')}
                rows={6}
                className="font-mono text-xs"
                placeholder='{"sip_server": "pbx.example.com", "sip_port": 5060, "transport": "udp"}'
                value={form.sip_settings}
                onChange={(e) => setForm({ ...form, sip_settings: e.target.value })}
                onPaste={pasteOverEmpty}
                aria-invalid={sipProblem ? true : undefined}
                aria-describedby={sipProblem ? 'template-sip-problem' : undefined}
              />
              {sipProblem && <p id="template-sip-problem" className="text-xs text-destructive">{sipProblem}</p>}
            </div>

            {/* Network Settings */}
            <div className="grid gap-2">
              <div className="flex items-center justify-between">
                <Label>{t('VoipTemplatesPage.form.networkSettingsLabel')}</Label>
              </div>
              <Textarea spellCheck={false} aria-label={t('VoipTemplatesPage.form.networkSettingsLabel')}
                rows={4}
                className="font-mono text-xs"
                placeholder='{"vlan_id": 100, "dhcp": true, "ntp_server": "pool.ntp.org"}'
                value={form.network_settings}
                onChange={(e) => setForm({ ...form, network_settings: e.target.value })}
                onPaste={pasteOverEmpty}
                aria-invalid={netProblem ? true : undefined}
                aria-describedby={netProblem ? 'template-net-problem' : undefined}
              />
              {netProblem && <p id="template-net-problem" className="text-xs text-destructive">{netProblem}</p>}
            </div>

          </div>

          <DialogFooter>
            <Button type="button" variant="outline" onClick={closeDialog}>{t('VoipTemplatesPage.actions.cancel')}</Button>
            <Button type="submit" disabled={!formValid || createMutation.isPending || updateMutation.isPending}>
              {createMutation.isPending && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}{editingId ? (
                <><Pencil className="h-4 w-4 mr-2" /> {t('VoipTemplatesPage.actions.update')}</>
              ) : (
                <><Plus className="h-4 w-4 mr-2" /> {t('VoipTemplatesPage.actions.create')}</>
              )}
            </Button>
          </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </div>
  );
}
