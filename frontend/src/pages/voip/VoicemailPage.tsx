// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN · Voicemail Inbox Page
 *
 * Voicemail list with read/unread, play, download, delete.
 */

import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { useSiteStore } from '@/stores/siteStore';
import {
  Voicemail, Download, Trash2, CheckCircle, Mail,
  MailOpen, Clock, AlertTriangle, Info,
} from 'lucide-react';
import { useMayWrite, ViewOnlyNote } from '@/components/auth/writeAccess';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { ListCapNote } from '@/components/ui/list-cap-note';
import { StatsGrid } from '@/components/ui/stats-grid';
import { Card, CardContent } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import { voipApi } from '@/lib/api';
import { PageHeader } from '@/components/layout';
import { useToast } from '@/hooks/use-toast';
import { useConfirm } from '@/hooks';
import { formatDuration, formatTimeAgo } from './components';
import type { VoicemailMessage } from './types';
import { getApiErrorMessage } from '@/lib/api/errors';
import { formatDateTime } from '@/lib/formatLocale';
import { useMinuteTick } from '@/hooks/useMinuteTick';

import { pollUntilFinal } from '@/lib/api/liveRead';
export default function VoicemailPage() {
  // Relative times ("5m ago") move on with the clock.
  useMinuteTick();
  const { t } = useTranslation('voip');
  // The server's own rule for every change here (modules/voip/api.py).
  const mayWrite = useMayWrite('voip.manage_phones');
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const confirm = useConfirm();

  // Site context
  const selectedSiteId = useSiteStore((s) => s.selectedSiteId);

  // ── Queries ──

  const { data: vmRes, isLoading, isError: vmError, error: vmLoadError, refetch } = useQuery({
    queryKey: ['voip-voicemails', { siteId: selectedSiteId }],
    queryFn: () => voipApi.getVoicemails({ limit: 500, ...(selectedSiteId ? { site_id: selectedSiteId } : {}) }),
    refetchInterval: pollUntilFinal(30_000),
  });

  const voicemails: VoicemailMessage[] = Array.isArray(vmRes?.data?.items)
    ? vmRes.data.items
    : Array.isArray(vmRes?.data)
      ? vmRes.data
      : [];

  const { data: statsRes, isError: statsError } = useQuery({
    queryKey: ['voip-voicemail-stats', { siteId: selectedSiteId }],
    queryFn: () => voipApi.getVoicemailStats(selectedSiteId ? { site_id: selectedSiteId } : undefined),
    refetchInterval: pollUntilFinal(30_000),
  });

  const stats = statsRes?.data ?? {
    total: voicemails.length,
    unread: voicemails.filter((v) => !v.is_read).length,
    urgent: 0,
  };
  const noAnswer = !statsRes?.data && vmError;

  // ── Mutations ──

  const markReadMutation = useMutation({
    mutationFn: (id: string) => voipApi.markVoicemailRead(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['voip-voicemails'] });
      queryClient.invalidateQueries({ queryKey: ['voip-voicemail-stats'] });
    },
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    onError: (err: any) => toast({ title: t('VoIPPage.toasts.markReadFailed'), description: getApiErrorMessage(err), variant: 'destructive' }),
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => voipApi.deleteVoicemail(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['voip-voicemails'] });
      queryClient.invalidateQueries({ queryKey: ['voip-voicemail-stats'] });
    },
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    onError: (err: any) => toast({ title: t('VoIPPage.toasts.deleteVoicemailFailed'), description: getApiErrorMessage(err), variant: 'destructive' }),
  });

  // NOTE: playable audio is not available yet. The backend only stores the
  // voicemail's spool PATH on the remote PBX (VoicemailMessage.file_path),
  // a string on the PBX host's filesystem that FreeSDN can neither read nor
  // serve. No FreePBX/Asterisk adapter method exposes the recording bytes
  // over its API. Rather than hand the user a broken filesystem path that
  // resolves to a same-origin 404, the Download button is disabled with an
  // explanatory tooltip until a real retrieval path lands (see below). When
  // an adapter download method + a streaming GET /voicemails/{id}/audio
  // endpoint exist, re-enable the button and point it at that endpoint.

  // ── Columns ──

  const columns: DataTableColumn<VoicemailMessage>[] = [
    {
      id: 'status',
      header: '',
      menuLabel: t('PBXDetailPage.columns.status'),
      cell: (row) => row.is_read
        ? <MailOpen className="h-4 w-4 text-muted-foreground" />
        : <Mail className="h-4 w-4 text-info" />,
    },
    {
      id: 'caller',
      header: t('VoicemailPage.columns.from'),
      cell: (row) => (
        <div>
          <p className={`text-sm ${!row.is_read ? 'font-semibold' : 'font-medium'}`}>
            {row.caller_name || row.caller_id || t('VoicemailPage.unknown')}
          </p>
          {row.caller_name && row.caller_id && (
            <p className="text-xs text-muted-foreground font-mono">{row.caller_id}</p>
          )}
        </div>
      ),
    },
    {
      id: 'mailbox',
      header: t('VoicemailPage.columns.mailbox'),
      cell: (row) => <span className="text-sm font-mono">{row.extension_number || row.mailbox || row.extension || '-'}</span>,
    },
    {
      id: 'duration',
      header: t('VoicemailPage.columns.duration'),
      cell: (row) => <span className="text-sm font-mono">{formatDuration(row.duration)}</span>,
    },
    {
      id: 'date',
      header: t('VoicemailPage.columns.date'),
      cell: (row) => {
        const ts = row.message_date || row.created_at;
        return (
          <div className="text-xs">
            <p>{ts ? formatDateTime(new Date(ts), 'date') : '-'}</p>
            <p className="text-muted-foreground">{formatTimeAgo(ts)}</p>
          </div>
        );
      },
    },
    {
      id: 'urgent',
      header: '',
      menuLabel: t('VoicemailPage.urgent'),
      cell: (row) => row.is_urgent
        ? <Badge className="bg-destructive/10 text-destructive border-destructive/30 text-xs">{t('VoicemailPage.urgent')}</Badge>
        : null,
    },
    {
      id: 'actions',
      header: '',
      cell: (row) => (
        <div className="flex items-center gap-1">
          {!row.is_read && (
            <Button disabled={!mayWrite || markReadMutation.isPending} variant="ghost" size="icon" className="h-7 w-7" aria-label={t('VoicemailPage.actions.markRead')} title={t('VoicemailPage.actions.markRead')}
              onClick={() => markReadMutation.mutate(row.id)}>
              <CheckCircle className="h-3.5 w-3.5" />
            </Button>
          )}
          {/* Audio retrieval is not yet wired, the recording lives only on
              the remote PBX spool, which FreeSDN cannot read or serve. Keep
              the affordance visible but disabled + explained so we never hand
              the user a broken path. */}
          <Button variant="ghost" size="icon" className="h-7 w-7" disabled
            aria-label={t('VoicemailPage.actions.downloadUnavailable')} title={t('VoicemailPage.actions.downloadUnavailable')}>
            <Download className="h-3.5 w-3.5" />
          </Button>
          <Button disabled={!mayWrite || deleteMutation.isPending} variant="ghost" size="icon" className="h-7 w-7 text-destructive" aria-label={t('VoicemailPage.actions.delete')} title={t('VoicemailPage.actions.delete')}
            onClick={async () => {
              const ts = row.message_date || row.created_at;
              const label = [
                row.caller_name || row.caller_id,
                ts ? formatDateTime(new Date(ts)) : '',
              ].filter(Boolean).join(' · ');
              const ok = await confirm({
                title: t('VoIPPage.confirm.deleteVoicemail'),
                description: t('VoIPPage.confirm.deleteVoicemailBody'),
                items: label ? [label] : undefined,
                confirmLabel: t('VoIPPage.confirm.deleteVoicemailAction'),
                destructive: true,
              });
              if (ok) {
                deleteMutation.mutate(row.id);
              }
            }}>
            <Trash2 className="h-3.5 w-3.5" />
          </Button>
        </div>
      ),
    },
  ];

  return (
    <div className="space-y-6">
      <PageHeader
        icon={Voicemail}
        title={t('VoicemailPage.title')}
        subtitle={t('VoicemailPage.subtitle', isLoading || noAnswer
          ? { count: '-' as unknown as number, total: '-', unread: '-' }
          : { count: stats.total, total: stats.total, unread: stats.unread })}
        onRefresh={() => refetch()}
        refreshing={isLoading}
      />

      <ViewOnlyNote show={!mayWrite} />

      {/* Nothing in the backend writes VoicemailMessage rows (no import task,
          no sync, no webhook), so this inbox is empty on every real install.
          Point at what does work instead of implying "no voicemail". */}
      <Alert>
        <Info className="h-4 w-4" />
        <AlertTitle>{t('VoicemailPage.collectionNotice.title')}</AlertTitle>
        <AlertDescription>{t('VoicemailPage.collectionNotice.body')}</AlertDescription>
      </Alert>

      {(vmError || statsError) && (
        <Card className="border-destructive">
          <CardContent noOffset className="p-4 flex items-center gap-3">
            <AlertTriangle className="h-5 w-5 text-destructive" />
            <span className="text-sm">{t('VoicemailPage.dataLoadError')}</span>
          </CardContent>
        </Card>
      )}

      {/* Stats */}
      <StatsGrid
        columns={3}
        isLoading={isLoading}
        stats={[
          // Neither the stats nor the list answered (both reads failed): "-", not 0 messages.
          { title: t('VoicemailPage.stats.totalMessages'), value: noAnswer ? '-' : stats.total, icon: Voicemail, variant: 'primary' },
          { title: t('VoicemailPage.stats.unread'), value: noAnswer ? '-' : stats.unread, icon: Mail, variant: 'info' },
          { title: t('VoicemailPage.stats.urgent'), value: noAnswer ? '-' : stats.urgent ?? 0, icon: Clock, variant: (stats.urgent ?? 0) > 0 ? 'destructive' : 'default' },
        ]}
      />

      {/* Table: the newest messages; the server sends at most 500 at once. */}
      <ListCapNote shown={voicemails.length} total={vmRes?.data?.total} />
      <DataTable
        data={voicemails}
        columns={columns}
        isLoading={isLoading}
        error={vmError ? vmLoadError : undefined}
        onRetry={() => void refetch()}
        searchable
        itemName={t('VoicemailPage.itemName')}
        paginated
        defaultPageSize={20}
        emptyState={
          <div className="flex flex-col items-center gap-3 px-4 py-12 text-center">
            <Voicemail className="h-12 w-12 text-muted-foreground/30" />
            <p className="text-muted-foreground">{t('VoicemailPage.empty')}</p>
          </div>
        }
      />
    </div>
  );
}
