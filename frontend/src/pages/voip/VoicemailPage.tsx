// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN · Voicemail page: the mailboxes of every PBX, with their new and old messages.
 *
 * Until 27.01 this was an inbox over FreeSDN's own list of messages. Nothing fills that list, so it said "0 messages,
 * 0 unread" about full mailboxes (decided 2026-12-29: a list that nothing fills must never look like an all clear).
 * The boxes and their counts come from the PBX itself, at its last sync.
 */
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { useNavigate } from 'react-router-dom';
import { AlertTriangle, Info, Mail, MailOpen, Server, Voicemail } from 'lucide-react';
import { PageHeader } from '@/components/layout';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { Card, CardContent } from '@/components/ui/card';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import { EmptyState } from '@/components/ui/empty-state';
import { StatsGrid } from '@/components/ui/stats-grid';
import { useMinuteTick } from '@/hooks/useMinuteTick';
import { voipApi } from '@/lib/api';
import { formatDateTime } from '@/lib/formatLocale';
import { cn } from '@/lib/utils';
import { useSiteStore } from '@/stores/siteStore';
import { formatTimeAgo } from './components';
import { joinLabels } from './pbxSyncGaps';
import { readEachPbx } from './readEachPbx';
import type { PBXSystem, VoicemailBox } from './types';
import { pbxListQuery } from './voipQueries';

type Box = VoicemailBox & { pbx: PBXSystem; read_at?: string | null };

/** What one PBX answered: its boxes, and when they were read or why the last sync could not read them. */
interface PbxBoxes {
  pbx_id: string;
  boxes: VoicemailBox[];
  read_at?: string | null;
  read_error?: string | null;
}

const boxesOf = (box: Box) => `/voip/pbx/${box.pbx.id}/voicemail`;

export default function VoicemailPage() {
  // Relative times ("5m ago") move on with the clock.
  useMinuteTick();
  const { t } = useTranslation('voip');
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const selectedSiteId = useSiteStore((s) => s.selectedSiteId);

  const pbxList = useQuery(pbxListQuery(selectedSiteId));
  const pbxs = pbxList.data?.data.items ?? [];
  const pbxIds = pbxs.map((p) => p.id);
  const boxList = useQuery({
    queryKey: ['pbx-voicemail-boxes', 'every', pbxIds],
    queryFn: () =>
      readEachPbx<PbxBoxes>(pbxIds, async (id) => {
        const { data } = await voipApi.getPBXVoicemailBoxes(id);
        return { data: [{ pbx_id: id, boxes: data?.items ?? [], read_at: data?.read_at, read_error: data?.read_error }] };
      }),
    enabled: pbxIds.length > 0,
  });

  const byId = new Map(pbxs.map((p) => [p.id, p]));
  const answers = boxList.data?.items ?? [];
  const boxes: Box[] = answers.flatMap(({ pbx_id, boxes: found, read_at }) => {
    const pbx = byId.get(pbx_id);
    return pbx ? found.map((box) => ({ ...box, pbx, read_at })) : [];
  });
  // These boxes are of an earlier sync: the last one could not read them.
  const old = answers.filter((answer) => answer.read_error);
  const unread = (boxList.data?.failed ?? []).map((id) => byId.get(id)?.name ?? id);

  const noPbx = pbxList.isSuccess && pbxs.length === 0;
  const isLoading = pbxList.isLoading || boxList.isLoading;
  const loadError = pbxList.error ?? boxList.error;
  // Nothing read yet, or no answer: "-", not 0 messages.
  const count = (of: (box: Box) => number): number | string =>
    (boxList.isSuccess ? boxes.reduce((sum, box) => sum + of(box), 0) : '-');
  const newMessages = count((box) => box.new_messages ?? 0);

  const refresh = () =>
    Promise.all([pbxList.refetch(), queryClient.invalidateQueries({ queryKey: ['pbx-voicemail-boxes', 'every'] })]);

  const columns: DataTableColumn<Box>[] = [
    {
      id: 'mailbox',
      header: t('VoicemailPage.columns.mailbox'),
      accessorFn: (box) => box.mailbox,
      sortable: true,
      phoneLead: true,
      cell: (box) => <span className="font-mono font-medium">{box.mailbox}</span>,
    },
    {
      id: 'name',
      header: t('PBXDetailPage.columns.name'),
      accessorFn: (box) => box.name ?? '',
      sortable: true,
      cell: (box) => <span className="text-sm">{box.name || '-'}</span>,
    },
    {
      id: 'new',
      header: t('VoicemailPage.columns.new'),
      accessorFn: (box) => box.new_messages ?? 0,
      sortable: true,
      phoneLead: true,
      cell: (box) => (
        <span className={cn('font-medium', (box.new_messages ?? 0) > 0 ? 'text-info' : 'text-muted-foreground')}>
          {box.new_messages ?? '-'}
        </span>
      ),
    },
    {
      id: 'old',
      header: t('VoicemailPage.columns.old'),
      accessorFn: (box) => box.old_messages ?? 0,
      sortable: true,
      cell: (box) => <span className="text-sm">{box.old_messages ?? '-'}</span>,
    },
    {
      id: 'pbx',
      header: t('VoicemailPage.columns.pbx'),
      accessorFn: (box) => box.pbx.name,
      sortable: true,
      cell: (box) => <span className="text-sm">{box.pbx.name}</span>,
    },
    {
      id: 'read',
      header: t('VoicemailPage.columns.read'),
      cell: (box) => (
        <span className="text-sm text-muted-foreground" title={box.read_at ? formatDateTime(new Date(box.read_at)) : undefined}>
          {box.read_at ? formatTimeAgo(box.read_at) : '-'}
        </span>
      ),
    },
  ];

  return (
    <div className="space-y-6">
      <PageHeader
        icon={Voicemail}
        title={t('VoicemailPage.title')}
        subtitle={boxList.isSuccess
          ? `${t('VoicemailPage.mailboxCount', { count: boxes.length })} · ${t('VoicemailPage.newCount', { count: Number(newMessages) })}`
          : t('VoicemailPage.subtitlePending')}
        onRefresh={refresh}
        refreshing={isLoading}
      />

      <Alert>
        <Info className="h-4 w-4" />
        <AlertTitle>{t('VoicemailPage.notice.title')}</AlertTitle>
        <AlertDescription>{t('VoicemailPage.notice.body')}</AlertDescription>
      </Alert>

      {unread.length > 0 && (
        <Card role="alert" className="border-destructive">
          <CardContent noOffset className="p-4 flex items-center gap-3">
            <AlertTriangle className="h-5 w-5 shrink-0 text-destructive" />
            <span className="text-sm">{t('VoicemailPage.notRead', { names: joinLabels(unread) })}</span>
          </CardContent>
        </Card>
      )}

      {old.map(({ pbx_id, read_error }) => (
        <Card key={pbx_id} role="alert" className="border-warning">
          <CardContent noOffset className="p-4 flex items-center gap-3">
            <AlertTriangle className="h-5 w-5 shrink-0 text-warning" />
            <div className="min-w-0 break-words text-sm">
              <p>{t('VoicemailPage.oldCounts', { name: byId.get(pbx_id)?.name ?? pbx_id })}</p>
              <p className="text-muted-foreground">{read_error}</p>
            </div>
          </CardContent>
        </Card>
      ))}

      {noPbx ? (
        <EmptyState
          icon={Server}
          title={t('VoicemailPage.noPbx.title')}
          description={t('VoicemailPage.noPbx.description')}
          action={{ label: t('VoicemailPage.noPbx.action'), onClick: () => navigate('/voip/pbx') }}
        />
      ) : (
        <>
          <StatsGrid
            columns={3}
            isLoading={isLoading}
            stats={[
              { title: t('VoicemailPage.stats.mailboxes'), value: count(() => 1), icon: Voicemail, variant: 'primary' },
              { title: t('VoicemailPage.stats.new'), value: newMessages, icon: Mail, variant: 'info' },
              { title: t('VoicemailPage.stats.old'), value: count((box) => box.old_messages ?? 0), icon: MailOpen, variant: 'default' },
            ]}
          />

          <DataTable
            data={boxes}
            columns={columns}
            isLoading={isLoading}
            error={loadError ?? undefined}
            onRetry={() => void refresh()}
            searchable
            itemName={t('VoicemailPage.itemName')}
            paginated
            defaultPageSize={20}
            onRowClick={(box) => navigate(boxesOf(box))}
            rowHref={boxesOf}
            emptyState={
              <div className="flex flex-col items-center gap-3 px-4 py-12 text-center">
                <Voicemail className="h-12 w-12 text-muted-foreground/30" />
                <p className="text-muted-foreground">{t('VoicemailPage.empty')}</p>
              </div>
            }
          />
        </>
      )}
    </div>
  );
}
