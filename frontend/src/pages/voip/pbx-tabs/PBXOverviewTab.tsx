// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * PBXOverviewTab · primary dashboard summary tab for the PBX detail page.
 *
 * Extracted from PBXDetailPage as part of the monolith breakup. Receives all
 * data + callbacks via props; owns no state of its own. Pure aggregation +
 * render of the dashboard, trunk status panel, queue metric cards, and the
 * "Extensions preview" mini-table.
 */
import {
  PhoneCall, Hash, GitBranch, Voicemail, Phone, Users, ListOrdered, Layers,
  ChevronRight, RefreshCw,
} from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { useMayWrite } from '@/components/auth/writeAccess';
import { Separator } from '@/components/ui/separator';
import { EmptyState, ErrorState } from '@/components/ui/empty-state';
import { Skeleton } from '@/components/ui/skeleton';
import { StatsGrid } from '@/components/ui/stats-grid';
import { cn } from '@/lib/utils';
import { formatTimeAgo } from '../components';
import type {
  PBXSystem, PBXDashboard, Extension, Trunk, Queue,
} from '../types';
import { pressable, PRESSABLE_ROW_FOCUS } from '@/lib/pressable';
import { useMinuteTick } from '@/hooks/useMinuteTick';
import { ringStrategyLabel } from '../ringStrategy';
import { trunkChannels, trunkStatus } from '../trunkStatus';

/** ``connected`` is undefined while the read has not answered; ``unknown`` says why. */
function ConnectionDot({ connected, unknown, label }: { connected: boolean | undefined; unknown: string; label: string }) {
  const { t } = useTranslation('voip');
  return (
    <div className="flex items-center gap-2">
      <div className={cn(
        'h-2.5 w-2.5 rounded-full',
        connected ? 'bg-success' : 'bg-muted-foreground/30',
      )} />
      <span className="text-sm">{label}</span>
      <span className={cn('text-xs font-medium', connected ? 'text-success' : 'text-muted-foreground')}>
        {connected === undefined
          ? unknown
          : connected ? t('PBXOverviewTab.connection.connected') : t('PBXOverviewTab.connection.disconnected')}
      </span>
    </div>
  );
}

/** How a read stands while it has given nothing to show: running, or failed (with its error). */
export interface ReadState {
  isLoading: boolean;
  error?: unknown;
  onRetry: () => void;
}

export interface PBXOverviewTabProps {
  pbx: PBXSystem | null;
  dash: PBXDashboard | null;
  extensions: Extension[];
  trunks: Trunk[];
  queues: Queue[];
  /** The four reads fail one by one: a failed one says so instead of showing 0, "Disconnected" or "none". */
  reads: { dashboard: ReadState; extensions: ReadState; trunks: ReadState; queues: ReadState };
  onSync: () => void;
  onNavigateToExtensions: () => void;
}

export function PBXOverviewTab({
  pbx,
  dash,
  extensions,
  trunks,
  queues,
  reads,
  onSync,
  onNavigateToExtensions,
}: PBXOverviewTabProps) {
  // Relative times ("5m ago") move on with the clock.
  useMinuteTick();
  const { t } = useTranslation('voip');
  // The server's own rule for every change here (modules/voip/api.py).
  const mayWrite = useMayWrite('voip.manage_phones');
  const dashUnread = !dash && !!reads.dashboard.error;
  const connectionUnknown = dashUnread ? t('PBXOverviewTab.connection.notRead') : t('PBXOverviewTab.connection.checking');
  return (
    <div className="space-y-6">
      {/* Primary Stats · V1-style 4-column with sub-values */}
      <StatsGrid
        columns={4}
        isLoading={!dash && !dashUnread}
        unavailable={dashUnread}
        stats={[
          {
            title: t('PBXOverviewTab.stats.activeCalls'),
            // Without the AMI the PBX answers 0 because it cannot see calls.
            value: dash?.ami_connected ? dash.active_calls : '-',
            icon: PhoneCall,
            variant: 'success',
            description: dash?.ami_connected ? t('PBXOverviewTab.stats.rightNow') : t('PBXOverviewTab.stats.needsAmi'),
          },
          {
            title: t('PBXOverviewTab.stats.extensions'),
            value: dash?.total_extensions ?? 0,
            icon: Hash,
            variant: 'info',
            description: dash?.ami_connected ? t('PBXOverviewTab.stats.registeredCount', { count: dash.online_extensions }) : undefined,
          },
          {
            title: t('PBXOverviewTab.stats.sipTrunks'),
            value: dash?.total_trunks ?? 0,
            icon: GitBranch,
            variant: 'primary',
            description: t('PBXOverviewTab.stats.lastSync'),
          },
          {
            title: t('PBXOverviewTab.stats.newVoicemails'),
            // Null before the first sync: not known, not none.
            value: dash?.unread_voicemails ?? '-',
            icon: Voicemail,
            variant: 'default',
            description: dash?.unread_voicemails == null
              ? t('PBXOverviewTab.stats.lastSync')
              : t('PBXOverviewTab.stats.inMailboxes', { count: dash.voicemail_boxes }),
          },
        ]}
      />

      {/* Secondary Stats Row */}
      <StatsGrid
        columns={5}
        isLoading={!dash && !dashUnread}
        unavailable={dashUnread}
        stats={[
          { title: t('PBXOverviewTab.stats.callsToday'), value: dash?.calls_today ?? 0, icon: Phone, variant: 'info' },
          { title: t('PBXOverviewTab.stats.ringGroups'), value: dash?.ring_groups ?? 0, icon: Users, variant: 'warning' },
          { title: t('PBXOverviewTab.stats.queues'), value: dash?.queues ?? 0, icon: ListOrdered, variant: 'info' },
          { title: t('PBXOverviewTab.stats.ivrMenus'), value: dash?.ivrs ?? 0, icon: Layers, variant: 'warning' },
          { title: t('PBXOverviewTab.stats.dids'), value: dash?.dids ?? 0, icon: Phone, variant: 'primary' },
        ]}
      />

      {/* Trunk Status · V1-style rows with registration dot */}
      <div className="bg-card rounded-lg border border-border p-4">
        <h2 className="font-semibold mb-4 flex items-center gap-2">
          <GitBranch className="h-5 w-5" />
          {t('PBXOverviewTab.trunks.heading')}
        </h2>
        {trunks.length === 0 && reads.trunks.isLoading ? (
          <Skeleton className="h-16 w-full" />
        ) : trunks.length === 0 && reads.trunks.error ? (
          <ErrorState variant="compact" error={reads.trunks.error} onRetry={reads.trunks.onRetry} />
        ) : trunks.length > 0 ? (
          <div className="space-y-3">
            {trunks.map((trunk, i) => {
              const status = trunkStatus(t, trunk.status);
              const channels = trunkChannels(trunk);
              return (
                <div key={i} className="flex items-center justify-between gap-3 p-3 bg-muted rounded-lg">
                  <div className="flex min-w-0 items-center gap-3">
                    <div className={cn('w-3 h-3 shrink-0 rounded-full', status.dot)} />
                    <div className="min-w-0 break-words">
                      <p className="font-medium">{trunk.name}</p>
                      <p className="text-sm text-muted-foreground">
                        {trunk.technology || trunk.tech || trunk.trunk_type || 'SIP'} · {trunk.sip_server || trunk.host || t('common:Value.notAvailable')}
                      </p>
                    </div>
                  </div>
                  <div className="shrink-0 text-right text-sm">
                    <p className={status.text}>{status.label}</p>
                    <p className="font-mono text-muted-foreground">{`${channels.used} / ${channels.limit} ${t('PBXOverviewTab.trunks.channels')}`}</p>
                  </div>
                </div>
              );
            })}
          </div>
        ) : (
          <p className="text-sm text-muted-foreground py-2">{t('PBXOverviewTab.trunks.empty')}</p>
        )}
      </div>

      {/* Queue Status · V1-style 3-metric cards */}
      {queues.length === 0 && !!reads.queues.error && (
        <div className="bg-card rounded-lg border border-border p-4">
          <h2 className="font-semibold mb-4 flex items-center gap-2">
            <ListOrdered className="h-5 w-5" />
            {t('PBXOverviewTab.stats.queues')}
          </h2>
          <ErrorState variant="compact" error={reads.queues.error} onRetry={reads.queues.onRetry} />
        </div>
      )}
      {queues.length > 0 && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {queues.map((queue, i) => (
            <div key={i} className="bg-card rounded-lg border border-border p-4">
              <div className="flex items-center justify-between gap-3 mb-4">
                <div className="min-w-0 break-words">
                  <h2 className="font-semibold">{queue.display_name || queue.name || '-'}</h2>
                  {queue.strategy && <p className="text-sm text-muted-foreground">{ringStrategyLabel(t, queue.strategy)}</p>}
                </div>
                {(queue.callers_waiting ?? 0) > 0 && (
                  <span className="shrink-0 px-2 py-1 bg-warning/10 text-warning rounded text-sm font-medium">
                    {t('PBXOverviewTab.queues.waitingBadge', { count: queue.callers_waiting })}
                  </span>
                )}
              </div>
              <div className="grid grid-cols-3 gap-4 text-center">
                <div>
                  <p className="text-2xl font-bold text-primary">{queue.member_count ?? queue.members?.length ?? '-'}</p>
                  <p className="text-xs text-muted-foreground">{t('PBXOverviewTab.queues.agents')}</p>
                </div>
                <div>
                  <p className="text-2xl font-bold text-success">{queue.completed ?? '-'}</p>
                  <p className="text-xs text-muted-foreground">{t('PBXOverviewTab.queues.completed')}</p>
                </div>
                <div>
                  <p className="text-2xl font-bold text-muted-foreground">{queue.callers_waiting ?? '-'}</p>
                  <p className="text-xs text-muted-foreground">{t('PBXOverviewTab.queues.waiting')}</p>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Connection Status + Extensions Preview */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* Connection Status */}
        <div className="bg-card rounded-lg border border-border p-4 lg:col-span-1">
          <h2 className="font-semibold text-sm mb-3">{t('PBXOverviewTab.connection.heading')}</h2>
          <div className="space-y-3">
            <ConnectionDot connected={dash?.ami_connected} unknown={connectionUnknown} label="AMI" />
            <ConnectionDot connected={dash?.ari_connected} unknown={connectionUnknown} label="ARI" />
            <ConnectionDot connected={dash?.rest_available} unknown={connectionUnknown} label="REST" />
          </div>
          <Separator className="my-3" />
          <div className="space-y-2 text-sm">
            <div className="flex justify-between">
              <span className="text-muted-foreground">{t('PBXOverviewTab.connection.ipAddress')}</span>
              <span className="font-mono">{dash?.ip_address || pbx?.ip_address}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-muted-foreground">{t('PBXOverviewTab.connection.apiPort')}</span>
              <span className="font-mono">{dash?.api_port || pbx?.api_port}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-muted-foreground">{t('PBXOverviewTab.connection.sipPort')}</span>
              <span className="font-mono">{dash?.sip_port || pbx?.sip_port}</span>
            </div>
            {dash?.asterisk_version && (
              <div className="flex justify-between">
                <span className="text-muted-foreground">{t('PBXOverviewTab.connection.asterisk')}</span>
                <span className="font-mono text-xs">{dash.asterisk_version}</span>
              </div>
            )}
            <div className="flex justify-between">
              <span className="text-muted-foreground">{t('PBXOverviewTab.connection.lastSync')}</span>
              <span>{!dash ? '-' : dash.last_sync ? formatTimeAgo(dash.last_sync) : t('PBXOverviewTab.connection.never')}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-muted-foreground">{t('PBXOverviewTab.connection.lastContact')}</span>
              <span>{!dash ? '-' : dash.last_seen ? formatTimeAgo(dash.last_seen) : t('PBXOverviewTab.connection.never')}</span>
            </div>
          </div>
        </div>

        {/* Extensions · V1-style native table with bg-muted header */}
        <div className="bg-card rounded-lg border border-border lg:col-span-2 overflow-hidden">
          <div className="p-4 border-b border-border flex items-center justify-between">
            <h2 className="font-semibold text-sm flex items-center gap-2">
              <Hash className="h-4 w-4" /> {t('PBXOverviewTab.extensions.heading')}
            </h2>
            <button
              onClick={onNavigateToExtensions}
              className="min-h-6 text-sm text-primary hover:underline flex items-center gap-1"
            >
              {t('PBXOverviewTab.extensions.viewAll')} <ChevronRight className="h-4 w-4" />
            </button>
          </div>
          {extensions.length === 0 && reads.extensions.isLoading ? (
            <div className="p-4"><Skeleton className="h-24 w-full" /></div>
          ) : extensions.length === 0 && reads.extensions.error ? (
            <ErrorState variant="compact" error={reads.extensions.error} onRetry={reads.extensions.onRetry} />
          ) : extensions.length === 0 ? (
            <EmptyState
              icon={Phone}
              title={t('PBXOverviewTab.extensions.emptyTitle')}
              action={mayWrite ? { label: t('PBXOverviewTab.extensions.syncNow'), onClick: onSync, icon: RefreshCw } : undefined}
              variant="compact"
            />
          ) : (
            <>
              <table className="w-full divide-y divide-border">
                <thead>
                  <tr>
                    <th className="h-11 whitespace-nowrap px-4 text-left text-sm font-medium text-muted-foreground">{t('PBXOverviewTab.extensions.colExt')}</th>
                    <th className="h-11 whitespace-nowrap px-4 text-left text-sm font-medium text-muted-foreground">{t('PBXOverviewTab.extensions.colName')}</th>
                    <th className="h-11 whitespace-nowrap px-4 text-left text-sm font-medium text-muted-foreground">{t('PBXOverviewTab.extensions.colStatus')}</th>
                    <th className="h-11 whitespace-nowrap px-4 text-left text-sm font-medium text-muted-foreground">{t('PBXOverviewTab.extensions.colVm')}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {extensions.slice(0, 10).map((ext) => (
                    <tr key={ext.id} className={cn('hover:bg-muted/50 cursor-pointer', PRESSABLE_ROW_FOCUS)} onClick={onNavigateToExtensions} {...pressable(onNavigateToExtensions, { role: null, label: [ext.extension_number, ext.display_name].filter(Boolean).join(' ') })}>
                      <td className="px-4 py-2">
                        <span className="font-mono font-medium text-primary">{ext.extension_number}</span>
                      </td>
                      <td className="px-4 py-2 text-sm">{ext.display_name}</td>
                      <td className="px-4 py-2">
                        {ext.is_active
                          ? <span className="px-2 py-0.5 text-xs font-medium rounded-full bg-success/10 text-success">{t('PBXOverviewTab.extensions.active')}</span>
                          : <span className="px-2 py-0.5 text-xs font-medium rounded-full bg-muted text-muted-foreground">{t('PBXOverviewTab.extensions.inactive')}</span>
                        }
                      </td>
                      <td className="px-4 py-2">
                        {ext.voicemail_enabled && <><Voicemail aria-hidden className="h-3.5 w-3.5 text-muted-foreground" /><span className="sr-only">{t('common:yes')}</span></>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {extensions.length > 10 && (
                <div className="px-4 py-2 text-xs text-muted-foreground text-center border-t border-border bg-muted/30">
                  {t('PBXOverviewTab.extensions.moreCount', { count: extensions.length - 10 })}
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
