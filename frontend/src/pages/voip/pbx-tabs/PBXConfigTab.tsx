// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * PBXConfigTab · full PBX configuration snapshot tab.
 *
 * Extracted from PBXDetailPage as part of the monolith breakup. This tab
 * delegates to four colocated section components in `./config/` to keep each
 * file manageable:
 *   - RoutingConfigSection (outbound routes, follow-me, day/night, time conditions)
 *   - AnnouncementsConfigSection (announcements, paging, recordings, MoH)
 *   - SecurityConfigSection (blacklist, certs, admin users, AMI)
 *   - SystemConfigSection (contacts, backups, SIP, parking, feature codes, modules)
 *
 * Receives all data via props; owns no state of its own.
 */
/* eslint-disable @typescript-eslint/no-explicit-any */
import { RefreshCw, Loader2, AlertTriangle } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { useMayWrite } from '@/components/auth/writeAccess';
import { Button } from '@/components/ui/button';
import { formatTimeAgo } from '../components';
import { RoutingConfigSection } from './config/RoutingConfigSection';
import { AnnouncementsConfigSection } from './config/AnnouncementsConfigSection';
import { SecurityConfigSection } from './config/SecurityConfigSection';
import { SystemConfigSection } from './config/SystemConfigSection';
import { useMinuteTick } from '@/hooks/useMinuteTick';
import { humanizeValue } from '@/lib/statusText';

export interface PBXConfigTabProps {
  fullConfig: any;
  configLoading: boolean;
  isSyncing: boolean;
  onSync: () => void;
}

/** The reply's `section_errors` (E99): list name -> why its last read failed. Anything else reads as none. */
function sectionErrors(fullConfig: any): Record<string, string> {
  const raw = fullConfig?.section_errors;
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return {};
  return Object.fromEntries(
    Object.entries(raw).filter(([, v]) => typeof v === 'string' && v.trim() !== '') as Array<[string, string]>,
  );
}

/** How many the last sync read. A list that no sync has read is not empty, it is unknown. */
function sectionCount(fullConfig: any, key: string): number | string {
  const rows = fullConfig?.[key];
  if (!Array.isArray(rows)) return '-';
  if (rows.length > 0) return rows.length;
  return fullConfig.synced_at && !sectionErrors(fullConfig)[key] ? 0 : '-';
}

export function PBXConfigTab({
  fullConfig,
  configLoading,
  isSyncing,
  onSync,
}: PBXConfigTabProps) {
  // Relative times ("5m ago") move on with the clock.
  useMinuteTick();
  const { t } = useTranslation('voip');
  // The server's own rule for every change here (modules/voip/api.py).
  const mayWrite = useMayWrite('voip.manage_phones');
  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold">{t('PBXConfigTab.heading')}</h2>
          <p className="text-sm text-muted-foreground">
            {t('PBXConfigTab.description')}
            {fullConfig?.synced_at && (
              <> &bull; {t('PBXConfigTab.lastSynced', { time: formatTimeAgo(fullConfig.synced_at) })}</>
            )}
          </p>
        </div>
        <Button variant="outline" size="sm" onClick={onSync} disabled={!mayWrite || isSyncing}>
          {isSyncing ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <RefreshCw className="h-4 w-4 mr-2" />}
          {t('PBXConfigTab.actions.reSync')}
        </Button>
      </div>

      {configLoading && (
        <div className="flex items-center justify-center py-12">
          <Loader2 className="h-8 w-8 animate-spin text-muted-foreground" />
        </div>
      )}

      {fullConfig && !configLoading && (
        <div className="space-y-6">
          {/* SORT E99: a section whose last sync read failed keeps its last good list; say which, and why. */}
          {Object.keys(sectionErrors(fullConfig)).length > 0 && (
            <section
              aria-labelledby="pbx-section-errors-title"
              className="space-y-2 rounded-lg border border-warning/30 bg-warning/5 p-4"
            >
              <div className="flex items-start gap-2">
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-warning" aria-hidden="true" />
                <div className="space-y-1">
                  <h3 id="pbx-section-errors-title" className="text-sm font-medium">
                    {t('PBXConfigTab.sectionErrors.title', { count: Object.keys(sectionErrors(fullConfig)).length })}
                  </h3>
                  <p className="text-xs text-muted-foreground">{t('PBXConfigTab.sectionErrors.description')}</p>
                </div>
              </div>
              <ul className="space-y-1 pl-6 text-xs">
                {Object.entries(sectionErrors(fullConfig)).map(([section, error]) => (
                  <li key={section}>
                    <span className="font-medium">{t(`PBXConfigTab.sectionNames.${section}`, { defaultValue: humanizeValue(section) })}</span>
                    {': '}
                    <span className="break-words text-muted-foreground">{error}</span>
                  </li>
                ))}
              </ul>
            </section>
          )}
          {/* Summary row */}
          <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-7 gap-3">
            {[
              { label: t('PBXConfigTab.summary.extensions'), key: 'extensions' },
              { label: t('PBXConfigTab.summary.trunks'), key: 'trunks' },
              { label: t('PBXConfigTab.summary.ringGroups'), key: 'ring_groups' },
              { label: t('PBXConfigTab.summary.dids'), key: 'dids' },
              { label: t('PBXConfigTab.summary.timeConditions'), key: 'time_conditions' },
              { label: t('PBXConfigTab.summary.contacts'), key: 'contacts' },
              { label: t('PBXConfigTab.summary.recordings'), key: 'system_recordings' },
              { label: t('PBXConfigTab.summary.featureCodes'), key: 'feature_codes' },
              { label: t('PBXConfigTab.summary.modules'), key: 'installed_modules' },
              { label: t('PBXConfigTab.summary.outboundRoutes'), key: 'outbound_routes' },
              { label: t('PBXConfigTab.summary.announcements'), key: 'announcements' },
              { label: t('PBXConfigTab.summary.certificates'), key: 'certificates' },
              { label: t('PBXConfigTab.summary.backupJobs'), key: 'backup_jobs' },
              { label: t('PBXConfigTab.summary.amiManagers'), key: 'ami_managers' },
            ].map(({ label, key }) => (
              <div key={label} className="bg-card rounded-lg border border-border p-3 text-center">
                <p className="text-2xl font-bold">{sectionCount(fullConfig, key)}</p>
                <p className="text-xs text-muted-foreground">{label}</p>
              </div>
            ))}
          </div>

          <RoutingConfigSection fullConfig={fullConfig} />
          <AnnouncementsConfigSection fullConfig={fullConfig} />
          <SecurityConfigSection fullConfig={fullConfig} />
          <SystemConfigSection fullConfig={fullConfig} />
        </div>
      )}
    </div>
  );
}
