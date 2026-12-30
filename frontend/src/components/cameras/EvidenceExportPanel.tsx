// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { RecorderClockLines } from './RecorderClockLines';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Download,
  FileArchive,
  Loader2,
  ShieldCheck,
  Trash2,
} from 'lucide-react';

import { evidenceApi, getApiErrorMessage, type EvidenceArchive } from '@/lib/api';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { useToast } from '@/hooks/use-toast';
import { useConfirm } from '@/hooks';
import { ViewOnlyNote } from '@/components/auth/writeAccess';
import { useMayChangeEvidence, useMayKeepEvidence, useMayReadEvidence } from './cameraPermissions';
import { formatDateTime } from '@/lib/formatLocale';
import { formatBytes } from '@/lib/bytes';
import { toLocalInput } from '@/lib/localInput';
import { NativeSelect } from '@/components/ui/native-select';
import { Checkbox } from '@/components/ui/checkbox';

import { pollUntilFinal } from '@/lib/api/liveRead';
const DURATIONS = [
  { v: 30, label: '30s' },
  { v: 60, label: '1m' },
  { v: 300, label: '5m' },
  { v: 900, label: '15m' },
  { v: 1800, label: '30m' },
  { v: 3600, label: '1h' },
];

/**
 * Batch evidence export for the multi-playback grid: place the SAME recorded
 * window on legal hold for every camera in the grid at once. Each camera gets
 * its own sealed, SHA-256-hashed clip (chain-of-custody); ready clips can be
 * pulled individually or as one ZIP bundle with a manifest.
 */
export function EvidenceExportPanel({
  cameraIds,
  playheadMs,
  siteOf,
}: {
  cameraIds: string[];
  playheadMs: number;
  /** The site of a camera, for an account with another level at each site. */
  siteOf?: (cameraId: string) => string | undefined;
}) {
  const { t } = useTranslation('cameras');
  const qc = useQueryClient();
  const { toast } = useToast();
  const confirm = useConfirm();
  const mayKeep = useMayKeepEvidence();
  const mayChange = useMayChangeEvidence();
  // One hold for all cameras of the grid: the server refuses it whole when one of them is at a view-only site.
  const mayHold = mayKeep && cameraIds.every((cid) => mayChange('write', siteOf?.(cid)));
  const mayRead = useMayReadEvidence();

  const holdWindow = (h: EvidenceArchive) => `${formatDateTime(new Date(h.start_time))} → ${formatDateTime(new Date(h.end_time), 'time')}`;
  const holdName = (h: EvidenceArchive) => (h.camera_name ? `${h.camera_name}: ${holdWindow(h)}` : holdWindow(h));

  const [open, setOpen] = useState(false);
  const [startInput, setStartInput] = useState('');
  const [durationSec, setDurationSec] = useState(60);
  const [watermark, setWatermark] = useState(true);

  // Seed the start field from the playhead the first time the panel opens.
  // Once only: an emptied field stays empty while the playback goes on.
  const seeded = useRef(false);
  useEffect(() => {
    if (!open || seeded.current || !playheadMs) return;
    seeded.current = true;
    setStartInput(toLocalInput(playheadMs));
  }, [open, playheadMs]);

  const { data: holds, isError: holdsFailed, error: holdsError } = useQuery({
    queryKey: ['evidence', 'all'],
    queryFn: () => evidenceApi.list().then((r) => r.data.items),
    refetchInterval: pollUntilFinal(10_000),
    enabled: open && mayRead,
  });
  const gridHolds = (holds ?? []).filter((h) => cameraIds.includes(h.camera_id));
  const readyIds = gridHolds.filter((h) => h.status === 'ready').map((h) => h.id);

  const startMs = startInput ? new Date(startInput).getTime() : 0;
  const endMs = startMs + durationSec * 1000;
  const valid = cameraIds.length > 0 && startMs > 0 && durationSec > 0;

  const batchMut = useMutation({
    mutationFn: () =>
      evidenceApi.createBatch({
        camera_ids: cameraIds,
        start_time: new Date(startMs).toISOString(),
        end_time: new Date(endMs).toISOString(),
        watermark,
      }),
    onSuccess: (res) => {
      qc.invalidateQueries({ queryKey: ['evidence'] });
      toast({ title: t('MultiPlaybackPage.evidence.held', { count: res.data.items.length }) });
    },
    onError: (err) =>
      toast({
        title: t('MultiPlaybackPage.evidence.failed'),
        description: getApiErrorMessage(err, ''),
        variant: 'destructive',
      }),
  });
  const deleteMut = useMutation({
    mutationFn: (id: string) => evidenceApi.remove(id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['evidence'] }),
    // Surface 409 (still archiving) / 403 (role downgraded) instead of a
    // silent no-op, mirrors batchMut's onError.
    onError: (err) =>
      toast({
        title: t('MultiPlaybackPage.evidence.releaseFailed'),
        description: getApiErrorMessage(err, ''),
        variant: 'destructive',
      }),
  });

  return (
    <div className="rounded-lg border bg-card">
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        className="flex w-full items-center gap-2 px-3 py-2 text-sm font-medium"
      >
        <ShieldCheck className="h-4 w-4 text-primary" />
        {t('MultiPlaybackPage.evidence.title')}
        <span className="ml-auto text-xs text-muted-foreground">
          {cameraIds.length} {t('MultiPlaybackPage.evidence.camerasInGrid')}
        </span>
      </button>

      {open && (
        <div className="space-y-3 border-t px-3 py-3">
          <ViewOnlyNote show={!mayKeep} />
          {mayKeep && !mayHold && (
            <p className="text-sm text-muted-foreground">{t('MultiPlaybackPage.evidence.viewOnlySite')}</p>
          )}
          {/* Window controls */}
          <div className="flex flex-wrap items-end gap-2">
            <div className="flex flex-col gap-1">
              <label className="text-[11px] font-medium text-muted-foreground">
                {t('MultiPlaybackPage.evidence.start')}
              </label>
              <Input aria-label={t('MultiPlaybackPage.evidence.start')}
                type="datetime-local"
                value={startInput}
                onChange={(e) => setStartInput(e.target.value)}
                className="h-8 w-52 text-xs"
              />
            </div>
            <div className="flex flex-col gap-1">
              <label className="text-[11px] font-medium text-muted-foreground">
                {t('MultiPlaybackPage.evidence.duration')}
              </label>
              <NativeSelect aria-label={t('MultiPlaybackPage.evidence.duration')}
                value={durationSec}
                onChange={(e) => setDurationSec(Number(e.target.value))}
                className="h-8 px-2 text-xs"
              >
                {DURATIONS.map((d) => (
                  <option key={d.v} value={d.v}>
                    {d.label}
                  </option>
                ))}
              </NativeSelect>
            </div>
            <label className="flex items-center gap-1.5 pb-1.5 text-xs text-muted-foreground cursor-pointer select-none">
              <Checkbox
                checked={watermark}
                onCheckedChange={(v) => setWatermark(v === true)}
              />
              {t('MultiPlaybackPage.evidence.watermark')}
            </label>
            <Button
              size="sm"
              disabled={!mayHold || !valid || batchMut.isPending}
              onClick={() => batchMut.mutate()}
              className="gap-1.5"
            >
              {batchMut.isPending ? (
                <Loader2 className="h-4 w-4 animate-spin" />
              ) : (
                <ShieldCheck className="h-4 w-4" />
              )}
              {t('MultiPlaybackPage.evidence.holdN', { count: cameraIds.length })}
            </Button>
          </div>
          <p className="text-[11px] text-muted-foreground">
            {t('MultiPlaybackPage.evidence.hint')}
          </p>

          {/* Holds for the cameras in this grid. A failed list is not "no holds": a hold may exist and not show. */}
          {holdsFailed && !holds && (
            <p role="alert" className="text-xs text-destructive">
              {t('MultiPlaybackPage.evidence.holdsUnavailable', { reason: getApiErrorMessage(holdsError, '') })}
            </p>
          )}
          {gridHolds.length > 0 && (
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium">
                  {t('MultiPlaybackPage.evidence.holdsTitle')}
                </span>
                {mayKeep && readyIds.length > 1 && (
                  <Button asChild size="sm" variant="outline" className="h-7 gap-1.5 text-xs"><a href={evidenceApi.bundleUrl(readyIds)}>
                      <FileArchive className="h-3.5 w-3.5" />
                      {t('MultiPlaybackPage.evidence.downloadBundle', { count: readyIds.length })}
                    </a></Button>
                )}
              </div>
              <div className="divide-y rounded-md border">
                {gridHolds.map((h: EvidenceArchive) => (
                  <div key={h.id} className="flex items-center justify-between gap-2 px-3 py-2">
                    <div className="min-w-0">
                      <div title={h.camera_name ?? undefined} className="truncate text-xs font-medium">{h.camera_name}</div>
                      {/* Two holds of one camera differ in their time only. */}
                      <div className="text-[11px] text-muted-foreground">{holdWindow(h)}</div>
                      <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-muted-foreground">
                        {h.status === 'ready' ? (
                          <span className="inline-flex items-center gap-1 text-success">
                            <ShieldCheck className="h-3 w-3" />
                            {t('CameraDetailPage.recordings.evidence.statusReady')}
                          </span>
                        ) : h.status === 'failed' ? (
                          <span className="text-destructive">
                            {t('CameraDetailPage.recordings.evidence.statusFailed')}
                            {h.error ? `: ${h.error}` : ''}
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1">
                            <Loader2 className="h-3 w-3 animate-spin" />
                            {t('CameraDetailPage.recordings.evidence.statusArchiving')}
                          </span>
                        )}
                        {h.file_size ? <span>· {formatBytes(h.file_size)}</span> : null}
                      </div>
                      <RecorderClockLines clock={h.recorder_clock} className="text-[11px]" />
                      {h.sha256 && (
                        <div className="truncate font-mono text-[10px] text-muted-foreground" title={h.sha256}>
                          SHA-256 {h.sha256}
                        </div>
                      )}
                    </div>
                    <div className="flex shrink-0 items-center gap-1">
                      {mayKeep && h.status === 'ready' && (
                        <Button asChild variant="ghost" size="icon" className="h-7 w-7">
                          <a
                            href={evidenceApi.downloadUrl(h.id)}
                            title={t('CameraDetailPage.recordings.evidence.download')}
                            aria-label={t('rowAction', { action: t('CameraDetailPage.recordings.evidence.download'), row: holdName(h) })}
                          >
                            <Download className="h-3.5 w-3.5" />
                          </a>
                        </Button>
                      )}
                      <Button
                        variant="ghost"
                        size="icon"
                        className="h-7 w-7 text-destructive"
                        aria-label={t('rowAction', { action: t('CameraDetailPage.recordings.evidence.release'), row: holdName(h) })} title={t('CameraDetailPage.recordings.evidence.release')}
                        disabled={!mayChange('admin', siteOf?.(h.camera_id)) || deleteMut.isPending}
                        onClick={async () => {
                          const ok = await confirm({
                            title: t('CameraDetailPage.recordings.evidence.confirmReleaseTitle'),
                            description: t('CameraDetailPage.recordings.evidence.confirmReleaseBody'),
                            items: [holdName(h)],
                            confirmLabel: t('CameraDetailPage.recordings.evidence.releaseAction'),
                            destructive: true,
                          });
                          if (ok) {
                            deleteMut.mutate(h.id);
                          }
                        }}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </Button>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
