// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * CameraWallPopout · Standalone camera wall page for pop-out windows
 *
 * Opens in a new browser window via the "Pop Out" button on the main wall.
 * No sidebar, no PageHeader · pure wall view for security monitors.
 *
 * Reads configuration from URL search params:
 *   ?layout=4x4&cameras=id1,id2,...&quality=sub&mode=live
 */

import { useMemo, useEffect } from 'react';
import { useTranslation } from 'react-i18next';
import { useSearchParams } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { useSiteStore } from '@/stores/siteStore';
import { CameraWall } from '@/components/cameras/wall/CameraWall';
import { wallLayoutFrom } from '@/components/cameras/wall/types';
import { mapToWallCameras } from '@/components/cameras/wall/mapToWallCamera';
import { TooltipProvider } from '@/components/ui/tooltip';
import { readAllCameras } from './readAllCameras';

import { isAccessGone, pollUntilFinal } from '@/lib/api/liveRead';

export default function CameraWallPopout() {
  const { t } = useTranslation('cameras');
  const [searchParams] = useSearchParams();
  const selectedSiteId = useSiteStore((s) => s.selectedSiteId);

  // Parse URL params
  const layout = useMemo(() => wallLayoutFrom(searchParams), [searchParams]);

  const initialCameraIds = useMemo(() => {
    const c = searchParams.get('cameras');
    return c ? c.split(',').filter(Boolean) : [];
  }, [searchParams]);

  const streamMode = useMemo(() => {
    const m = searchParams.get('mode');
    return m === 'live' ? 'live' : 'snapshot';
  }, [searchParams]);

  // Set window title
  useEffect(() => {
    document.title = `FreeSDN · ${t('CameraWallPopout.documentTitle')}`;
  }, [t]);

  // Fetch cameras
  const { data: lastRead, isLoading, isError, error } = useQuery({
    queryKey: ['cameras', 'popout-wall', selectedSiteId],
    queryFn: async () => {
      return readAllCameras({ site_id: selectedSiteId || undefined });
    },
    refetchInterval: pollUntilFinal(30_000),
  });

  const camerasData = isAccessGone(error) ? undefined : lastRead;
  const cameras = useMemo(() => mapToWallCameras(camerasData), [camerasData]);

  if (isLoading) {
    return (
      <div className="h-dvh w-screen on-dark bg-black flex items-center justify-center">
        <div className="text-white/60 text-sm">{t('CameraWallPopout.loading')}</div>
      </div>
    );
  }

  // A failed refresh keeps the wall and its hand-placed tiles
  if (isError && !camerasData) {
    return (
      <main className="h-dvh w-screen on-dark bg-black flex items-center justify-center">
        <h1 className="sr-only">{t('CameraWallPopout.documentTitle')}</h1>
        <div role="alert" className="text-destructive text-sm">{t('CameraWallPopout.error')}</div>
      </main>
    );
  }

  return (
    <TooltipProvider>
      {/* A pop-out window without MainLayout: its own main landmark and page heading. Black in both themes, so the
          toolbar takes the dark colours too. */}
      <main className="h-dvh w-screen dark on-dark text-foreground bg-black p-2 flex flex-col">
        <h1 className="sr-only">{t('CameraWallPopout.documentTitle')}</h1>
        <CameraWall
          cameras={cameras}
          initialLayout={layout}
          initialCameraIds={initialCameraIds}
          initialStreamMode={streamMode}
          onOpenDetail={(id) => {
            window.open(`/cameras/${id}`, '_blank', 'noopener,noreferrer');
          }}
          height="calc(100dvh - 60px)"
          className="flex-1"
        />
      </main>
    </TooltipProvider>
  );
}
