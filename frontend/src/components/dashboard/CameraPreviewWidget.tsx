// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN - Camera Preview Widget
 * 
 * Live camera thumbnails with status
 */

import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { motion } from 'framer-motion';
import { 
  Video, 
  VideoOff, 
  Maximize2, 
  Camera,
} from 'lucide-react';
import { Button } from '@/components/ui/button';
import { statusText } from '@/lib/statusText';
import { cn } from '@/lib/utils';
import { camerasApi } from '@/lib/api/cameras';
import { NOT_REPORTED, shownCameraStatus } from '@/lib/cameraStatus';
import { pressable, PRESSABLE_FOCUS } from '@/lib/pressable';
import { Skeleton } from '@/components/ui/skeleton';

interface CameraPreview {
  id: string;
  name: string;
  location?: string;
  status: 'online' | 'offline' | 'recording' | 'error' | 'unknown';
  nvr?: { reports_camera_status?: boolean | null } | null;
  thumbnail?: string;
  isRecording?: boolean;
}

interface CameraPreviewWidgetProps {
  cameras: CameraPreview[];
  /** The camera list has not arrived yet: show placeholders, not "No cameras configured". */
  isLoading?: boolean;
  /** The camera list could not be read: say so, not "No cameras configured". */
  isError?: boolean;
  maxDisplay?: number;
  onViewCamera?: (cameraId: string) => void;
  onViewAll?: () => void;
  className?: string;
}

const statusColors = {
  online: 'bg-success',
  offline: 'bg-muted-foreground',
  recording: 'bg-destructive animate-pulse',
  error: 'bg-warning',
  unknown: 'bg-muted-foreground',
};

export function CameraPreviewWidget({
  cameras,
  isLoading = false,
  isError = false,
  maxDisplay = 4,
  onViewCamera,
  onViewAll,
  className,
}: CameraPreviewWidgetProps) {
  const { t } = useTranslation('common');
  const displayCameras = cameras.slice(0, maxDisplay);
  const remainingCount = cameras.length - maxDisplay;

  if (cameras.length === 0 && isLoading) {
    return (
      <div className={cn('grid grid-cols-2 gap-3 py-4', className)} aria-busy="true">
        {Array.from({ length: maxDisplay }).map((_, i) => (
          <Skeleton key={i} className="aspect-video w-full" />
        ))}
      </div>
    );
  }

  if (cameras.length === 0 && isError) {
    return (
      <div className={cn('flex flex-col items-center justify-center py-12', className)} role="alert">
        <Camera className="h-12 w-12 text-muted-foreground/30" />
        <p className="mt-4 text-sm text-muted-foreground">{t('CameraPreviewWidget.loadFailed')}</p>
      </div>
    );
  }

  if (cameras.length === 0) {
    return (
      <div className={cn('flex flex-col items-center justify-center py-12', className)}>
        <Camera className="h-12 w-12 text-muted-foreground/30" />
        <p className="mt-4 text-sm text-muted-foreground">{t('CameraPreviewWidget.empty.title')}</p>
        <Button variant="outline" size="sm" className="mt-4" onClick={onViewAll} disabled={!onViewAll}>
          {t('CameraPreviewWidget.actions.addCamera')}
        </Button>
      </div>
    );
  }

  return (
    <div className={cn('space-y-4', className)}>
      <div className="grid grid-cols-2 gap-2">
        {displayCameras.map((camera, index) => (
          <CameraThumb
            key={camera.id}
            camera={camera}
            index={index}
            onClick={() => onViewCamera?.(camera.id)}
          />
        ))}
      </div>

      {(remainingCount > 0 || onViewAll) && (
        <Button
          variant="ghost"
          className="w-full"
          onClick={onViewAll}
        >
          {remainingCount > 0
            ? t('CameraPreviewWidget.actions.viewAllCount', { count: cameras.length })
            : t('CameraPreviewWidget.actions.viewAll')
          }
        </Button>
      )}
    </div>
  );
}

function CameraThumb({
  camera,
  index,
  onClick,
}: {
  camera: CameraPreview;
  index: number;
  onClick?: () => void;
}) {
  const { t } = useTranslation('common');
  const [imageError, setImageError] = useState(false);
  const isOnline = camera.status === 'online' || camera.status === 'recording';
  const notReported = shownCameraStatus(camera) === NOT_REPORTED;
  const state = notReported ? t('common:NotReportedBadge.why') : statusText(t, camera.status);
  // No thumbnail given: fetch one snapshot through the short-lived stream
  // token, as the Cameras page does. Offline cameras keep the placeholder.
  const [snapshot, setSnapshot] = useState<string | undefined>();
  useEffect(() => {
    if (camera.thumbnail || !isOnline) return;
    let cancelled = false;
    camerasApi
      .getSnapshotUrlAsync(camera.id)
      .then((url) => { if (!cancelled) setSnapshot(`${url}&_t=${Date.now()}`); })
      .catch(() => { if (!cancelled) setImageError(true); });
    return () => { cancelled = true; };
  }, [camera.id, camera.thumbnail, isOnline]);
  const thumbnail = camera.thumbnail ?? snapshot;

  return (
    <motion.div
      initial={{ opacity: 0, scale: 0.95 }}
      animate={{ opacity: 1, scale: 1 }}
      transition={{ delay: index * 0.05 }}
      className={cn('group relative aspect-video overflow-hidden rounded-lg bg-muted cursor-pointer', PRESSABLE_FOCUS)}
      onClick={onClick}
      {...pressable(onClick)}
    >
      {/* Thumbnail or placeholder */}
      {thumbnail && !imageError ? (
        <img
          src={thumbnail}
          alt={camera.name}
          className="h-full w-full object-cover"
          onError={() => setImageError(true)}
        />
      ) : (
        <div className="flex h-full w-full items-center justify-center">
          {isOnline ? (
            <Video className="h-8 w-8 text-muted-foreground/70" />
          ) : (
            <VideoOff className="h-8 w-8 text-muted-foreground/70" />
          )}
        </div>
      )}

      {/* Status indicator */}
      <div className="absolute top-2 left-2 flex items-center gap-1.5">
        {/* The dot's colour is the camera's state; say it for screen readers and on hover. */}
        <span
          className={cn('h-2 w-2 rounded-full', notReported ? 'bg-card border border-muted-foreground' : statusColors[camera.status])}
          title={state}
        />
        <span className="sr-only">{state}</span>
        {camera.isRecording && (
          <span className="text-[10px] font-medium text-destructive-foreground bg-destructive px-1 rounded">
            {t('CameraPreviewWidget.recording')}
          </span>
        )}
      </div>

      {/* Overlay on hover */}
      <div className="absolute inset-0 bg-gradient-to-t from-black/70 via-black/20 to-transparent opacity-0 group-hover:opacity-100 transition-opacity">
        <div className="absolute bottom-0 left-0 right-0 p-2">
          <p title={camera.name} className="text-xs font-medium text-white truncate">{camera.name}</p>
          {camera.location && (
            <p title={camera.location} className="text-[10px] text-white/70 truncate">{camera.location}</p>
          )}
        </div>
        <div className="absolute top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2">
          <Maximize2 className="h-6 w-6 text-white" />
        </div>
      </div>

      {/* Name label (always visible) */}
      <div className="absolute bottom-0 left-0 right-0 bg-gradient-to-t from-black/60 to-transparent p-2 group-hover:opacity-0 transition-opacity">
        <p title={camera.name} className="text-[10px] font-medium text-white truncate">{camera.name}</p>
      </div>
    </motion.div>
  );
}
