// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * WallCell · Single cell in the camera wall grid
 *
 * Renders either:
 *  - Snapshot thumbnail (default, adaptive refresh via engine)
 *  - Live stream (in live stream mode)
 *  - Video replay (when instant replay is active)
 *  - Empty placeholder (no camera assigned)
 *
 * Supports:
 *  - Event-triggered highlight (pulsing red border + badge)
 *  - Drag-and-drop (accept cameras from sidebar, reorder between cells)
 *  - Right-click context menu (replay, live view, detail, remove)
 *
 * Optimised for 64-cell grids with:
 *  - CSS contain: layout style paint
 *  - CSS contain: content (GPU-friendly without layer promotion overhead)
 *  - Minimal re-renders via memo + stable callbacks
 */

import { memo, useCallback, useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import {
  Camera,
  VideoOff,
  Maximize2,
  X,
  Loader2,
  Volume2,
  Move,
  Circle,
  Rewind,
} from 'lucide-react';
import { formatDateTime } from '@/lib/formatLocale';
import { useServerReach } from '@/lib/serverReach';
import { cn } from '@/lib/utils';
import { NOT_REPORTED, shownCameraStatus } from '@/lib/cameraStatus';
import { MseLivePlayer } from '../MseLivePlayer';
import { cameraEventLabel } from '../cameraEventTypes';
import type { WallCamera, CellHighlight, CellReplay } from './types';
import { useCanvasStream } from './useCanvasStream';
import { EmptyTileMenu, WallTileMenu, type TileChoice } from './WallTileMenu';

// ---------------------------------------------------------------------------
// Props
// ---------------------------------------------------------------------------

export interface WallCellProps {
  /** Camera to display (null = empty slot) */
  camera: WallCamera | null;
  /** Pre-fetched snapshot URL from the engine */
  snapshotSrc: string;
  /** Whether the snapshot is currently being refreshed */
  snapshotLoading: boolean;
  /** Whether the snapshot had an error */
  snapshotError: boolean;
  /** When the picture arrived */
  snapshotAt?: number;
  /** Every try since then failed: the tile says from when its picture is */
  snapshotOld?: boolean;
  /** Cell index in the grid */
  index: number;
  /** Stream quality in live mode */
  streamQuality: 'sub' | 'main';
  /** Stream mode: 'snapshot' or 'live' */
  streamMode: 'snapshot' | 'live';
  /** Whether to show camera label overlay */
  showLabel: boolean;
  /** Whether to show status indicator */
  showStatus: boolean;
  /** Whether this is a compact cell (high grid density) */
  compact: boolean;
  /** Event highlight state (null = not highlighted) */
  highlighted?: CellHighlight | null;
  /** Replay state (null = not replaying) */
  replay?: CellReplay | null;
  /** Called when user wants to focus/enlarge this cell */
  onFocus: (cameraId: string) => void;
  /** Called when user removes a camera from this cell */
  onRemove: (index: number) => void;
  /** Called when user double-clicks to open detail view */
  onOpenDetail: (cameraId: string) => void;
  /** Called when a camera is dropped onto this cell (drag-drop) */
  onCameraAssign?: (index: number, cameraId: string) => void;
  /** Cameras that the tile's menu can put here */
  choices?: TileChoice[];
  /** Called when one of them is chosen in the menu: the focus stays in the tile */
  onCameraChoose?: (index: number, cameraId: string) => void;
  /** Called when user requests instant replay */
  onReplay?: (index: number, seconds: number) => void;
  /** Called when user cancels replay */
  onCancelReplay?: (index: number) => void;
  /** Target FPS for canvas-based streaming (adaptive based on cell count) */
  targetFps?: number;
  /** Stagger delay in ms for stream startup (prevents burst connections) */
  staggerMs?: number;
  /** Whether this cell is within the progressive live loading budget */
  withinLiveBudget?: boolean;
  /** Set on a tile that gets no live stream because this many play already; its snapshots are paused too */
  liveLimit?: number;
}

const NO_CHOICES: TileChoice[] = [];

export const WallCell = memo(function WallCell({
  camera,
  snapshotSrc,
  snapshotLoading,
  snapshotError,
  snapshotAt,
  snapshotOld = false,
  index,
  streamQuality,
  streamMode,
  showLabel,
  showStatus,
  compact,
  highlighted,
  replay,
  onFocus,
  onRemove,
  onOpenDetail,
  onCameraAssign,
  choices = NO_CHOICES,
  onCameraChoose,
  onReplay,
  onCancelReplay,
  targetFps = 10,
  staggerMs = 0,
  withinLiveBudget = true,
  liveLimit,
}: WallCellProps) {
  const { t } = useTranslation(['common', 'cameras']);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const isOnline = camera && (camera.status === 'online' || camera.status === 'recording');
  const [dragOver, setDragOver] = useState(false);
  /** Where the right button was pressed, inside the tile */
  const [menuAt, setMenuAt] = useState<{ x: number; y: number } | null>(null);

  // Should this cell show a live stream? (live mode AND within budget)
  const shouldShowLive = streamMode === 'live' && withinLiveBudget && !!isOnline && !replay;

  // Preferred live transport = MSE (true video, go2rtc). On failure we fall back
  // to the canvas-MJPEG engine, then to snapshots. Reset when the camera changes.
  const [mseError, setMseError] = useState(false);
  const cellCameraId = camera?.id ?? null;
  // Also when the server was away and is back. The streams give up after half a minute, and the tile then showed an old
  // picture until the wall was opened again.
  const returns = useServerReach((s) => s.returns);
  useEffect(() => {
    setMseError(false);
  }, [cellCameraId, returns]);
  const useMjpegFallback = shouldShowLive && mseError;

  // Canvas-based MJPEG streaming with auto-reconnect, only after MSE fails, so
  // we don't run two live transports per cell.
  const { isStreaming, hasError: canvasError, reconnecting, actualFps } = useCanvasStream({
    cameraId: useMjpegFallback && camera ? camera.id : null,
    canvasRef,
    enabled: useMjpegFallback,
    targetFps,
    quality: streamQuality,
    staggerMs,
  });

  const handleDoubleClick = useCallback(() => {
    if (camera) onOpenDetail(camera.id);
  }, [camera, onOpenDetail]);

  const handleFocus = useCallback(
    (e: React.MouseEvent) => {
      e.stopPropagation();
      if (camera && isOnline) onFocus(camera.id);
    },
    [camera, isOnline, onFocus],
  );

  const handleRemove = useCallback(
    (e: React.MouseEvent) => {
      e.stopPropagation();
      onRemove(index);
    },
    [index, onRemove],
  );

  // ── Drag-and-drop handlers ──
  const handleDragOver = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    e.dataTransfer.dropEffect = 'move';
    setDragOver(true);
  }, []);

  const handleDragLeave = useCallback(() => {
    setDragOver(false);
  }, []);

  const handleDrop = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    setDragOver(false);
    // The payload originates from this app's own draggable cells/sidebar
    // (set via dataTransfer), so a format regex only rejected legitimate
    // non-UUID camera ids. Assign directly.
    const cameraId = e.dataTransfer.getData('text/plain');
    if (cameraId && onCameraAssign) {
      onCameraAssign(index, cameraId);
    }
  }, [index, onCameraAssign]);

  const handleDragStart = useCallback((e: React.DragEvent) => {
    if (!camera) return;
    e.dataTransfer.setData('text/plain', camera.id);
    e.dataTransfer.setData('application/x-wall-cell-index', String(index));
    e.dataTransfer.effectAllowed = 'move';
  }, [camera, index]);

  // ── The tile's menu, at the pointer ──
  const handleContextMenu = useCallback((e: React.MouseEvent) => {
    e.preventDefault();
    e.stopPropagation();
    const tile = e.currentTarget.getBoundingClientRect();
    setMenuAt({ x: e.clientX - tile.left, y: e.clientY - tile.top });
  }, []);

  const choose = onCameraChoose && ((cameraId: string) => onCameraChoose(index, cameraId));

  // ── Empty cell ──
  if (!camera) {
    return (
      <div
        className={cn(
          'relative w-full h-full bg-muted/30 border border-dashed rounded-sm flex items-center justify-center transition-colors',
          dragOver ? 'border-primary bg-primary/5 border-2' : 'border-muted-foreground/15',
        )}
        style={{ contain: 'layout style paint' }}
        onDragOver={handleDragOver}
        onDragLeave={handleDragLeave}
        onDrop={handleDrop}
      >
        {choose && choices.length > 0 ? (
          <EmptyTileMenu index={index} compact={compact} choices={choices} onChoose={choose} />
        ) : (
          <Camera className={cn('text-muted-foreground/20', compact ? 'h-4 w-4' : 'h-6 w-6')} />
        )}
      </div>
    );
  }

  /** An old picture looks like the present one, so it carries its time. */
  const pictureTime = snapshotSrc && snapshotAt !== undefined && (
    <div
      className={cn(
        'absolute left-1/2 -translate-x-1/2 z-10 max-w-full truncate rounded bg-warning text-black font-medium',
        compact ? 'bottom-4 px-1 text-[9px]' : 'bottom-7 px-1.5 py-0.5 text-[11px]',
      )}
    >
      {t('WallCell.status.pictureFrom', { time: formatDateTime(snapshotAt, Date.now() - snapshotAt < 12 * 3_600_000 ? 'timeShort' : 'dayTime') })}
    </div>
  );

  const menu = (
    <WallTileMenu
      camera={camera}
      index={index}
      online={!!isOnline}
      compact={compact}
      choices={choices}
      pointer={menuAt}
      onPointerClose={() => setMenuAt(null)}
      onChoose={choose}
      onReplay={onReplay && ((seconds) => onReplay(index, seconds))}
      onLiveView={() => onFocus(camera.id)}
      onOpenDetail={() => onOpenDetail(camera.id)}
      onRemove={() => onRemove(index)}
    />
  );

  // ── Offline cell ──
  if (!isOnline) {
    return (
      <div
        className={cn(
          'relative w-full h-full bg-muted rounded-sm overflow-hidden group',
          highlighted && 'ring-2 ring-destructive animate-pulse',
        )}
        style={{ contain: 'layout style paint' }}
        onDoubleClick={handleDoubleClick}
        onContextMenu={handleContextMenu}
        draggable
        onDragStart={handleDragStart}
        onDragOver={handleDragOver}
        onDragLeave={handleDragLeave}
        onDrop={handleDrop}
      >
        <div className="w-full h-full flex items-center justify-center">
          <VideoOff className={cn('text-muted-foreground/30', compact ? 'h-4 w-4' : 'h-8 w-8')} />
        </div>
        {showLabel && (
          <div className="absolute bottom-0 left-0 right-0 bg-gradient-to-t from-black/60 to-transparent px-1.5 py-1">
            <span className={cn('text-white font-medium truncate block', compact ? 'text-[9px]' : 'text-xs')} title={camera.name}>
              {camera.name}
            </span>
          </div>
        )}
        {showStatus && (
          <div className="absolute top-1 left-1">
            <Circle className="h-2 w-2 fill-destructive text-destructive" />
          </div>
        )}
        <div className="absolute top-1 right-1 flex gap-1 opacity-0 group-hover:opacity-100 focus-within:opacity-100 has-[[data-state=open]]:opacity-100 pointer-coarse:opacity-100 transition-opacity">
          {menu}
          <button aria-label={t('common:remove')}
            onClick={handleRemove}
            className="h-5 w-5 rounded bg-black/60 hover:bg-black/80 flex items-center justify-center text-white/80 hover:text-white"
          >
            <X className="h-3 w-3" />
          </button>
        </div>
      </div>
    );
  }

  // ── Active cell: live = MSE or MJPEG, else = snapshot, or replay mode. Black in both themes, so it takes the dark
  // colours too: in the light theme "Reconnecting" and the live limit stood grey on grey. ──
  return (
    <div
      className={cn(
        'relative w-full h-full dark on-dark text-foreground bg-black rounded-sm overflow-hidden group',
        highlighted && 'ring-2 ring-destructive animate-pulse',
        dragOver && 'ring-2 ring-primary',
      )}
      style={{ contain: 'layout style paint' }}
      onDoubleClick={handleDoubleClick}
      onContextMenu={handleContextMenu}
      draggable
      onDragStart={handleDragStart}
      onDragOver={handleDragOver}
      onDragLeave={handleDragLeave}
      onDrop={handleDrop}
    >
      {/* ── Replay mode ── */}
      {replay ? (
        <>
          {replay.loading ? (
            <div className="w-full h-full flex items-center justify-center bg-muted/50">
              <Loader2 className="h-6 w-6 animate-spin text-muted-foreground/40" />
            </div>
          ) : replay.videoUrl ? (
            <video
              src={replay.videoUrl}
              aria-label={camera.name}
              autoPlay
              controls
              className="w-full h-full object-contain"
            />
          ) : (
            <div className="w-full h-full flex items-center justify-center bg-muted/50">
              <span className="text-xs text-muted-foreground">{t('WallCell.replay.unavailable')}</span>
            </div>
          )}
          {/* Replay overlay bar */}
          <div className="absolute top-0 left-0 right-0 bg-warning/90 px-2 py-0.5 flex items-center justify-between z-20">
            <span className="text-[10px] text-white font-medium flex items-center gap-1">
              <Rewind className="h-3 w-3" /> {t('WallCell.replay.label')}
            </span>
            {/* The menu here too: a right click opened nothing, and the menu came up by itself once the replay was closed. */}
            <div className="flex items-center gap-1">
              {menu}
              <button aria-label={t('common:cancel')}
                onClick={(e) => { e.stopPropagation(); onCancelReplay?.(index); }}
                className="text-white/80 hover:text-white"
              >
                <X className="h-3 w-3" />
              </button>
            </div>
          </div>
        </>
      ) : shouldShowLive && !mseError ? (
        /* Preferred: true live VIDEO via MSE (sub-stream keeps the grid cheap).
           On failure → mseError flips and we drop to the canvas-MJPEG engine. */
        <MseLivePlayer
          key={`mse-${camera.id}-${streamQuality}`}
          cameraId={camera.id}
          label={camera.name}
          quality={streamQuality}
          muted
          className="w-full h-full object-contain"
          onError={() => setMseError(true)}
        />
      ) : shouldShowLive ? (
        /* Fallback: canvas-based MJPEG live stream */
        canvasError ? (
          /* Stream failed · fall back to snapshot */
          snapshotSrc ? (
            <>
              <img
                src={snapshotSrc}
                alt={camera.name}
                className="w-full h-full object-contain"
                draggable={false}
              />
              {pictureTime}
            </>
          ) : (
            <div className="w-full h-full flex items-center justify-center bg-muted/50">
              <VideoOff className={cn('text-muted-foreground/30', compact ? 'h-4 w-4' : 'h-6 w-6')} />
            </div>
          )
        ) : (
          <>
            <canvas
              ref={canvasRef}
              className="w-full h-full object-contain"
              style={{ imageRendering: 'auto' }}
            />
            {!isStreaming && (
              <div className="absolute inset-0 flex items-center justify-center bg-muted/50">
                {reconnecting ? (
                  <div className="flex flex-col items-center gap-1">
                    <Loader2 className="h-5 w-5 animate-spin text-warning" />
                    {!compact && <span className="text-[10px] text-warning font-medium">{t('WallCell.status.reconnecting')}</span>}
                  </div>
                ) : (
                  <Loader2 className="h-6 w-6 animate-spin text-muted-foreground/40" />
                )}
              </div>
            )}
          </>
        )
      ) : liveLimit !== undefined ? (
        /* No stream, and no snapshots in live mode: say so, not a spinner or an old picture */
        <div className="w-full h-full flex items-center justify-center bg-muted/50 px-1" title={t('WallCell.status.liveLimitHint', { count: liveLimit })}>
          <span className={cn('text-center text-muted-foreground', compact ? 'text-[10px] leading-tight' : 'text-xs')}>
            {t('WallCell.status.liveLimit', { count: liveLimit })}
          </span>
        </div>
      ) : (
        /* Snapshot thumbnail with adaptive refresh */
        <>
          {snapshotSrc ? (
            <>
              <img
                src={snapshotSrc}
                alt={camera.name}
                className="w-full h-full object-contain"
                draggable={false}
              />
              {snapshotOld && pictureTime}
            </>
          ) : snapshotError ? (
            /* Snapshot fetch failed and we have no cached frame · honest
               "unavailable" state instead of a permanent spinner. */
            <div className="w-full h-full flex flex-col items-center justify-center gap-1 bg-muted/50 text-muted-foreground">
              <VideoOff className={cn('opacity-40', compact ? 'h-4 w-4' : 'h-6 w-6')} />
              {!compact && <span className="text-[10px]">{t('WallCell.status.snapshotUnavailable')}</span>}
            </div>
          ) : (
            <div className="w-full h-full flex items-center justify-center bg-muted/50">
              <Loader2 className={cn('animate-spin text-muted-foreground/40', compact ? 'h-4 w-4' : 'h-6 w-6')} />
            </div>
          )}

          {/* Loading indicator · subtle pulse on refresh */}
          {snapshotLoading && snapshotSrc && (
            <div className="absolute top-1 right-1">
              <div className="h-1.5 w-1.5 rounded-full bg-info animate-pulse" />
            </div>
          )}
        </>
      )}

      {/* ── Overlays ── */}

      {/* Event highlight badge */}
      {highlighted && !replay && (
        <div className="absolute top-1 left-1/2 -translate-x-1/2 z-30 bg-destructive/90 text-white text-[9px] font-bold px-2 py-0.5 rounded-full">
          {cameraEventLabel(t, highlighted.type)}
        </div>
      )}

      {/* Live mode indicator with FPS + health */}
      {shouldShowLive && !replay && (
        <div className={cn(
          'absolute z-10 flex items-center gap-0.5 font-bold rounded',
          reconnecting
            ? 'bg-warning/90 text-white'
            : canvasError
              ? 'bg-destructive/90 text-white'
              : 'bg-info/90 text-white',
          compact ? 'top-1 left-1 text-[7px] px-1 py-0' : 'top-1 left-1 text-[9px] px-1.5 py-0.5',
        )}>
          <span className={cn(
            'h-1.5 w-1.5 rounded-full animate-pulse',
            reconnecting ? 'bg-warning' : canvasError ? 'bg-destructive' : 'bg-white',
          )} />
          {reconnecting ? t('WallCell.status.retry') : canvasError ? t('WallCell.status.err') : t('WallCell.status.live')}{actualFps > 0 && !compact ? ` ${actualFps}fps` : ''}
        </div>
      )}

      {/* Recording indicator */}
      {camera.is_recording && !replay && (
        <div className={cn(
          'absolute top-1 z-10 flex items-center gap-0.5 bg-destructive/90 text-white font-bold rounded',
          compact ? 'right-1 text-[7px] px-1 py-0' : 'right-1 text-[9px] px-1.5 py-0.5',
        )}>
          <span className="h-1.5 w-1.5 rounded-full bg-white animate-pulse" />
          {t('WallCell.status.rec')}
        </div>
      )}

      {/* Status dot */}
      {showStatus && !camera.is_recording && !shouldShowLive && !replay && (
        <div className="absolute top-1 left-1 z-10">
          {shownCameraStatus(camera) === NOT_REPORTED ? (
            <span role="img" aria-label={t('common:NotReportedBadge.why')} title={t('common:NotReportedBadge.why')}>
              <Circle className="h-2 w-2 fill-card text-muted-foreground" />
            </span>
          ) : <Circle className="h-2 w-2 fill-success text-success" />}
        </div>
      )}

      {/* Camera name label */}
      {showLabel && !replay && (
        <div className="absolute bottom-0 left-0 right-0 bg-gradient-to-t from-black/70 to-transparent z-10">
          <div className={cn('flex items-center justify-between', compact ? 'px-1 py-0.5' : 'px-2 py-1')}>
            <span className={cn('text-white font-medium truncate', compact ? 'text-[9px] max-w-[70%]' : 'text-xs max-w-[75%]')} title={camera.name}>
              {camera.name}
            </span>
            {!compact && (
              <div className="flex items-center gap-1">
                {camera.has_ptz && <Move className="h-2.5 w-2.5 text-white/60" />}
                {camera.has_audio && <Volume2 className="h-2.5 w-2.5 text-white/60" />}
              </div>
            )}
          </div>
        </div>
      )}

      {/* Hover controls. The layer sits over the name label, so the full name is its hover hint. */}
      {!replay && (
        <div
          className="absolute inset-0 opacity-0 group-hover:opacity-100 focus-within:opacity-100 has-[[data-state=open]]:opacity-100 transition-opacity z-20"
          title={camera.name}
        >
          <div className="absolute top-1 right-1 flex gap-1">
            {menu}
            {isOnline && (
              <button
                onClick={handleFocus}
                className={cn(
                  'rounded bg-black/60 hover:bg-black/80 flex items-center justify-center text-white/80 hover:text-white',
                  compact ? 'h-5 w-5' : 'h-6 w-6',
                )}
                aria-label={t('cameras:WallCell.enlarge', { name: camera.name })} title={t('WallCell.actions.enlarge')}
              >
                <Maximize2 className={compact ? 'h-2.5 w-2.5' : 'h-3 w-3'} />
              </button>
            )}
            <button
              onClick={handleRemove}
              className={cn(
                'rounded bg-black/60 hover:bg-black/80 flex items-center justify-center text-white/80 hover:text-white',
                compact ? 'h-5 w-5' : 'h-6 w-6',
              )}
              aria-label={t('cameras:WallCell.remove', { name: camera.name })} title={t('WallCell.actions.remove')}
            >
              <X className={compact ? 'h-2.5 w-2.5' : 'h-3 w-3'} />
            </button>
          </div>
        </div>
      )}
    </div>
  );
});
