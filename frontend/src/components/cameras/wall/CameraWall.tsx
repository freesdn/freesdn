// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * CameraWall · Enterprise-grade multi-channel surveillance wall
 *
 * Handles up to 64 simultaneous camera feeds with:
 *  - Adaptive snapshot refresh (fewer cameras → faster refresh)
 *  - Live MJPEG mode (all cells stream simultaneously)
 *  - Staggered request scheduling (prevents burst loading)
 *  - Enlarge (opens the camera's live view)
 *  - Event-triggered cell highlighting (pulsing red border + badge)
 *  - Drag-and-drop camera placement from sidebar
 *  - Right-click context menu with instant replay
 *  - Auto-cycle through camera pages
 *  - Pop-out wall to new window
 *  - Fullscreen with dark theme enforcement
 *  - Layout presets: 1×1, 1+5, 2×2, 3×3, 4×4, 5×5, 6×6, 8×8
 *  - Display controls: labels, status indicators, stream quality
 *  - Keyboard shortcuts: F = fullscreen, L = live, arrows = page
 *
 * Inspired by UniFi Protect, Hikvision iVMS-4200, and Blue Iris.
 */

import { useState, useCallback, useMemo, useRef, useEffect } from 'react';
import { useTranslation } from 'react-i18next';
import { cn } from '@/lib/utils';
import { getApiErrorMessage } from '@/lib/api';
import { useToastHelpers } from '@/components/ui/toast';
import { camerasApi, type StreamStats } from '@/lib/api/cameras';
import { FOCUS_PLACE } from '@/lib/focusPlace';
import { clampPage } from '@/lib/paging';
import { CameraLiveViewModal } from '../CameraLiveViewModal';
import {
  type WallLayout,
  type WallCamera,
  type WallState,
  type CellHighlight,
  type CellReplay,
  DEFAULT_WALL_STATE,
  LAYOUT_CELL_COUNT,
} from './types';
import { hasOwnKeys } from './ownKeys';
import { getTargetFps } from './useCanvasStream';
import { useSnapshotEngine } from './useSnapshotEngine';
import { WallCell } from './WallCell';
import { WallToolbar } from './WallToolbar';
import { WallCameraSidebar } from './WallCameraSidebar';
import type { TileChoice } from './WallTileMenu';

// ---------------------------------------------------------------------------
// Props
// ---------------------------------------------------------------------------

interface CameraWallProps {
  /** All available cameras (the wall pages through online ones) */
  cameras: WallCamera[];
  /** Initial layout override */
  initialLayout?: WallLayout;
  /** Initial camera IDs to show */
  initialCameraIds?: string[];
  /** Initial stream mode */
  initialStreamMode?: 'snapshot' | 'live';
  /** Called when user double-clicks a cell for detail view */
  onOpenDetail?: (cameraId: string) => void;
  /** Called when user clicks "enlarge"; without it the wall opens the live view itself */
  onOpenLiveView?: (cameraId: string) => void;
  /** Sync layout changes back to parent (e.g. for save-view) */
  onLayoutChange?: (layout: WallLayout) => void;
  /** Sync camera IDs back to parent (e.g. for save-view) */
  onCameraIdsChange?: (ids: string[]) => void;
  /**
   * The cameras on the wall, also while it fills itself (e.g. for save-view). Not onCameraIdsChange: that is a list the
   * user chose, which the pages keep in the URL, and it would stop the wall from filling itself.
   */
  onShownIdsChange?: (ids: string[]) => void;
  /** Height of the wall container (default: fills available viewport) */
  height?: string;
  /** CSS class for the root wrapper */
  className?: string;
  // minimal prop reserved for future popout toolbar customization
}

// ---------------------------------------------------------------------------
// Grid CSS classes for each layout
// ---------------------------------------------------------------------------

const GRID_CLASSES: Record<WallLayout, string> = {
  '1x1': 'grid-cols-1 grid-rows-1',
  '1+5': 'grid-cols-3 grid-rows-3',  // custom template handled inline
  '2x2': 'grid-cols-2 grid-rows-2',
  '3x3': 'grid-cols-3 grid-rows-3',
  '4x4': 'grid-cols-4 grid-rows-4',
  '5x5': 'grid-cols-5 grid-rows-5',
  '6x6': 'grid-cols-6 grid-rows-6',
  '8x8': 'grid-cols-8 grid-rows-8',
};

// Threshold: above this cell count, switch to compact mode
const COMPACT_THRESHOLD = 16;

// Highlight auto-clear duration
const HIGHLIGHT_DURATION_MS = 10_000;

// ===========================================================================
// Component
// ===========================================================================

export function CameraWall({
  cameras,
  initialLayout = '4x4',
  initialCameraIds,
  initialStreamMode,
  onOpenDetail,
  onOpenLiveView,
  onLayoutChange,
  onCameraIdsChange,
  onShownIdsChange,
  height,
  className,
}: CameraWallProps) {
  const { t } = useTranslation('cameras');
  const toast = useToastHelpers();

  // ── State ──
  const [state, setState] = useState<WallState>(() => ({
    ...DEFAULT_WALL_STATE,
    layout: initialLayout,
    cameraIds: initialCameraIds || [],
    streamMode: initialStreamMode || DEFAULT_WALL_STATE.streamMode,
  }));

  // Event highlights by camera, not by tile: another camera can take the tile while one is shown
  const [highlightedCameras, setHighlightedCameras] = useState<Record<string, CellHighlight>>({});
  const highlightTimersRef = useRef<Map<string, ReturnType<typeof setTimeout>>>(new Map());
  const alertSoundRef = useRef(state.alertSoundEnabled);
  alertSoundRef.current = state.alertSoundEnabled;
  const alertAudioRef = useRef<HTMLAudioElement | null>(null);

  // Replay state per cell index
  const [replayState, setReplayState] = useState<Record<number, CellReplay>>({});
  const replayStateRef = useRef(replayState);
  replayStateRef.current = replayState;

  // Derived
  const cellCount = LAYOUT_CELL_COUNT[state.layout];
  const compact = cellCount > COMPACT_THRESHOLD;

  const onlineCameras = useMemo(
    () => cameras.filter((c) => c.status === 'online' || c.status === 'recording'),
    [cameras],
  );

  // The wall shows a list the user chose (tiles changed by hand, "Fill", a saved view), or fills itself with the online
  // cameras. The pages are those of the list that is shown.
  const hasOwnList = state.cameraIds.length > 0 && !state.autoCycle;
  const pageCount = Math.max(1, Math.ceil((hasOwnList ? state.cameraIds : onlineCameras).length / cellCount));
  const pageCountRef = useRef(pageCount);
  pageCountRef.current = pageCount;
  // Cameras going offline can shorten the list under the page.
  const page = clampPage(state.page, pageCount);

  // Build the camera ID array for current page
  const currentCameraIds = useMemo(() => {
    const list = hasOwnList ? state.cameraIds : onlineCameras.map((c) => c.id);
    const start = page * cellCount;
    const result: (string | null)[] = list.slice(start, start + cellCount);
    // Pad with nulls for empty slots
    while (result.length < cellCount) result.push(null);
    return result;
  }, [hasOwnList, state.cameraIds, page, cellCount, onlineCameras]);

  // What a saved view or a pop-out of this wall holds
  const wallIds = useMemo(
    () => (hasOwnList ? state.cameraIds : currentCameraIds).filter((id): id is string => !!id),
    [hasOwnList, state.cameraIds, currentCameraIds],
  );
  const onShownIdsChangeRef = useRef(onShownIdsChange);
  onShownIdsChangeRef.current = onShownIdsChange;
  useEffect(() => { onShownIdsChangeRef.current?.(wallIds); }, [wallIds]);

  // Count active (non-null) cells for adaptive refresh & FPS
  const activeCellCount = useMemo(
    () => currentCameraIds.filter((id) => id !== null).length,
    [currentCameraIds],
  );

  // Target FPS for canvas-based live streaming (scales down with more cameras)
  const targetFps = useMemo(() => getTargetFps(activeCellCount), [activeCellCount]);

  // ── Progressive live loading ──
  // When switching to live mode, ramp up connections in batches of 4
  // to avoid overwhelming NVRs with simultaneous connection bursts.
  const MAX_LIVE_CELLS = 16;
  const LIVE_BATCH_SIZE = 4;
  const LIVE_BATCH_DELAY_MS = 2000;

  const [liveBudget, setLiveBudget] = useState<number>(Infinity);
  const activeCellCountRef = useRef(activeCellCount);
  activeCellCountRef.current = activeCellCount;

  useEffect(() => {
    if (state.streamMode !== 'live') {
      setLiveBudget(Infinity);
      return;
    }

    // Ramp up connections in batches when entering live mode.
    // Only re-ramp when streamMode changes · NOT on page change (activeCellCount change),
    // which would cause a visible flash where live streams temporarily drop to 4.
    let budget = LIVE_BATCH_SIZE;
    setLiveBudget(budget);

    const timer = setInterval(() => {
      budget += LIVE_BATCH_SIZE;
      setLiveBudget(budget);
      if (budget >= Math.min(activeCellCountRef.current, MAX_LIVE_CELLS)) {
        clearInterval(timer);
      }
    }, LIVE_BATCH_DELAY_MS);

    return () => clearInterval(timer);
  }, [state.streamMode]);  

  // Resolve camera objects for each cell
  const cameraMap = useMemo(() => {
    const map = new Map<string, WallCamera>();
    cameras.forEach((c) => map.set(c.id, c));
    return map;
  }, [cameras]);

  const cellCameras = useMemo(
    () => currentCameraIds.map((id) => (id ? cameraMap.get(id) || null : null)),
    [currentCameraIds, cameraMap],
  );

  // ── NVR load stats polling (live mode only, every 10s) ──
  const [nvrLoadStats, setNvrLoadStats] = useState<StreamStats | null>(null);
  useEffect(() => {
    if (state.streamMode !== 'live') {
      setNvrLoadStats(null);
      return;
    }
    let cancelled = false;
    const poll = async () => {
      try {
        const stats = await camerasApi.getStreamStats();
        if (!cancelled) setNvrLoadStats(stats);
      } catch { /* ignore polling errors */ }
    };
    poll();
    const timer = setInterval(poll, 10_000);
    return () => { cancelled = true; clearInterval(timer); };
  }, [state.streamMode]);

  // ── Snapshot engine (paused in live mode) ──
  const snapshotEngine = useSnapshotEngine(
    currentCameraIds,
    activeCellCount,
    state.streamMode === 'live',
    cameraMap,
  );

  // ── State updaters ──
  const updateState = useCallback((patch: Partial<WallState>) => {
    setState((prev) => ({ ...prev, ...patch }));
  }, []);

  // Helper to revoke all active replay blob URLs
  const revokeAllReplayUrls = useCallback(() => {
    setReplayState((prev) => {
      Object.values(prev).forEach((entry) => {
        if (entry?.videoUrl) URL.revokeObjectURL(entry.videoUrl);
      });
      return {};
    });
  }, []);

  const handleLayoutChange = useCallback((layout: WallLayout) => {
    const newCellCount = LAYOUT_CELL_COUNT[layout];
    let trimmed: (string | null)[] = [];
    setState((prev) => {
      trimmed = prev.cameraIds.slice(0, newCellCount);
      return {
        ...prev,
        layout,
        page: 0,
        focusedCameraId: null,
        cameraIds: trimmed,
      };
    });
    revokeAllReplayUrls();
    onLayoutChange?.(layout);
    onCameraIdsChange?.(trimmed.filter(Boolean) as string[]);
  }, [onLayoutChange, onCameraIdsChange, revokeAllReplayUrls]);

  const handlePageChange = useCallback((page: number) => {
    updateState({ page, focusedCameraId: null });
    revokeAllReplayUrls();
  }, [updateState, revokeAllReplayUrls]);

  // Keeps the online cameras of the shown page on the wall. They are one page of their own then.
  const handleFillWall = useCallback(() => {
    const start = hasOwnList ? 0 : page * cellCount;
    const ids = onlineCameras.slice(start, start + cellCount).map((c) => c.id);
    updateState({ cameraIds: ids, page: 0, autoCycle: false, focusedCameraId: null });
    revokeAllReplayUrls();
    onCameraIdsChange?.(ids);
  }, [hasOwnList, page, cellCount, onlineCameras, onCameraIdsChange, revokeAllReplayUrls, updateState]);

  // Back from a chosen list to the wall that fills itself with every online camera.
  const handleShowAll = useCallback(() => {
    updateState({ cameraIds: [], page: 0, focusedCameraId: null });
    revokeAllReplayUrls();
    onCameraIdsChange?.([]);
  }, [onCameraIdsChange, revokeAllReplayUrls, updateState]);

  // Changes one tile. The wall that fills itself has no list yet: it starts from the cameras it is showing, or one
  // change would empty every other tile.
  const changeTile = useCallback((index: number, change: (ids: (string | null)[], at: number) => void) => {
    const ids = hasOwnList ? [...state.cameraIds] : [...currentCameraIds];
    const at = hasOwnList ? page * cellCount + index : index;
    while (ids.length <= at) ids.push(null);
    change(ids, at);
    updateState({ cameraIds: ids, autoCycle: false, page: hasOwnList ? page : 0 });
    onCameraIdsChange?.(ids.filter((id): id is string => !!id));
  }, [hasOwnList, state.cameraIds, currentCameraIds, page, cellCount, onCameraIdsChange, updateState]);

  const handleFocusCamera = useCallback((cameraId: string) => {
    if (onOpenLiveView) {
      onOpenLiveView(cameraId);
    } else {
      updateState({ focusedCameraId: cameraId });
    }
  }, [updateState, onOpenLiveView]);

  const handleRemoveCell = useCallback((index: number) => {
    changeTile(index, (ids, at) => { ids[at] = null; });
    // Revoke replay blob URL for removed cell
    setReplayState((prev) => {
      const entry = prev[index];
      if (entry?.videoUrl) URL.revokeObjectURL(entry.videoUrl);
      const copy = { ...prev };
      delete copy[index];
      return copy;
    });
  }, [changeTile]);

  const handleOpenDetail = useCallback(
    (cameraId: string) => onOpenDetail?.(cameraId),
    [onOpenDetail],
  );

  // ── Stream mode change ──
  const handleStreamModeChange = useCallback((mode: 'snapshot' | 'live') => {
    updateState({ streamMode: mode });
  }, [updateState]);

  // ── Sidebar toggle ──
  const handleToggleSidebar = useCallback(() => {
    setState((prev) => ({ ...prev, showSidebar: !prev.showSidebar }));
  }, []);

  // ── Alert sound toggle ──
  const handleToggleAlertSound = useCallback(() => {
    let nextVal = false;
    setState((prev) => {
      nextVal = !prev.alertSoundEnabled;
      return { ...prev, alertSoundEnabled: nextVal };
    });
    localStorage.setItem('freesdn-wall-alert-sound', String(nextVal));
  }, []);

  // ── Pop-out wall ──
  const handlePopOut = useCallback(() => {
    const params = new URLSearchParams({
      layout: state.layout,
      cameras: wallIds.join(','),
      quality: state.streamQuality,
      mode: state.streamMode,
    });
    window.open(`/cameras/wall/popout?${params}`, 'freesdn-wall', 'width=1920,height=1080');
  }, [state.layout, wallIds, state.streamQuality, state.streamMode]);

  // ── Drag-drop camera assignment ──
  const handleCameraAssign = useCallback((cellIndex: number, cameraId: string) => {
    // Drag-to-same-cell: no-op
    if (currentCameraIds[cellIndex] === cameraId) return;
    changeTile(cellIndex, (ids, at) => {
      // Already in another cell: swap the two
      const source = ids.indexOf(cameraId);
      if (source !== -1) ids[source] = ids[at];
      ids[at] = cameraId;
    });
  }, [changeTile, currentCameraIds]);

  // ── The same from the menu of a tile ──
  const choices = useMemo<TileChoice[]>(
    () => cameras
      .map((c) => ({ id: c.id, name: c.name, onWall: currentCameraIds.includes(c.id) }))
      .sort((a, b) => a.name.localeCompare(b.name, undefined, { numeric: true })),
    [cameras, currentCameraIds],
  );
  const gridRef = useRef<HTMLDivElement>(null);
  /** The tile whose menu changed it: it is drawn anew, and the button that had the focus is gone with it. */
  const [changedTile, setChangedTile] = useState<{ index: number } | null>(null);
  useEffect(() => {
    if (!changedTile) return;
    const timer = setTimeout(() => {
      const now = document.activeElement;
      // On nothing, or on the place that the page keeps for it (useFocusInPlace): else it is wanted where it is
      if (now && now !== document.body && !now.hasAttribute(FOCUS_PLACE)) return;
      gridRef.current
        ?.querySelector<HTMLElement>(`[data-tile="${changedTile.index}"] :is([data-tile-menu], button)`)
        ?.focus({ preventScroll: true });
    }, 30);
    return () => clearTimeout(timer);
  }, [changedTile]);
  const handleCameraChoose = useCallback((cellIndex: number, cameraId: string) => {
    handleCameraAssign(cellIndex, cameraId);
    setChangedTile({ index: cellIndex });
  }, [handleCameraAssign]);

  // A replay belongs to its camera. With another one in the tile it goes, and the recording of the camera before does
  // not play under the new name.
  useEffect(() => {
    setReplayState((prev) => {
      const old = Object.keys(prev).map(Number).filter((i) => prev[i].cameraId !== currentCameraIds[i]);
      if (old.length === 0) return prev;
      const copy = { ...prev };
      for (const i of old) {
        const { videoUrl } = copy[i];
        if (videoUrl) URL.revokeObjectURL(videoUrl);
        delete copy[i];
      }
      return copy;
    });
  }, [currentCameraIds]);

  // ── Instant replay ──
  const handleReplay = useCallback(async (cellIndex: number, seconds: number) => {
    const camera = cellCameras[cellIndex];
    if (!camera) return;

    const endTime = new Date().toISOString();
    const startTime = new Date(Date.now() - seconds * 1000).toISOString();

    const asked: CellReplay = { cameraId: camera.id, startTime, endTime, loading: true };
    // The clip takes seconds. Meanwhile the replay may be closed, another one asked for, or the tile hold another camera.
    const wanted = () => replayStateRef.current[cellIndex] === asked;
    const answered = (videoUrl?: string) => setReplayState((prev) => ({ ...prev, [cellIndex]: { ...asked, videoUrl, loading: false } }));

    // Revoke existing replay blob URL for this cell (prevents leak on re-replay)
    setReplayState((prev) => {
      const existing = prev[cellIndex];
      if (existing?.videoUrl) URL.revokeObjectURL(existing.videoUrl);
      return {
        ...prev,
        [cellIndex]: asked,
      };
    });

    try {
      const blob = await camerasApi.exportVideoClip(camera.id, { start_time: startTime, end_time: endTime });
      if (!wanted()) return;
      const blobData = blob?.data;
      answered(blobData instanceof Blob && blobData.size > 0 ? URL.createObjectURL(blobData) : undefined);
    } catch (error) {
      if (!wanted()) return;
      answered();
      // Instant replay (clip export) requires site-admin server-side; a lesser
      // role gets a 403. Previously this catch swallowed it, so the replay just
      // silently never appeared. Surface a clear permission message on 403, and
      // the generic API error otherwise.
      const status = (error as { response?: { status?: number } } | null)?.response?.status;
      if (status === 403) {
        toast.warning(t('wall.replay.forbidden'), t('wall.replay.forbiddenDetail'));
      } else {
        toast.error(t('wall.replay.failed'), getApiErrorMessage(error));
      }
    }
  }, [cellCameras, t, toast]);

  const handleCancelReplay = useCallback((cellIndex: number) => {
    setReplayState((prev) => {
      const entry = prev[cellIndex];
      if (entry?.videoUrl) {
        URL.revokeObjectURL(entry.videoUrl);
      }
      const copy = { ...prev };
      delete copy[cellIndex];
      return copy;
    });
  }, []);

  // What was pressed goes away with these three as well.
  const handleRemoveInTile = useCallback((index: number) => { handleRemoveCell(index); setChangedTile({ index }); }, [handleRemoveCell]);
  const handleReplayInTile = useCallback((index: number, seconds: number) => { void handleReplay(index, seconds); setChangedTile({ index }); }, [handleReplay]);
  const handleCancelReplayInTile = useCallback((index: number) => { handleCancelReplay(index); setChangedTile({ index }); }, [handleCancelReplay]);

  // ── Event highlight listener ──
  useEffect(() => {
    const timers = highlightTimersRef.current;
    const handler = (e: Event) => {
      const detail = (e as CustomEvent).detail;
      if (!detail?.camera_id || !currentCameraIds.includes(detail.camera_id)) return;
      const cameraId: string = detail.camera_id;

      setHighlightedCameras((prev) => ({
        ...prev,
        [cameraId]: { type: detail.event_type || 'event', timestamp: Date.now() },
      }));

      // Clear any existing timer for this camera
      const existing = timers.get(cameraId);
      if (existing) clearTimeout(existing);

      // Auto-clear after duration
      const timer = setTimeout(() => {
        timers.delete(cameraId);
        setHighlightedCameras((prev) => {
          const copy = { ...prev };
          delete copy[cameraId];
          return copy;
        });
      }, HIGHLIGHT_DURATION_MS);
      timers.set(cameraId, timer);

      // Play alert sound if enabled (use refs to avoid stale closure)
      if (alertSoundRef.current) {
        try {
          if (!alertAudioRef.current) alertAudioRef.current = new Audio('/sounds/alert.mp3');
          alertAudioRef.current.volume = 0.3;
          alertAudioRef.current.currentTime = 0;
          alertAudioRef.current.play().catch(() => { /* browser may block autoplay */ });
        } catch { /* ignore audio errors */ }
      }
    };
    window.addEventListener('freesdn:camera-event', handler);
    return () => window.removeEventListener('freesdn:camera-event', handler);
  }, [currentCameraIds]);

  // The timers end only with the wall. Cleared with every change of its cameras, a highlight stayed for good.
  useEffect(() => {
    const timers = highlightTimersRef.current;
    return () => {
      timers.forEach((timer) => clearTimeout(timer));
      timers.clear();
    };
  }, []);

  // ── Cleanup replay blob URLs on unmount ──
  useEffect(() => {
    return () => {
      Object.values(replayStateRef.current).forEach((entry) => {
        if (entry?.videoUrl) URL.revokeObjectURL(entry.videoUrl);
      });
      replayStateRef.current = {}; // a clip that is still on its way is not wanted any more
    };
  }, []);

  // ── Auto-cycle ──
  // Uses pageCountRef to avoid stale closure when pageCount changes mid-cycle
  useEffect(() => {
    if (!state.autoCycle || pageCount <= 1) return;
    const timer = setInterval(() => {
      // Revoke any active replay blob URLs before cycling · prevents memory leak
      // when replays are left open during auto-cycle
      revokeAllReplayUrls();
      setState((prev) => {
        const pc = pageCountRef.current;
        const nextPage = pc > 1 ? (prev.page + 1) % pc : 0;
        return { ...prev, page: nextPage };
      });
    }, state.autoCycleInterval * 1000);
    return () => clearInterval(timer);
  }, [state.autoCycle, state.autoCycleInterval, pageCount, revokeAllReplayUrls]);

  // ── Fullscreen ──
  // The whole document goes fullscreen, not the wall element: menus, dialogs and messages are attached to the body, and
  // only what is inside the fullscreen element is painted.
  const toggleFullscreen = useCallback(() => {
    if (!document.fullscreenElement) {
      document.documentElement.requestFullscreen().catch(() => {});
    } else {
      document.exitFullscreen().catch(() => {});
    }
  }, []);

  useEffect(() => {
    const onFsChange = () => {
      const element = document.fullscreenElement;
      // The live view opened from the wall can go fullscreen by itself; the wall under it stays as it was.
      setState((prev) => ({ ...prev, isFullscreen: element === document.documentElement || (!!element && prev.isFullscreen) }));
    };
    document.addEventListener('fullscreenchange', onFsChange);
    return () => {
      document.removeEventListener('fullscreenchange', onFsChange);
      // Leaving the wall leaves its fullscreen
      if (document.fullscreenElement === document.documentElement) document.exitFullscreen().catch(() => {});
    };
  }, []);

  // ── Keyboard shortcuts ──
  useEffect(() => {
    const handleKey = (e: KeyboardEvent) => {
      // A menu, a choice list, a row of tabs and a player have their own use for the arrows and for letters
      if (hasOwnKeys(e.target)) return;

      // The live view on top has its own keys
      if (state.focusedCameraId) return;

      switch (e.key) {
        case 'f':
        case 'F':
          if (!e.ctrlKey && !e.metaKey) {
            e.preventDefault();
            toggleFullscreen();
          }
          break;
        case 'ArrowLeft':
          if (pageCount > 1) {
            e.preventDefault();
            handlePageChange(Math.max(0, page - 1));
          }
          break;
        case 'ArrowRight':
          if (pageCount > 1) {
            e.preventDefault();
            handlePageChange(Math.min(pageCount - 1, page + 1));
          }
          break;
        case 'l':
        case 'L':
          if (!e.ctrlKey && !e.metaKey) {
            e.preventDefault();
            handleStreamModeChange(state.streamMode === 'live' ? 'snapshot' : 'live');
          }
          break;
      }
    };
    window.addEventListener('keydown', handleKey);
    return () => window.removeEventListener('keydown', handleKey);
  }, [state.focusedCameraId, page, state.streamMode, pageCount, toggleFullscreen, handlePageChange, handleStreamModeChange]);

  // ── Compute wall height ──
  // Fullscreen: the grid takes what the toolbar leaves
  const wallHeight = state.isFullscreen
    ? undefined
    : height || 'calc(100vh - 290px)';
  const enlargedCamera = state.focusedCameraId ? cameraMap.get(state.focusedCameraId) : undefined;

  // ── Determine if using special 1+5 layout ──
  const isAsymmetric = state.layout === '1+5';

  // ===========================================================================
  // Render
  // ===========================================================================

  return (
    <div
      className={cn(
        'flex flex-col',
        // Black in both themes, so the toolbar takes the dark colours too.
        state.isFullscreen && 'dark on-dark text-foreground bg-black fixed inset-0 z-50 p-2',
        className,
      )}
    >
      {/* Toolbar */}
      <div className={cn('mb-2', state.isFullscreen && 'px-2 py-1')}>
        <WallToolbar
          state={page === state.page ? state : { ...state, page }}
          totalCameras={cameras.length}
          onlineCameras={onlineCameras.length}
          pageCount={pageCount}
          activeCellCount={activeCellCount}
          nvrLoadStats={nvrLoadStats}
          onLayoutChange={handleLayoutChange}
          onPageChange={handlePageChange}
          onToggleAutoCycle={() => updateState({ autoCycle: !state.autoCycle })}
          onAutoCycleIntervalChange={(s) => updateState({ autoCycleInterval: s })}
          onToggleFullscreen={toggleFullscreen}
          onForceRefresh={snapshotEngine.forceRefresh}
          onStreamQualityChange={(q) => updateState({ streamQuality: q })}
          onToggleLabels={() => updateState({ showLabels: !state.showLabels })}
          onToggleStatus={() => updateState({ showStatus: !state.showStatus })}
          onFillWall={handleFillWall}
          onShowAll={hasOwnList ? handleShowAll : undefined}
          onStreamModeChange={handleStreamModeChange}
          onToggleSidebar={handleToggleSidebar}
          onToggleAlertSound={handleToggleAlertSound}
          onPopOut={handlePopOut}
        />
      </div>

      {/* Content: Sidebar + Grid */}
      <div className="flex flex-1 min-h-0 gap-2 overflow-hidden">
        {/* Camera sidebar for drag-and-drop */}
        {state.showSidebar && (
          <WallCameraSidebar
            cameras={cameras}
            assignedCameraIds={currentCameraIds.filter(Boolean) as string[]}
            onClose={() => updateState({ showSidebar: false })}
          />
        )}

        {/* Grid */}
        <div
          ref={gridRef}
          className={cn(
            'grid flex-1',
            compact ? 'gap-0.5' : 'gap-1',
            !isAsymmetric && GRID_CLASSES[state.layout],
          )}
          style={{
            height: wallHeight,
            minHeight: 300,
            ...(isAsymmetric
              ? {
                  display: 'grid',
                  gridTemplateColumns: '2fr 1fr 1fr',
                  gridTemplateRows: 'repeat(3, minmax(0, 1fr))',
                }
              : {}),
          }}
        >
          {cellCameras.map((camera, i) => {
            const cameraId = currentCameraIds[i];
            const isOnline = camera && (camera.status === 'online' || camera.status === 'recording');

            return (
              <div
                key={cameraId ? `${cameraId}-${i}` : `empty-${i}`}
                data-tile={i}
                className={cn(
                  isAsymmetric && i === 0 && 'row-span-2 col-span-2',
                )}
              >
                <WallCell
                  camera={camera}
                  snapshotSrc={isOnline ? snapshotEngine.getSnapshotSrc(cameraId) : ''}
                  snapshotLoading={snapshotEngine.isLoading(cameraId)}
                  snapshotError={snapshotEngine.hasError(cameraId)}
                  snapshotAt={snapshotEngine.pictureAge(cameraId).at}
                  snapshotOld={snapshotEngine.pictureAge(cameraId).old}
                  index={i}
                  streamQuality={state.streamQuality}
                  streamMode={state.streamMode}
                  showLabel={state.showLabels}
                  showStatus={state.showStatus}
                  compact={compact}
                  highlighted={(cameraId && highlightedCameras[cameraId]) || null}
                  replay={cameraId && replayState[i]?.cameraId === cameraId ? replayState[i] : null}
                  onFocus={handleFocusCamera}
                  onRemove={handleRemoveInTile}
                  onOpenDetail={handleOpenDetail}
                  onCameraAssign={handleCameraAssign}
                  choices={choices}
                  onCameraChoose={handleCameraChoose}
                  onReplay={handleReplayInTile}
                  onCancelReplay={handleCancelReplayInTile}
                  targetFps={targetFps}
                  staggerMs={i * 150}
                  withinLiveBudget={i < liveBudget && i < MAX_LIVE_CELLS}
                  liveLimit={state.streamMode === 'live' && i >= MAX_LIVE_CELLS ? MAX_LIVE_CELLS : undefined}
                />
              </div>
            );
          })}
        </div>
      </div>

      {enlargedCamera && (
        <CameraLiveViewModal
          camera={{ ...enlargedCamera, has_ptz: enlargedCamera.has_ptz ?? false, has_audio: enlargedCamera.has_audio ?? false }}
          open
          onOpenChange={(open) => { if (!open) updateState({ focusedCameraId: null }); }}
        />
      )}
    </div>
  );
}
