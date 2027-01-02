// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * RegionEditor, draw/edit a polygon (zone / privacy mask / intrusion area) or a
 * line (line-crossing tripwire) over a live camera snapshot. Coordinates are the
 * Hikvision-normalized 0-10000 space (origin top-left), so a region drawn here
 * maps 1:1 to the NVR's smart-config endpoints regardless of resolution.
 *
 * Interaction: click empty space to add a point (polygon up to maxPoints; line =
 * exactly 2), drag a point to move it, click a point to select, Delete/the
 * toolbar to remove the selected point or clear all.
 *
 * With the keyboard: the picture is a stop with a cross that the arrow keys move
 * (Shift for larger steps), and Enter or Space sets a point there. Each point is a
 * stop too: the arrow keys move it, Delete removes it.
 */
import { useCallback, useId, useLayoutEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Trash2, Undo2, Eraser } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/utils';

export interface RegionPoint {
  x: number;
  y: number;
}

const COORD_MAX = 10000;
/** One press of an arrow key: 1 % of the picture, with Shift 10 %. */
const STEP = COORD_MAX / 100;
const ARROWS: Record<string, [number, number]> = { ArrowUp: [0, -1], ArrowDown: [0, 1], ArrowLeft: [-1, 0], ArrowRight: [1, 0] };
const clamp = (n: number) => Math.max(0, Math.min(COORD_MAX, n));
const percent = (n: number) => Math.round(n / STEP);

/** Where an arrow key moves a place in the picture, or null for another key. */
function moved(from: RegionPoint, e: React.KeyboardEvent): RegionPoint | null {
  const way = ARROWS[e.key];
  if (!way || e.ctrlKey || e.metaKey || e.altKey) return null;
  const by = e.shiftKey ? STEP * 10 : STEP;
  return { x: clamp(from.x + way[0] * by), y: clamp(from.y + way[1] * by) };
}

interface RegionEditorProps {
  /** Snapshot URL used as the drawing backdrop. */
  imageUrl: string;
  /** Called when the backdrop cannot be loaded (drawing still works; points are by position in the frame). */
  onImageError?: () => void;
  mode: 'polygon' | 'line';
  points: RegionPoint[];
  onChange: (points: RegionPoint[]) => void;
  /** Max points (line is forced to 2). Polygon default 12. */
  maxPoints?: number;
  color?: string;
  className?: string;
}

export function RegionEditor({
  imageUrl,
  onImageError,
  mode,
  points,
  onChange,
  maxPoints,
  color = '#22d3ee',
  className,
}: RegionEditorProps) {
  const { t } = useTranslation('cameras');
  const svgRef = useRef<SVGSVGElement>(null);
  const [selected, setSelected] = useState<number | null>(null);
  const draggingRef = useRef<number | null>(null);
  const cap = mode === 'line' ? 2 : maxPoints ?? 12;
  const hintId = useId();
  /** The cross of the keyboard. */
  const [cursor, setCursor] = useState<RegionPoint>({ x: COORD_MAX / 2, y: COORD_MAX / 2 });
  /** What the last key did, for a screen reader. */
  const [said, setSaid] = useState('');
  const place = (p: RegionPoint) => t('RegionEditor.place', { x: percent(p.x), y: percent(p.y) });

  // Pointer (client px) → normalized 0-10000, clamped.
  const toCoord = useCallback((clientX: number, clientY: number): RegionPoint => {
    const svg = svgRef.current;
    if (!svg) return { x: 0, y: 0 };
    const r = svg.getBoundingClientRect();
    const x = Math.round(((clientX - r.left) / Math.max(1, r.width)) * COORD_MAX);
    const y = Math.round(((clientY - r.top) / Math.max(1, r.height)) * COORD_MAX);
    return { x: clamp(x), y: clamp(y) };
  }, []);

  const handleSvgPointerDown = useCallback(
    (e: React.PointerEvent) => {
      // Ignore if a point handle initiated the drag (handled separately).
      if (draggingRef.current !== null) return;
      if (points.length >= cap) return;
      const p = toCoord(e.clientX, e.clientY);
      onChange([...points, p]);
      setSelected(points.length);
    },
    [points, cap, toCoord, onChange],
  );

  const handlePointerMove = useCallback(
    (e: React.PointerEvent) => {
      const idx = draggingRef.current;
      if (idx === null) return;
      e.preventDefault();
      const p = toCoord(e.clientX, e.clientY);
      const next = points.slice();
      next[idx] = p;
      onChange(next);
    },
    [points, toCoord, onChange],
  );

  const endDrag = useCallback(() => {
    draggingRef.current = null;
  }, []);

  /**
   * The points that are left. A point that goes takes the keyboard focus with it, and so does a button that is switched
   * off by its own press: the focus goes to the picture then, or to the point that took the place of the removed one.
   */
  const refocus = useRef(false);
  const leave = (left: RegionPoint[]) => {
    refocus.current = document.activeElement !== document.body;
    onChange(left);
    setSelected(null);
  };
  useLayoutEffect(() => {
    if (!refocus.current) return;
    refocus.current = false;
    const now = document.activeElement;
    if (!now || now === document.body || (now instanceof HTMLButtonElement && now.disabled)) svgRef.current?.focus({ preventScroll: true });
  }, [points, selected]);
  const removeSelected = () => { if (selected !== null) leave(points.filter((_, i) => i !== selected)); };

  const handlePictureKey = (e: React.KeyboardEvent<SVGSVGElement>) => {
    if (e.target !== e.currentTarget) return; // a point has its own keys
    const to = moved(cursor, e);
    if (to) {
      e.preventDefault();
      setCursor(to);
      setSaid(place(to));
    } else if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      if (points.length >= cap) {
        setSaid(t('RegionEditor.full', { max: cap }));
        return;
      }
      onChange([...points, cursor]);
      setSelected(points.length);
      setSaid(t('RegionEditor.pointSet', { n: points.length + 1, place: place(cursor) }));
    }
  };

  const handlePointKey = (e: React.KeyboardEvent, i: number) => {
    const to = moved(points[i], e);
    if (to) {
      e.preventDefault();
      onChange(points.map((p, at) => (at === i ? to : p)));
    } else if (e.key === 'Delete' || e.key === 'Backspace') {
      e.preventDefault();
      setSaid(t('RegionEditor.pointRemoved', { n: i + 1 }));
      leave(points.filter((_, at) => at !== i));
    }
  };

  const closed = mode === 'polygon' && points.length >= 3;
  const ptsStr = points.map((p) => `${p.x},${p.y}`).join(' ');

  return (
    <div className={cn('space-y-2', className)}>
      <div className="relative w-full overflow-hidden rounded-md on-dark bg-black" style={{ aspectRatio: '16 / 9' }}>
        {imageUrl && (
          <img
            src={imageUrl}
            alt={t('RegionEditor.snapshotAlt')}
            className="absolute inset-0 h-full w-full object-contain"
            draggable={false}
            onError={onImageError}
          />
        )}
        <svg
          ref={svgRef}
          viewBox={`0 0 ${COORD_MAX} ${COORD_MAX}`}
          preserveAspectRatio="none"
          className="group/picture absolute inset-0 h-full w-full cursor-crosshair touch-none focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring"
          tabIndex={0}
          role="application"
          aria-label={t('RegionEditor.picture', { count: points.length, max: cap })}
          aria-describedby={hintId}
          onKeyDown={handlePictureKey}
          onPointerDown={handleSvgPointerDown}
          onPointerMove={handlePointerMove}
          onPointerUp={endDrag}
          onPointerLeave={endDrag}
        >
          {points.length >= 2 &&
            (closed ? (
              <polygon points={ptsStr} fill={`${color}33`} stroke={color} strokeWidth={40} />
            ) : (
              <polyline points={ptsStr} fill="none" stroke={color} strokeWidth={40} />
            ))}
          {points.map((p, i) => (
            <g
              key={i}
              style={{ cursor: 'grab' }}
              className="group/point outline-none"
              tabIndex={0}
              role="slider"
              aria-label={t('RegionEditor.point', { n: i + 1, count: points.length })}
              aria-valuemin={0}
              aria-valuemax={100}
              aria-valuenow={percent(p.x)}
              aria-valuetext={place(p)}
              onFocus={() => setSelected(i)}
              onKeyDown={(e) => handlePointKey(e, i)}
              onPointerDown={(e) => {
                e.stopPropagation();
                draggingRef.current = i;
                setSelected(i);
              }}
            >
              <circle
                cx={p.x}
                cy={p.y}
                r={selected === i ? 150 : 110}
                fill={selected === i ? color : '#fff'}
                stroke={color}
                strokeWidth={40}
              />
              {/* The point that has the keyboard: a white ring with a dark one around it, seen on any picture. */}
              {['#000', '#fff'].map((ring, at) => (
                <circle
                  key={ring}
                  cx={p.x}
                  cy={p.y}
                  r={260}
                  fill="none"
                  stroke={ring}
                  strokeWidth={at ? 2 : 5}
                  vectorEffect="non-scaling-stroke"
                  className="pointer-events-none hidden group-focus-visible/point:block"
                />
              ))}
              {/* On a phone the dot is 7 px wide: a finger beside it added a point. This ring takes the finger. */}
              <circle
                cx={p.x}
                cy={p.y}
                r={110}
                fill="transparent"
                stroke="transparent"
                strokeWidth={28}
                vectorEffect="non-scaling-stroke"
                pointerEvents="all"
                className="hidden pointer-coarse:block"
              />
            </g>
          ))}
          {/* The cross of the keyboard, only while the picture itself has the focus. */}
          <g data-region-cursor="" className="pointer-events-none hidden group-focus-visible/picture:block">
            {['#000', '#fff'].map((line, at) => (
              <path
                key={line}
                d={`M${cursor.x - 400} ${cursor.y}H${cursor.x + 400}M${cursor.x} ${cursor.y - 600}V${cursor.y + 600}`}
                stroke={line}
                strokeWidth={at ? 2 : 5}
                vectorEffect="non-scaling-stroke"
              />
            ))}
          </g>
        </svg>
        <span role="status" className="sr-only">{said}</span>
      </div>
      <div className="flex flex-wrap items-center justify-between gap-x-2">
        <div className="text-xs text-muted-foreground">
          <p>
            {mode === 'line'
              ? t('RegionEditor.lineHint', { count: points.length })
              : t('RegionEditor.polygonHint', { count: points.length, max: cap })}
          </p>
          <p id={hintId} className="pointer-coarse:hidden">{t('RegionEditor.keys')}</p>
        </div>
        <div className="flex items-center gap-1">
          <Button type="button" size="sm" variant="ghost" disabled={selected === null} onClick={removeSelected}>
            <Trash2 className="h-3.5 w-3.5 mr-1" /> {t('RegionEditor.removePoint')}
          </Button>
          <Button type="button" size="sm" variant="ghost" disabled={!points.length} onClick={() => leave(points.slice(0, -1))}>
            <Undo2 className="h-3.5 w-3.5 mr-1" /> {t('RegionEditor.undo')}
          </Button>
          <Button type="button" size="sm" variant="ghost" disabled={!points.length} onClick={() => leave([])}>
            <Eraser className="h-3.5 w-3.5 mr-1" /> {t('RegionEditor.clear')}
          </Button>
        </div>
      </div>
    </div>
  );
}

export default RegionEditor;
