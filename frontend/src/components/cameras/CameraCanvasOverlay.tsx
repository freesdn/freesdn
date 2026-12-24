// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN, Camera Canvas Overlay Library
 *
 * SVG-based visual overlay components for camera detection configuration:
 *  - CameraCanvasOverlay: base snapshot + SVG container
 *  - RectangleOverlay: privacy mask regions (draggable/resizable rectangles)
 *  - LineOverlay: line crossing rules (two-point lines with direction arrows)
 *  - PolygonOverlay: intrusion detection zones (multi-point polygon)
 *  - GridOverlay: motion detection grid (22 columns, 15 or 18 rows of togglable cells)
 *
 * All coordinates use the 0-10000 range of the API (the adapter scales the camera's own range to it),
 * the same as RegionEditor.
 */

import React, { useState, useCallback, useEffect, useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import { camerasApi } from '@/lib/api';
import { cn } from '@/lib/utils';

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export interface Point {
  x: number;
  y: number;
}

// The coordinate space of the API: _COORD_NORM in the adapter, NORM in RegionEditor.
const NORM = 10000;
// A thousandth of the picture: line widths, dots and names are sized in it.
const U = NORM / 1000;

// Colour palette for up to 8 regions/rules
const PALETTE = [
  '#3b82f6', // blue
  '#ef4444', // red
  '#22c55e', // green
  '#f59e0b', // amber
  '#8b5cf6', // violet
  '#ec4899', // pink
  '#06b6d4', // cyan
  '#f97316', // orange
];

function getColor(index: number): string {
  return PALETTE[index % PALETTE.length];
}

// ---------------------------------------------------------------------------
// Helper: convert normalised → SVG pixels and back
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// CameraCanvasOverlay, base wrapper
// ---------------------------------------------------------------------------

interface CameraCanvasOverlayProps {
  cameraId: string;
  /** SVG children rendered in normalised-space viewport (0-10000 × 0-10000) */
  children?: React.ReactNode;
  className?: string;
  /** Width of the rendered overlay canvas */
  width?: number;
  /** Aspect ratio for the canvas (default 16:9) */
  aspectRatio?: number;
}

export function CameraCanvasOverlay({
  cameraId,
  children,
  className,
  width = 640,
  aspectRatio = 16 / 9,
}: CameraCanvasOverlayProps) {
  const { t } = useTranslation('common');
  const [snapshotUrl, setSnapshotUrl] = useState('');
  // The token or the frame could not be had: say so, instead of an empty grey box or a broken-image icon.
  const [snapshotFailed, setSnapshotFailed] = useState(false);

  // Fetch a short-lived stream token for the snapshot URL
  useEffect(() => {
    let cancelled = false;
    setSnapshotFailed(false);
    camerasApi.getSnapshotUrlAsync(cameraId).then((url) => {
      if (!cancelled) setSnapshotUrl(url);
    }).catch(() => {
      if (!cancelled) {
        setSnapshotUrl('');
        setSnapshotFailed(true);
      }
    });
    return () => { cancelled = true; };
  }, [cameraId]);

  return (
    // `width` is the largest size; on a narrower screen the overlay scales down
    // at its aspect ratio (it used to stay 560px wide and run off a phone).
    // The SVG works in normalised viewBox units, so editing is scale-free.
    <div
      className={cn('relative block w-full bg-muted rounded overflow-hidden select-none', className)}
      style={{ maxWidth: width, aspectRatio: String(aspectRatio) }}
    >
      {/* Camera snapshot background. Not rendered until the tokenised URL
          exists: src="" makes the browser re-request the current page. */}
      {snapshotUrl && !snapshotFailed && (
        <img
          src={snapshotUrl}
          alt={t('CameraCanvasOverlay.snapshotAlt')}
          className="absolute inset-0 w-full h-full object-cover"
          draggable={false}
          onError={() => setSnapshotFailed(true)}
        />
      )}
      {snapshotFailed && (
        <p role="status" className="absolute inset-0 flex items-center justify-center p-4 text-center text-sm text-muted-foreground">
          {t('CameraCanvasOverlay.snapshotFailed')}
        </p>
      )}

      {/* SVG overlay */}
      <svg
        viewBox={`0 0 ${NORM} ${NORM}`}
        className="absolute inset-0 w-full h-full"
        preserveAspectRatio="none"
        style={{ pointerEvents: 'none' }}
      >
        {children}
      </svg>
    </div>
  );
}

// ---------------------------------------------------------------------------
// RectangleOverlay, for privacy masks
// ---------------------------------------------------------------------------

interface RectangleOverlayProps {
  /** Array of rectangles, each with 4 corner points (order: TL, TR, BR, BL) */
  regions: { id: number; enabled: boolean; coordinates: Point[] }[];
  /** Called when coordinates change via drag */
  onChange?: (index: number, newCoords: Point[]) => void;
  /** Whether editing (dragging) is enabled */
  editable?: boolean;
}

export function RectangleOverlay({ regions, editable = false }: RectangleOverlayProps) {
  const { t } = useTranslation('common');
  return (
    <g style={{ pointerEvents: editable ? 'all' : 'none' }}>
      {regions.map((region, idx) => {
        if (region.coordinates.length < 2) return null;
        const color = getColor(idx);
        // Derive bounding box from coordinates
        const xs = region.coordinates.map((p) => p.x);
        const ys = region.coordinates.map((p) => p.y);
        const x = Math.min(...xs);
        const y = Math.min(...ys);
        const w = Math.max(...xs) - x;
        const h = Math.max(...ys) - y;

        return (
          <g key={region.id}>
            <rect
              x={x}
              y={y}
              width={w}
              height={h}
              fill={region.enabled ? color : '#666'}
              fillOpacity={0.25}
              stroke={region.enabled ? color : '#666'}
              strokeWidth={3 * U}
              strokeDasharray={region.enabled ? 'none' : `${8 * U} ${4 * U}`}
            />
            <text
              x={x + 8 * U}
              y={y + 30 * U}
              fill="white"
              fontSize={24 * U}
              fontWeight="bold"
              style={{ textShadow: `${U}px ${U}px ${2 * U}px rgba(0,0,0,0.8)` }}
            >
              {t('CameraCanvasOverlay.label.region', { id: region.id })}
            </text>
          </g>
        );
      })}
    </g>
  );
}

// ---------------------------------------------------------------------------
// LineOverlay, for line crossing rules
// ---------------------------------------------------------------------------

interface LineOverlayProps {
  rules: { id: number; enabled: boolean; sensitivity: number; direction: string; coordinates: Point[] }[];
  editable?: boolean;
  onChange?: (index: number, newCoords: Point[]) => void;
}

export function LineOverlay({ rules, editable = false }: LineOverlayProps) {
  const { t } = useTranslation('common');
  return (
    <g style={{ pointerEvents: editable ? 'all' : 'none' }}>
      {rules.map((rule, idx) => {
        if (rule.coordinates.length < 2) return null;
        const color = getColor(idx);
        const [p1, p2] = rule.coordinates;

        // Arrows at the middle, across the line, when it watches both ways: the camera's word is "any". A line that
        // watches one way gets none: which side the camera calls left, or A, is not in its answer. The panel names it.
        const bothWays = rule.direction === 'any' || rule.direction === 'both';
        const mx = (p1.x + p2.x) / 2;
        const my = (p1.y + p2.y) / 2;
        const dx = p2.x - p1.x;
        const dy = p2.y - p1.y;
        const len = Math.sqrt(dx * dx + dy * dy) || 1;
        const nx = -dy / len;
        const ny = dx / len;
        const arrowLen = 40 * U;

        return (
          <g key={rule.id}>
            {/* Main line */}
            <line
              x1={p1.x}
              y1={p1.y}
              x2={p2.x}
              y2={p2.y}
              stroke={rule.enabled ? color : '#888'}
              strokeWidth={4 * U}
              strokeLinecap="round"
              opacity={rule.enabled ? 1 : 0.5}
            />
            {/* Endpoints */}
            <circle cx={p1.x} cy={p1.y} r={8 * U} fill={color} stroke="white" strokeWidth={2 * U} />
            <circle cx={p2.x} cy={p2.y} r={8 * U} fill={color} stroke="white" strokeWidth={2 * U} />

            {/* Direction arrows */}
            {bothWays && (
              <line
                x1={mx}
                y1={my}
                x2={mx + nx * arrowLen}
                y2={my + ny * arrowLen}
                stroke={color}
                strokeWidth={3 * U}
                markerEnd="url(#arrowhead)"
              />
            )}
            {bothWays && (
              <line
                x1={mx}
                y1={my}
                x2={mx - nx * arrowLen}
                y2={my - ny * arrowLen}
                stroke={color}
                strokeWidth={3 * U}
                markerEnd="url(#arrowhead)"
              />
            )}

            {/* Label */}
            <text
              x={p1.x}
              y={p1.y - 14 * U}
              fill="white"
              fontSize={20 * U}
              fontWeight="bold"
              textAnchor="middle"
              style={{ textShadow: `${U}px ${U}px ${2 * U}px rgba(0,0,0,0.8)` }}
            >
              {t('CameraCanvasOverlay.label.line', { id: rule.id })}
            </text>
          </g>
        );
      })}

      {/* Arrowhead marker definition */}
      <defs>
        <marker
          id="arrowhead"
          markerWidth="10"
          markerHeight="7"
          refX="10"
          refY="3.5"
          orient="auto"
        >
          <polygon points="0 0, 10 3.5, 0 7" fill="currentColor" />
        </marker>
      </defs>
    </g>
  );
}

// ---------------------------------------------------------------------------
// PolygonOverlay, for intrusion detection zones
// ---------------------------------------------------------------------------

interface PolygonOverlayProps {
  zones: { id: number; enabled: boolean; coordinates: Point[] }[];
  editable?: boolean;
  onChange?: (index: number, newCoords: Point[]) => void;
}

export function PolygonOverlay({ zones, editable = false }: PolygonOverlayProps) {
  const { t } = useTranslation('common');
  return (
    <g style={{ pointerEvents: editable ? 'all' : 'none' }}>
      {zones.map((zone, idx) => {
        if (zone.coordinates.length < 3) return null;
        const color = getColor(idx);
        const pts = zone.coordinates.map((p) => `${p.x},${p.y}`).join(' ');
        const centroid = {
          x: zone.coordinates.reduce((s, p) => s + p.x, 0) / zone.coordinates.length,
          y: zone.coordinates.reduce((s, p) => s + p.y, 0) / zone.coordinates.length,
        };

        return (
          <g key={zone.id}>
            {/* Filled polygon */}
            <polygon
              points={pts}
              fill={zone.enabled ? color : '#666'}
              fillOpacity={0.2}
              stroke={zone.enabled ? color : '#666'}
              strokeWidth={3 * U}
              strokeLinejoin="round"
              strokeDasharray={zone.enabled ? 'none' : `${8 * U} ${4 * U}`}
            />
            {/* Vertex dots */}
            {zone.coordinates.map((p, pi) => (
              <circle
                key={pi}
                cx={p.x}
                cy={p.y}
                r={6 * U}
                fill={color}
                stroke="white"
                strokeWidth={2 * U}
              />
            ))}
            {/* Label in center */}
            <text
              x={centroid.x}
              y={centroid.y}
              fill="white"
              fontSize={22 * U}
              fontWeight="bold"
              textAnchor="middle"
              dominantBaseline="central"
              style={{ textShadow: `${U}px ${U}px ${3 * U}px rgba(0,0,0,0.9)` }}
            >
              {t('CameraCanvasOverlay.label.zone', { id: zone.id })}
            </text>
          </g>
        );
      })}
    </g>
  );
}

// ---------------------------------------------------------------------------
// GridOverlay, for motion detection (22 columns, 15 or 18 rows)
// ---------------------------------------------------------------------------

interface GridOverlayProps {
  /**
   * Motion grid map encoded as a hex string.
   * One bit per cell; see parseGridMap for the layout.
   */
  gridMap: string;
  /** Called when the grid map changes */
  onChange?: (newGridMap: string) => void;
  editable?: boolean;
  /** Whether to show the grid at all */
  visible?: boolean;
}

const GRID_COLS = 22;
// Hex characters per row: 22 cells need 22 bits, the camera sends 24.
const HEX_PER_ROW = Math.ceil(GRID_COLS / 4);
// The two bits a row has too many are its last ones: a full row reads "fffffc".
const PAD_BITS = HEX_PER_ROW * 4 - GRID_COLS;
const CELL_W = NORM / GRID_COLS;

/**
 * Parse an ISAPI hex grid string into a 2D boolean array.
 * Hikvision uses rows of hex characters, separated by colons or as one block. A camera has 15 or 18 rows; the
 * length of what it sent says which, and the same number goes back.
 */
function parseGridMap(hex: string): boolean[][] {
  const grid: boolean[][] = [];
  // Remove any non-hex separators and normalise
  const cleaned = hex.replace(/[^0-9a-fA-F]/g, '');
  const rows = cleaned.length === 15 * HEX_PER_ROW ? 15 : 18;
  for (let row = 0; row < rows; row++) {
    const rowHex = cleaned.slice(row * HEX_PER_ROW, (row + 1) * HEX_PER_ROW).padEnd(HEX_PER_ROW, '0');
    const rowBits: boolean[] = [];
    const num = parseInt(rowHex, 16);
    for (let col = 0; col < GRID_COLS; col++) {
      // MSB first
      const bit = (num >> (PAD_BITS + GRID_COLS - 1 - col)) & 1;
      rowBits.push(!!bit);
    }
    grid.push(rowBits);
  }
  return grid;
}

function gridToHex(grid: boolean[][]): string {
  const parts: string[] = [];
  for (const cells of grid) {
    let num = 0;
    for (let col = 0; col < GRID_COLS; col++) {
      if (cells[col]) {
        num |= 1 << (PAD_BITS + GRID_COLS - 1 - col);
      }
    }
    parts.push(num.toString(16).padStart(HEX_PER_ROW, '0'));
  }
  return parts.join('');
}

export function GridOverlay({
  gridMap,
  onChange,
  editable = false,
  visible = true,
}: GridOverlayProps) {
  const { t } = useTranslation('common');
  const grid = useMemo(() => parseGridMap(gridMap), [gridMap]);
  const rows = grid.length;
  const cellHeight = NORM / rows;
  const [painting, setPainting] = useState(false);
  const [paintValue, setPaintValue] = useState(true);
  // Keyboard path (light-theme keyboard pass, 2026-12-19: the grid was mouse-only).
  const [cursor, setCursor] = useState({ r: 0, c: 0 });
  const [focused, setFocused] = useState(false);

  // Clear painting state when mouse is released anywhere (not just on cells)
  useEffect(() => {
    const handler = () => setPainting(false);
    window.addEventListener('mouseup', handler);
    return () => window.removeEventListener('mouseup', handler);
  }, []);

  const toggleCell = useCallback(
    (row: number, col: number, value?: boolean) => {
      if (!onChange || !editable) return;
      const newGrid = grid.map((r) => [...r]);
      newGrid[row][col] = value ?? !newGrid[row][col];
      onChange(gridToHex(newGrid));
    },
    [grid, onChange, editable],
  );

  if (!visible) return null;

  const MOVES: Record<string, [number, number]> = {
    ArrowUp: [-1, 0],
    ArrowDown: [1, 0],
    ArrowLeft: [0, -1],
    ArrowRight: [0, 1],
  };
  const onKeyDown = (e: React.KeyboardEvent<SVGGElement>) => {
    if (!editable) return;
    const move = MOVES[e.key];
    if (move) {
      e.preventDefault();
      setCursor(({ r, c }) => ({
        r: Math.min(rows - 1, Math.max(0, r + move[0])),
        c: Math.min(GRID_COLS - 1, Math.max(0, c + move[1])),
      }));
    } else if (e.key === ' ' || e.key === 'Enter') {
      e.preventDefault();
      toggleCell(cursor.r, cursor.c);
    }
  };

  return (
    <g
      style={{ pointerEvents: editable ? 'all' : 'none', outline: 'none' }}
      tabIndex={editable ? 0 : undefined}
      role={editable ? 'application' : undefined}
      aria-label={
        editable
          ? t('CameraCanvasOverlay.grid.label', {
              rows,
              row: cursor.r + 1,
              col: cursor.c + 1,
              state: grid[cursor.r]?.[cursor.c] ? t('CameraCanvasOverlay.grid.on') : t('CameraCanvasOverlay.grid.off'),
            })
          : undefined
      }
      onKeyDown={onKeyDown}
      onFocus={() => setFocused(true)}
      onBlur={() => setFocused(false)}
    >
      {grid.map((row, ri) =>
        row.map((active, ci) => (
          <rect
            key={`${ri}-${ci}`}
            x={ci * CELL_W}
            y={ri * cellHeight}
            width={CELL_W}
            height={cellHeight}
            fill={active ? '#3b82f6' : 'transparent'}
            fillOpacity={active ? 0.35 : 0}
            stroke="#ffffff40"
            strokeWidth={0.5 * U}
            style={{ cursor: editable ? 'pointer' : 'default' }}
            onMouseDown={(e) => {
              e.preventDefault();
              setPainting(true);
              const next = !active;
              setPaintValue(next);
              toggleCell(ri, ci, next);
            }}
            onMouseEnter={() => {
              if (painting) toggleCell(ri, ci, paintValue);
            }}
            onMouseUp={() => setPainting(false)}
          />
        )),
      )}
      {/* The keyboard cursor, drawn only while the grid has focus. */}
      {editable && focused && (
        <rect
          data-grid-cursor=""
          x={cursor.c * CELL_W}
          y={cursor.r * cellHeight}
          width={CELL_W}
          height={cellHeight}
          fill="none"
          stroke="#ffffff"
          strokeWidth={4 * U}
          style={{ pointerEvents: 'none' }}
        />
      )}
      {/* Cancel paint on mouse leave */}
      <rect
        x={0}
        y={0}
        width={NORM}
        height={NORM}
        fill="transparent"
        style={{ pointerEvents: 'none' }}
        onMouseUp={() => setPainting(false)}
      />
    </g>
  );
}

