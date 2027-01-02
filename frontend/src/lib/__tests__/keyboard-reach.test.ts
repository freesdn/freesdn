// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { describe, expect, it } from 'vitest';

/**
 * A clickable card, row or tile is reachable by keyboard: it takes `pressable()` (focus, Enter and Space) or is
 * a real control. 22 were mouse-only: notification items, discovery scan types and drivers, gateway vendor cards,
 * phone cards, Proxmox node, disk and storage rows, the security audit table, role permission tiles and others.
 */
const sources = import.meta.glob(
  ['/src/**/*.tsx', '!/src/**/__tests__/**', '!/src/**/*.test.*', '!/src/**/*.stories.*', '!/src/demo/**'],
  { query: '?raw', import: 'default', eager: true },
) as Record<string, string>;

const TAG =
  /<(div|tr|li|span|td|Card|CardContent|CardHeader|TableRow|TableCell|img|g|circle|rect|path|text)\b((?:[^<>{}]|\{(?:[^{}]|\{(?:[^{}]|\{[^{}]*\})*\})*\})*?)\/?>/g;

// A backdrop closes a menu that has its own close button; a checkbox inside the tile already takes the keys.
const ALLOWED = ['SetupPage.tsx: () => setMobileMenuOpen(false)', 'ModulesStep.tsx: () => handleToggle(module.id)'];

describe('keyboard reach', () => {
  it('every clickable element can be reached and pressed by keyboard', () => {
    const offenders = Object.entries(sources).flatMap(([file, text]) =>
      [...text.matchAll(TAG)]
        .map((m) => m[2])
        .filter((a) => /\bonClick=/.test(a))
        .filter((a) => !/tabIndex|role=|pressable|onKeyDown|aria-hidden/.test(a))
        .filter((a) => !/onClick=\{\(?\w*\)?\s*=>\s*\w+\.stopPropagation\(\)\}/.test(a))
        .map((a) => `${file.split('/').pop()}: ${/onClick=\{([^}]*)\}/.exec(a)?.[1].trim()}`)
        .filter((entry) => !ALLOWED.includes(entry)),
    );
    expect(offenders).toEqual([]);
  });

  /**
   * What is dragged, drawn, double-clicked or right-clicked is no stop of the Tab key, so nothing above saw it: a camera
   * got into a tile of the wall, and a detection area got its points, with the mouse only. Each file that has such a
   * thing says here which way there is with the keys. A new one needs that way first, then its line.
   */
  it('what is dragged, drawn or right-clicked has a way with the keyboard', () => {
    const WITH_KEYS: Record<string, string> = {
      'CameraCanvasOverlay.tsx': 'the motion grid is one stop: arrow keys and Space',
      'RecordingTimeline.tsx': 'the playhead is a slider',
      'RegionEditor.tsx': 'the picture is a stop with a cross, each point is a slider',
      'WallCameraSidebar.tsx': 'the menu of a tile puts a camera into it (WallTileMenu)',
      'WallCell.tsx': 'the button of the tile opens the same menu as the right mouse button',
    };
    const found = Object.entries(sources)
      .filter(([, text]) => /<[a-z][^<]*?\b(draggable(?=\s*\/?>|\s*\r?\n)|onDragStart=|onContextMenu=|onDoubleClick=|onPointerDown=|onMouseDown=)/.test(text.replace(/=>/g, '')))
      .map(([file]) => file.split('/').pop()!)
      .filter((file) => file !== 'WallTileMenu.tsx'); // only stops its own clicks
    expect(found.sort()).toEqual(Object.keys(WITH_KEYS).sort());
  });
});
