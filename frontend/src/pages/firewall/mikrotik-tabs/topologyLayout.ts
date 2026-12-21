// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Where a neighbor sits in the MikroTik topology graph: in rows under the router, centred on it. The graph's
 * nodes link from the router's bottom handle to each neighbor's top handle, so a neighbor beside the router (the old
 * ring layout put the first one level with it) made every link loop back on itself. Rows of up to PER_ROW; every
 * other row is offset by half a slot, so a link to a lower row passes between the nodes above it.
 */
export const PER_ROW = 5;
const SLOT_X = 220;
const FIRST_ROW_Y = 170;
const ROW_GAP = 130;

export function neighborPosition(index: number, count: number): { x: number; y: number } {
  const row = Math.floor(index / PER_ROW);
  const inRow = Math.min(PER_ROW, count - row * PER_ROW);
  const col = index % PER_ROW;
  // A full odd row shifts half a slot; a short row is centred, which already puts it between the slots above.
  const offset = row % 2 === 1 && inRow === PER_ROW ? SLOT_X / 2 : 0;
  return {
    x: (col - (inRow - 1) / 2) * SLOT_X + offset,
    y: FIRST_ROW_Y + row * ROW_GAP,
  };
}
