// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A link's speed as the server sends it ("10 Gbps", "1G", "100 Mbps", or a bare number in Mbps): Mbps for the line
 * width and a short label. Text that is no speed is its own label, with 0 Mbps.
 */
export function linkSpeed(speed: string | null | undefined): { mbps: number; label: string } {
  const text = (speed ?? '').trim();
  const match = /^(\d+(?:\.\d+)?)\s*([gmk]?)/i.exec(text);
  if (!match) return { mbps: 0, label: text };
  const factor = { g: 1000, k: 0.001 }[match[2].toLowerCase()] ?? 1;
  const mbps = Number(match[1]) * factor;
  if (!mbps) return { mbps: 0, label: '' };
  return { mbps, label: mbps >= 1000 ? `${mbps / 1000}G` : `${mbps}M` };
}
