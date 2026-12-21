// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { formatUnit } from '@/lib/duration';

/**
 * "host · version (model) · 12ms" from a connection test, leaving out what the gateway did not report: a missing
 * version printed "host ·  (null)", and a 0 ms latency printed a stray "0".
 */
export function testResultLine(r: { hostname?: string | null; version?: string | null; model?: string | null; latency_ms?: number | null }): string {
  const build = r.version && r.model ? `${r.version} (${r.model})` : r.version || r.model;
  const latency = typeof r.latency_ms === 'number' && Number.isFinite(r.latency_ms) ? formatUnit(r.latency_ms, 'millisecond') : null;
  return [r.hostname, build, latency].filter(Boolean).join(' · ');
}
