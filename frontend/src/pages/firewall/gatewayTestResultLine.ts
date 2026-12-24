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

/**
 * The toast of a test that passed. The server says "Connection successful", or that and what is missing: without a
 * right of its API key an OPNsense cannot be put back after a change that cuts FreeSDN off. That was shown nowhere.
 */
export function passedTestToast(title: string, r: Parameters<typeof testResultLine>[0] & { message?: string | null }) {
  const line = testResultLine(r);
  if (!r.message || r.message === 'Connection successful') return { title, description: line };
  return { title, description: [r.message, line].filter(Boolean).join(' '), variant: 'warning' as const, duration: 20_000 };
}
