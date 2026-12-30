// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { describe, expect, it } from 'vitest';
import { passedTestToast, testResultLine } from '../gatewayTestResultLine';

describe('gateway connection test line', () => {
  it('reads host, version (model) and latency', () => {
    expect(testResultLine({ hostname: 'fw-01.example.test', version: '26.7', model: 'DEC850', latency_ms: 12 })).toBe('fw-01.example.test · 26.7 (DEC850) · 12 ms');
  });

  it('leaves out what the gateway did not report, with no stray dot, "null" or 0', () => {
    expect(testResultLine({ hostname: 'fw-01.example.test', version: null, model: null, latency_ms: null })).toBe('fw-01.example.test');
    expect(testResultLine({ hostname: 'fw-01.example.test', model: 'DEC850' })).toBe('fw-01.example.test · DEC850');
    expect(testResultLine({ hostname: 'fw-01.example.test', version: '26.7', latency_ms: 0 })).toBe('fw-01.example.test · 26.7 · 0 ms');
  });

  it('warns with what the server adds to a test that passed, and stays short without it', () => {
    const r = { success: true, hostname: 'fw-01.example.test', version: '26.7' };
    expect(passedTestToast('Connection OK', { ...r, message: 'Connection successful' })).toEqual({ title: 'Connection OK', description: 'fw-01.example.test · 26.7' });
    const lacks = 'Connection successful, but this API key lacks the OPNsense right "Diagnostics: Configuration History".';
    expect(passedTestToast('Connection OK', { ...r, message: lacks })).toMatchObject({ variant: 'warning', description: `${lacks} fw-01.example.test · 26.7` });
  });
});
