// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { clockOffset, timeModeLabel } from '../recorderClock';
import { withJsonErrorBody, getApiErrorMessage } from '@/lib/api/errors';

const en = JSON.parse(readFileSync(join(__dirname, '..', '..', '..', '..', 'public', 'locales', 'en', 'cameras.json'), 'utf8'))
  .NVRDetailPage.time.offset as Record<string, string>;
const t = (key: string, options?: Record<string, unknown>) =>
  (en[key.replace('NVRDetailPage.time.offset.', '')] ?? key).replace(/\{\{(\w+)\}\}/g, (_, name) => String(options?.[name]));

describe('recorder clock offset', () => {
  it('reads the backend offset (device minus FreeSDN) and warns past 60 s', () => {
    expect(clockOffset(-810, t)).toEqual({ text: '13 min 30 s behind FreeSDN', warn: true });
    expect(clockOffset(-60, t)).toEqual({ text: '1 min behind FreeSDN', warn: true });
    expect(clockOffset(12, t)).toEqual({ text: '12 s ahead of FreeSDN', warn: false });
    expect(clockOffset(0, t)).toEqual({ text: 'In step with FreeSDN', warn: false });
  });

  it('shows nothing when the backend could not tell', () => {
    expect(clockOffset(null, t)).toBeNull();
    expect(clockOffset(undefined, t)).toBeNull();
  });
});

describe('recorder time mode', () => {
  it('names manual in the page language and leaves an unsent mode empty', () => {
    const tm = (key: string) => (key === 'NVRDetailPage.time.manual' ? 'Manual' : key);
    expect(timeModeLabel('manual', tm)).toBe('Manual');
    expect(timeModeLabel('NTP', tm)).toBe('NTP');
    expect(timeModeLabel(undefined, tm)).toBe('');
  });
});

describe('a download refusal', () => {
  it("reads the server's detail out of a blob error body", async () => {
    const detail = 'The recorder has no footage from 2026-12-07 09:51:17 UTC yet.';
    const err = { isAxiosError: true, response: { status: 409, data: new Blob([JSON.stringify({ detail })], { type: 'application/json' }) } };
    expect(getApiErrorMessage(await withJsonErrorBody(err), 'Export failed')).toBe(detail);
  });

  it('leaves a body that is not JSON alone', async () => {
    const err = { response: { status: 500, data: new Blob(['<html>'], { type: 'text/html' }) } };
    expect(await withJsonErrorBody(err)).toBe(err);
    expect(err.response.data).toBeInstanceOf(Blob);
  });
});
