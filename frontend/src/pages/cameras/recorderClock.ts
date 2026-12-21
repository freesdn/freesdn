// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The recorder's clock against FreeSDN's. The backend reads `time.clock_offset_s` (the device clock minus FreeSDN's,
 * in whole seconds; null when unknown) on the NVR's system info and network data. A recorder behind FreeSDN has no
 * footage yet for the last minutes FreeSDN asks for, and the backend refuses such a window with a 409 that names
 * both clocks; it warns past 60 s, and so does the page.
 */
export const CLOCK_WARN_S = 60;

type Translate = (key: string, options?: Record<string, unknown>) => string;

export type ClockOffset = { text: string; warn: boolean };

export function clockOffset(offset: unknown, t: Translate): ClockOffset | null {
  if (typeof offset !== 'number' || !Number.isFinite(offset)) return null;
  const abs = Math.round(Math.abs(offset));
  if (abs < 1) return { text: t('NVRDetailPage.time.offset.inStep'), warn: false };
  const minutes = Math.floor(abs / 60);
  const seconds = abs % 60;
  const amount = minutes === 0
    ? t('NVRDetailPage.time.offset.seconds', { s: seconds })
    : seconds === 0
      ? t('NVRDetailPage.time.offset.minutes', { m: minutes })
      : t('NVRDetailPage.time.offset.minutesSeconds', { m: minutes, s: seconds });
  return {
    text: t(offset < 0 ? 'NVRDetailPage.time.offset.behind' : 'NVRDetailPage.time.offset.ahead', { amount }),
    warn: abs >= CLOCK_WARN_S,
  };
}

/**
 * The recorder's time mode. Hikvision sends `NTP` or `manual`; the page printed `manual` as sent and showed "Manual"
 * when the recorder sent nothing, a claim the recorder never made (empty now reads "-").
 */
export function timeModeLabel(mode: unknown, t: Translate): string {
  if (typeof mode !== 'string' || !mode.trim()) return '';
  return mode.trim().toLowerCase() === 'manual' ? t('NVRDetailPage.time.manual') : mode.trim();
}
