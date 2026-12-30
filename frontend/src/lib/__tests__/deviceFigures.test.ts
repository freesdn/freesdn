// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { expect, it } from 'vitest';
import { makerCounts } from '../makerCounts';
import { relativeAge } from '../relativeTime';
import { runningFigure } from '../runningFigure';

it('sums the spellings of one maker and keeps the largest first', () => {
  expect(makerCounts([{ name: 'Proxmox', count: 3 }, { name: 'OPNsense', count: 2 }, { name: 'opnsense', count: 2 }, { name: 'Ubiquiti Inc.', count: 1 }]))
    .toEqual([{ name: 'OPNsense', count: 4 }, { name: 'Proxmox', count: 3 }, { name: 'Ubiquiti Inc.', count: 1 }]);
  expect(makerCounts(undefined)).toEqual([]);
});

it('writes an age in the unit a person would use', () => {
  expect(relativeAge(1, 'en')).toBe('1 second ago');
  expect(relativeAge(12.8, 'en')).toBe('12 seconds ago');
  expect(relativeAge(30_483, 'en')).toBe('8 hours ago');
  expect(relativeAge(30_483, 'es')).toBe('hace 8 horas');
  expect(relativeAge(30_483, 'zh')).toBe('8小时前');
});

it('gives no running figure for a device that is off', () => {
  expect(runningFigure({ status: 'offline' }, 6840)).toBeNull();
  expect(runningFigure({ status: 'online' }, 6840)).toBe(6840);
  // Another state says nothing about the last reading.
  expect(runningFigure({ status: 'degraded' }, 12)).toBe(12);
});
