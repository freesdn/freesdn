// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { expect, it } from 'vitest';
import { deviceCounts } from '../deviceCounts';

it('keeps unknown devices apart from those that are not online, and out of the health', () => {
  expect(deviceCounts({ device_count: 5, online_device_count: 2, unknown_device_count: 2 }))
    .toEqual({ unknown: 2, known: 3, notOnline: 1, health: 2 / 3 });
});

it('gives no health when nothing else is known', () => {
  expect(deviceCounts({ device_count: 2, online_device_count: 0, unknown_device_count: 2 }).health).toBeNull();
  expect(deviceCounts({ device_count: 0, online_device_count: 0 }).health).toBeNull();
});

it('counts as before when the server sends no unknown number, and never below zero', () => {
  expect(deviceCounts({ device_count: 5, online_device_count: 2 })).toMatchObject({ unknown: 0, notOnline: 3 });
  expect(deviceCounts({ device_count: 5, online_device_count: 4, unknown_device_count: 3 })).toMatchObject({ unknown: 1, notOnline: 0 });
});
