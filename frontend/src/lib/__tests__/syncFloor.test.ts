// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The forms recommended a sync every 5 minutes, and the pages showed it, while the server never syncs a controller more
 * often than every 10 minutes and a gateway than every 30 (its defaults).
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { expect, it } from 'vitest';
import { CONTROLLER_SYNC_FLOOR, GATEWAY_SYNC_FLOOR, syncIntervalText } from '../syncFloor';

const config = readFileSync(join(__dirname, '../../../../backend/app/core/config.py'), 'utf8');
const inServer = (name: string) => Number(new RegExp(`${name}: int = Field\\(default=(\\d+)`).exec(config)?.[1]);

it('knows the minimums of the server', () => {
  expect(CONTROLLER_SYNC_FLOOR).toBe(inServer('CONTROLLER_SYNC_MIN_INTERVAL_SECONDS'));
  expect(GATEWAY_SYNC_FLOOR).toBe(inServer('GATEWAY_SYNC_MIN_INTERVAL_SECONDS'));
});

it('names the minimum only behind a shorter interval', () => {
  const t = (key: string) => key;
  expect(syncIntervalText(300, 'controller', t)).toContain('common:syncFloor.controller');
  expect(syncIntervalText(600, 'controller', t)).not.toContain('syncFloor');
  expect(syncIntervalText(600, 'gateway', t)).toContain('common:syncFloor.gateway');
  expect(syncIntervalText(3600, 'gateway', t)).not.toContain('syncFloor');
});

it('says the interval that applies where the server tells its minimum', () => {
  const t = (key: string) => key;
  expect(syncIntervalText(300, 'controller', t, 120)).toBe(syncIntervalText(3600, 'controller', t).replace(/3,?600/, '300'));
  expect(syncIntervalText(60, 'controller', t, 120)).toBe(syncIntervalText(120, 'controller', t, 120));
});
