// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { describe, expect, it } from 'vitest';
import { filledColumns } from '../filledColumns';

const cols = [{ id: 'destination' }, { id: 'metric' }, { id: 'mtu' }];
type Row = { destination?: string; metric?: number; mtu?: string };
const fills = { metric: (r: Row) => r.metric, mtu: (r: Row) => r.mtu };

describe('filledColumns', () => {
  it('drops an optional column no row fills and keeps one that any row fills', () => {
    const rows: Row[] = [{ destination: '192.0.2.0/24', metric: 0, mtu: '' }, { destination: '0.0.0.0/0', metric: 10 }];
    expect(filledColumns(rows, cols, fills).map((c) => c.id)).toEqual(['destination', 'metric']);
  });

  it('counts 0 as a value', () => {
    expect(filledColumns<{ id: string }, Row>([{ metric: 0 }], cols, fills).map((c) => c.id)).toEqual(['destination', 'metric']);
  });

  it('keeps every column while there are no rows', () => {
    expect(filledColumns<{ id: string }, Row>([], cols, fills).map((c) => c.id)).toEqual(['destination', 'metric', 'mtu']);
  });
});
