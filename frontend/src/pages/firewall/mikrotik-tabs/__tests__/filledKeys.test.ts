// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { describe, expect, it } from 'vitest';
import { filledKeys } from '../MikroTikFirewallTab';

describe('MikroTik firewall filledKeys', () => {
  const keys = ['protocol', 'dst-address', 'in-interface'] as const;

  it('keeps only the match columns some rule sets', () => {
    const rows = [
      { chain: 'forward', 'src-address': '10.20.0.0/16' },
      { chain: 'input', protocol: 'tcp', 'in-interface': '' },
    ];
    expect([...filledKeys(rows, keys)]).toEqual(['protocol']);
  });

  it('keeps every column while there are no rows', () => {
    expect([...filledKeys([], keys)]).toEqual([...keys]);
  });
});
