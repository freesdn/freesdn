// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A vendor has one colour in the whole UI, from the registry in type-badge.tsx. Pages kept their own maps, and they
 * disagreed: pfSense was blue on the Firewall page and red in the registry, FreePBX blue on the PBX pages and orange
 * on the VoIP page (2026-12-07).
 */
import { describe, expect, it } from 'vitest';
import { typeAccent, typeTone } from '../type-badge';

const sources = import.meta.glob(['/src/**/*.tsx', '/src/**/*.ts', '!**/__tests__/**', '!/src/demo/**'], {
  query: '?raw',
  import: 'default',
  eager: true,
}) as Record<string, string>;

const VENDORS = 'opnsense|pfsense|mikrotik|openwrt|omada|unifi|hikvision|dahua|proxmox|truenas|freepbx|asterisk|grandstream|fortinet';
// `vendor: 'bg-...'` or `vendor: { label: '...', className: 'bg-...' }` with a Tailwind palette colour.
const LOCAL_MAP = new RegExp(
  `['"]?(${VENDORS})['"]?\\s*:\\s*(\\{[^}]*className:\\s*)?['"][^'"]*\\b(bg|text)-(red|orange|amber|yellow|lime|green|emerald|teal|cyan|sky|blue|indigo|violet|purple|pink|rose)-[0-9]`,
);

describe('vendor colours', () => {
  it('come from the registry only', () => {
    const offenders = Object.entries(sources)
      .filter(([path]) => !path.endsWith('/components/ui/type-badge.tsx'))
      .filter(([, src]) => LOCAL_MAP.test(src))
      .map(([path]) => path);
    expect(offenders).toEqual([]);
  });

  it('agree between the badge and the accent', () => {
    expect(typeTone('pfsense')).toContain('text-red-600');
    expect(typeAccent('pfsense')).toBe('text-red-500');
    expect(typeAccent('OPNsense')).toBe('text-orange-500');
  });

  it('read the maker names discovery reports', () => {
    expect(typeTone('netgate')).toBe(typeTone('pfsense'));
    expect(typeTone('deciso')).toBe(typeTone('opnsense'));
    expect(typeTone('tp-link')).toBe(typeTone('omada'));
  });

  it('are muted for an unknown vendor', () => {
    expect(typeTone('acme')).toBe('bg-muted text-muted-foreground');
    expect(typeAccent('acme')).toBe('text-muted-foreground');
  });
});
