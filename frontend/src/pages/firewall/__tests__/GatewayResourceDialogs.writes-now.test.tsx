// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The shared gateway forms write through the gateway API, which applies the change in the same request; nothing
 * waits in Pending changes. On the OpenWrt tab they sit beside rule, port-forward and DHCP forms that do stage ("the
 * router changes only when you apply it"), so until 2026-12-08 an alias, source NAT or route save read as staged too.
 * Each form now says it writes at once.
 */
import { describe, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import { renderWithProviders } from '@/test-utils';
import { AliasFormDialog, SourceNATFormDialog, StaticRouteFormDialog } from '../GatewayResourceDialogs';
import source from '../GatewayResourceDialogs.tsx?raw';

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, gatewayApi: {} };
});

const GW = 'e0000009-0000-4000-8000-000000000001';
const NOW = 'Saving writes this to the gateway at once. It is not staged for review.';

describe('shared gateway forms', () => {
  it('say a save writes to the gateway at once (the OpenWrt alias, source NAT and route forms)', () => {
    const { unmount } = renderWithProviders(<AliasFormDialog open onOpenChange={vi.fn()} gatewayId={GW} vendor="openwrt" />);
    expect(screen.getByText(NOW, { exact: false })).toBeInTheDocument();
    unmount();
    const snat = renderWithProviders(<SourceNATFormDialog open onOpenChange={vi.fn()} gatewayId={GW} />);
    expect(screen.getByText(NOW, { exact: false })).toBeInTheDocument();
    snat.unmount();
    renderWithProviders(<StaticRouteFormDialog open onOpenChange={vi.fn()} gatewayId={GW} interfaces={['lan']} />);
    expect(screen.getByText(NOW, { exact: false })).toBeInTheDocument();
  });

  it('every form description in the file says so', () => {
    const forms = source.match(/<DialogDescription>\{[^\n]*<\/DialogDescription>/g) ?? [];
    expect(forms.length).toBeGreaterThanOrEqual(14);
    expect(forms.filter((d) => !d.includes('GatewayResourceDialogs.writesNow'))).toEqual([]);
  });
});
