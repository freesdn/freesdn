// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { describe, expect, it } from 'vitest';
import { act, renderHook } from '@testing-library/react';
import { MemoryRouter, useLocation } from 'react-router-dom';
import type { ReactNode } from 'react';
import { useGatewayScope } from '../useGatewayScope';
import { useSiteStore } from '@/stores/siteStore';

const TABS = ['vrrp', 'bgp', 'pending'] as const;

function setup(url: string) {
  const wrapper = ({ children }: { children: ReactNode }) => <MemoryRouter initialEntries={[url]}>{children}</MemoryRouter>;
  return renderHook(() => ({ scope: useGatewayScope(TABS), location: useLocation() }), { wrapper });
}

describe('useGatewayScope', () => {
  it('reads controller, site and tab from the address', () => {
    const { result } = setup('/gateway/routing?controller=c-1&site=s-2&tab=bgp');
    expect(result.current.scope).toMatchObject({ controllerId: 'c-1', siteId: 's-2', tab: 'bgp' });
  });

  it('writes picks to the address and drops the default tab', () => {
    const { result } = setup('/gateway/routing');
    act(() => result.current.scope.setControllerId('c-9'));
    act(() => result.current.scope.setTab('pending'));
    expect(result.current.location.search).toBe('?controller=c-9&tab=pending');
    act(() => result.current.scope.setTab('vrrp'));
    expect(result.current.location.search).toBe('?controller=c-9');
  });

  it('opens the first tab for an unknown one and follows the header site until a site is picked', () => {
    useSiteStore.setState({ selectedSiteId: 'hq' });
    const { result } = setup('/gateway/routing?tab=gone');
    expect(result.current.scope.tab).toBe('vrrp');
    expect(result.current.scope.siteId).toBe('hq');
    act(() => result.current.scope.setSiteId('branch'));
    expect(result.current.scope.siteId).toBe('branch');
  });

  it('keeps the device a page works on in the address', () => {
    const { result } = setup('/gateway/diagnostics?controller=c-1&device=02:00:00:00:00:01');
    expect(result.current.scope.device).toBe('02:00:00:00:00:01');
    act(() => result.current.scope.setDevice('02:00:00:00:00:02'));
    expect(result.current.location.search).toBe('?controller=c-1&device=02%3A00%3A00%3A00%3A00%3A02');
    act(() => result.current.scope.setDevice(null));
    expect(result.current.location.search).toBe('?controller=c-1');
  });
});
