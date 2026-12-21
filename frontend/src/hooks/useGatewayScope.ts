// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useCallback } from 'react';
import { useSearchParams } from 'react-router-dom';
import { useSiteStore } from '@/stores/siteStore';

/**
 * The controller, site, tab and device of a /gateway/* page, kept in the address
 * (`?controller=&site=&tab=&device=`).
 *
 * These pages held all three in memory: a reload, a shared link or Back from another page started over at "pick a
 * controller", and the tab came back as the first one. The site follows the header's site until one is picked
 * here. A tab the page does not have (an old link) opens the first tab. `device` is the MAC a page works on (the
 * gateway in diagnostics, the switch in switch-advanced); pages without one ignore it.
 */
export function useGatewayScope<T extends string>(tabs: readonly T[]) {
  const [params, setParams] = useSearchParams();
  const headerSite = useSiteStore((s) => s.selectedSiteId);

  const setParam = useCallback(
    (key: string, value: string | null) =>
      setParams(
        (prev) => {
          const next = new URLSearchParams(prev);
          if (value) next.set(key, value);
          else next.delete(key);
          return next;
        },
        { replace: true },
      ),
    [setParams],
  );

  const rawTab = params.get('tab');
  const tab: T = rawTab && (tabs as readonly string[]).includes(rawTab) ? (rawTab as T) : tabs[0];

  return {
    controllerId: params.get('controller'),
    setControllerId: useCallback((id: string | null) => setParam('controller', id), [setParam]),
    siteId: params.get('site') ?? headerSite,
    setSiteId: useCallback((id: string | null) => setParam('site', id), [setParam]),
    tab,
    setTab: useCallback((v: string) => setParam('tab', v === tabs[0] ? null : v), [setParam, tabs]),
    device: params.get('device'),
    setDevice: useCallback((mac: string | null) => setParam('device', mac), [setParam]),
  };
}
