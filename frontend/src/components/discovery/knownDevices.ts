// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Which hosts of a network scan are in FreeSDN already. The scan's reply does not say it, so every found host was
 * offered for adoption again, also right after it had been adopted, and the server refused it.
 */
import { devicesApi } from '@/lib/api/devices';
import { readAllPages } from '@/lib/api/readAllPages';

/** The server's largest page. */
const PAGE = 500;

export interface KnownDevice { id: string; site_id?: string | null; ip_address?: string | null; mac_address?: string | null }

export const knownDevicesQuery = {
  // Under `devices`, so an adoption reads it again.
  queryKey: ['devices', 'list', 'known-addresses'],
  queryFn: () => readAllPages<KnownDevice>(PAGE, (page) => devicesApi.getAll({ per_page: PAGE, page })),
};

const bare = (mac?: string | null) => (mac ?? '').replace(/[^0-9a-f]/gi, '').toLowerCase();

/**
 * The same address and the same MAC address; for a host whose MAC address the scan did not see, a device at that
 * address in the site it would be added to. Everything else stays on offer: a device added without a MAC address and
 * one that moved to another address are settled in the adoption dialog.
 */
export function isKnownHost(host: { ip: string; mac?: string | null }, siteId: string, devices: KnownDevice[]): boolean {
  const mac = bare(host.mac);
  return devices.some((d) => d.ip_address === host.ip && (mac ? bare(d.mac_address) === mac : d.site_id === siteId));
}
