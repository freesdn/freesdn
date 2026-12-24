// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import type { DiscoveryTopologyEdge, DiscoveryTopologyHostNode } from '@/lib/api/discovery';

export interface LinkEndData {
  /** The agent's own port that heard the neighbour; without it this is a neighbour that is no host of the list. */
  port?: string;
  name?: string;
  [key: string]: unknown;
}

const plainMac = (v: string | null | undefined) => (v ?? '').toLowerCase().replace(/[^0-9a-f]/g, '');

/**
 * The LLDP and CDP links with both ends on the map. The server names the agent's port ("agent-iface:eth0") and the
 * neighbour's chassis id, neither of them a node it sends, so no such link was ever drawn. The neighbour is a host of
 * the list when its device or its MAC address is there, else it gets a node of its own, as the port does.
 */
export function linkEnds(edges: DiscoveryTopologyEdge[], hosts: DiscoveryTopologyHostNode[]) {
  const known = new Set(hosts.map((h) => h.id));
  const ends = new Map<string, LinkEndData>();
  const links = edges.filter((e) => e.type !== 'subnet_member').map((e) => {
    if (!known.has(e.source)) ends.set(e.source, { port: e.local_interface || e.source.replace(/^agent-iface:/, '') });
    const mac = plainMac(e.target);
    const host = hosts.find((h) =>
      h.id === e.target ||
      (!!e.neighbor_device_id && h.adopted_device_id === e.neighbor_device_id) ||
      (mac.length === 12 && plainMac(h.mac_address) === mac));
    if (!host && !ends.has(e.target)) ends.set(e.target, { name: e.neighbor_system_name || e.target });
    return { ...e, target: host?.id ?? e.target };
  });
  return { links, ends };
}
