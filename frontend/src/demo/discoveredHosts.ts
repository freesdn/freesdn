// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** What the demo's two scan agents found, in the shape of GET /discovery/discovered-hosts. */
import type { AgentDiscoveredHost } from '@/lib/api/discovery';
import { demoIds, devices } from './fixtures';

const ago = (minutes: number) => new Date(Date.now() - minutes * 60_000).toISOString();
const NEW: Omit<AgentDiscoveredHost, 'id' | 'site_id' | 'ip_address' | 'mac_address'> = {
  organization_id: demoIds.org, hostname: null, vendor: null, device_type: null, discovered_via: ['arp'], open_ports: [], services: {},
  mdns_services: [], ssdp_info: null, http_title: null, http_server: null, lldp_chassis_id: null, lldp_port_id: null,
  lldp_system_name: null, lldp_capabilities: null, likely_device_types: [], recommended_driver: null, is_adopted: false,
  adopted_device_id: null, ignored: false, first_seen: ago(2880), last_seen: ago(12), discovered_by_agent_id: 'agent-hq', known_as: null,
};
const phone = devices.find((d) => d.id === 'dev-phone-101')!;

export const discoveredHosts: AgentDiscoveredHost[] = [
  {
    ...NEW, id: 'd1500000-0000-4000-8000-000000000001', site_id: demoIds.hq, ip_address: '10.10.50.61', mac_address: '02:00:00:00:50:61',
    hostname: 'loading-dock-cam', vendor: 'hikvision', device_type: 'camera', discovered_via: ['arp', 'onvif', 'http'], open_ports: [80, 443, 554],
    likely_device_types: ['camera'], recommended_driver: 'hikvision',
  },
  {
    ...NEW, id: 'd1500000-0000-4000-8000-000000000002', site_id: demoIds.hq, ip_address: '10.10.20.35', mac_address: '02:00:00:00:20:35',
    hostname: 'printer-floor2', device_type: 'printer', discovered_via: ['arp', 'mdns'], open_ports: [443, 631, 9100],
    mdns_services: ['_ipp._tcp'], likely_device_types: ['printer'],
  },
  // FreeSDN has this one already: the phone at the reception.
  {
    ...NEW, id: 'd1500000-0000-4000-8000-000000000003', site_id: demoIds.hq, ip_address: phone.ip_address!, mac_address: phone.mac_address!,
    hostname: 'reception-101', vendor: 'grandstream', device_type: 'voip_phone', open_ports: [80, 5060], likely_device_types: ['voip_phone'],
    known_as: {
      kind: 'controller_device', name: phone.name, detail: 'voip phone', ref_type: 'device', ref_id: phone.id,
      ip_address: phone.ip_address, device_type: 'voip_phone',
    },
  },
  {
    ...NEW, id: 'd1500000-0000-4000-8000-000000000004', site_id: demoIds.branch, ip_address: '10.30.10.77', mac_address: '02:00:00:00:10:77',
    vendor: 'mikrotik', device_type: 'router', discovered_via: ['arp', 'ssh'], open_ports: [22, 443, 8291], likely_device_types: ['router'],
    recommended_driver: 'mikrotik', discovered_by_agent_id: 'agent-branch',
  },
];
