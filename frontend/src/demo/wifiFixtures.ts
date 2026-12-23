// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** What an Omada controller answers about radio: channel use, access points nearby, and the site's radio settings. */
import { demoIds } from './identity';
import { apRadios, networkDevices } from './fixtures';

const minutesAgo = (n: number) => new Date(Date.now() - n * 60_000).toISOString();

/** The radios this controller's own access points show, with a load that follows their clients. */
function channelUtilization(controllerId: string) {
  return networkDevices
    .filter((d) => d.controller_id === controllerId && d.device_type === 'access_point' && d.status !== 'offline')
    .flatMap((ap) => apRadios.filter((r) => r.device_id === ap.id).map((r) => {
      const crowded = r.band === '2g';
      const utilization = (crowded ? 28 : 9) + r.clients * 7 + (r.channel % 5);
      return {
        ap_mac: ap.mac_address,
        ap_name: ap.name,
        band: r.band,
        channel: r.channel,
        channel_width: r.channel_width,
        utilization_percent: utilization,
        interference_percent: (crowded ? 12 : 3) + (r.channel % 4),
        noise_floor_dbm: crowded ? -91 : -96,
        client_count: r.clients,
        tx_utilization: Math.round(utilization * 0.6),
        rx_utilization: Math.round(utilization * 0.4),
        timestamp: minutesAgo(1),
      };
    }));
}

function nearbyAps(controllerId: string) {
  const lobby = networkDevices.find((d) => d.id === 'dev-ap-lobby');
  if (!lobby || lobby.controller_id !== controllerId) return [];
  const seenBy = { detecting_ap_mac: lobby.mac_address, detecting_ap_name: lobby.name };
  return [
    { mac_address: '02:00:00:f0:00:01', ssid: 'Acme-Corp', channel: 6, band: '2g', signal: -58, security: 'open', first_seen: minutesAgo(190), last_seen: minutesAgo(4), ...seenBy, classification: 'rogue' },
    { mac_address: '02:00:00:f0:00:02', ssid: 'Cafe guest', channel: 11, band: '2g', signal: -74, security: 'wpa2', first_seen: minutesAgo(40_000), last_seen: minutesAgo(2), ...seenBy, classification: 'neighbor' },
    { mac_address: '02:00:00:f0:00:03', ssid: null, channel: 149, band: '5g', signal: -81, security: 'wpa3', first_seen: minutesAgo(12_000), last_seen: minutesAgo(9), ...seenBy, classification: 'neighbor' },
    { mac_address: '02:00:00:f0:00:04', ssid: 'Meeting room display', channel: 44, band: '5g', signal: -49, security: 'wpa2', first_seen: minutesAgo(80_000), last_seen: minutesAgo(1), ...seenBy, classification: 'known' },
  ];
}

const RADIO_SETTINGS = {
  '2g': { channel: 'auto', channel_width: 'auto', tx_power: 'auto' },
  '5g': { channel: 'auto', channel_width: '80 MHz', tx_power: 'auto' },
  '6g': { channel: 'auto', channel_width: '160 MHz', tx_power: 'auto' },
};

/** The answer for `/controllers/:id/wifi/...`, or undefined for any other path. */
export function wifiRead(path: string): unknown {
  const [, id, what] = /^\/controllers\/([^/]+)\/wifi\/([^/]+)$/.exec(path) ?? [];
  if (what === 'channel-utilization') return channelUtilization(id);
  if (what === 'rogue-aps') return nearbyAps(id);
  if (what === 'radio-settings') return id === demoIds.omada ? RADIO_SETTINGS : {};
  return undefined;
}
