// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** A switch as the list of the Switches page has it. */
export interface SwitchDevice {
  id: string;
  site_id?: string;
  name: string;
  model: string;
  model_version?: string;
  vendor: string;
  serial_number?: string;
  mac_address?: string;
  ip_address?: string;
  ipv6_address?: string;
  controller_connection_ip?: string;
  site_name: string;
  total_ports: number;
  poe_ports: number;
  sfp_ports: number;
  status: string;
  // Null for what the switch did not report.
  uptime: number | null;
  cpu_usage: number | null;
  memory_usage: number | null;
  temperature?: number;
  fan_status?: string;
  ports_up: number;
  ports_down: number;
  ports_disabled: number;
  poe_budget: number | null;
  poe_used: number | null;
  firmware_version: string;
  hardware_version?: string;
  update_available: boolean;
  vlans_configured: number;
  connected_clients: number;
}
