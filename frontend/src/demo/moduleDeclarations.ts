// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What the built-in modules declare, copied from their manifests (backend/app/modules/<id>/module.py): the tabs of the
 * module page were empty in the demo and said that a module declares no permissions. moduleDeclarations.test.ts compares.
 */
/* eslint-disable max-len */
export const moduleDeclarations: Record<string, {
  capabilities: string[]; device_types: string[]; dependencies: { module_id: string; min_version: string; optional: boolean }[];
  permissions: { code: string; name: string; description: string }[];
  nav_items: { path: string; label: string; icon: string; order: number; parent?: string; permission?: string }[];
}> = {
  network: {
    capabilities: ['device_management', 'network_discovery', 'vlan_management', 'wifi_management', 'poe_control', 'port_management', 'traffic_analytics', 'topology_mapping', 'device_backup', 'bulk_operations'],
    device_types: ['switch', 'router', 'access_point', 'gateway', 'firewall'],
    dependencies: [],
    permissions: [
      { code: 'network.view', name: 'View Network', description: 'View network devices and configuration' },
      { code: 'network.manage', name: 'Manage Network', description: 'Create, modify, and delete network configuration' },
      { code: 'network.vlan.manage', name: 'Manage VLANs', description: 'Create, modify, and delete VLANs' },
      { code: 'network.wifi.manage', name: 'Manage WiFi', description: 'Create, modify, and delete WiFi networks' },
      { code: 'network.poe.control', name: 'Control PoE', description: 'Enable and disable PoE on ports' },
      { code: 'network.firmware.upgrade', name: 'Firmware Upgrade', description: 'Upgrade device firmware' },
    ],
    nav_items: [
      { path: '/network', label: 'Network', icon: 'network', order: 10, permission: 'network.view' },
      { path: '/network/devices', label: 'Devices', icon: 'server', order: 1, parent: '/network', permission: 'network.view' },
      { path: '/network/vlans', label: 'VLANs', icon: 'layers', order: 2, parent: '/network', permission: 'network.vlan.manage' },
      { path: '/network/wifi', label: 'WiFi Networks', icon: 'wifi', order: 3, parent: '/network', permission: 'network.wifi.manage' },
      { path: '/network/ports', label: 'Switch Ports', icon: 'plug', order: 4, parent: '/network', permission: 'network.manage' },
      { path: '/network/topology', label: 'Topology', icon: 'git-branch', order: 5, parent: '/network', permission: 'network.view' },
    ],
  },
  cameras: {
    capabilities: ['camera_live_view', 'camera_playback', 'camera_ptz', 'camera_events', 'nvr_management'],
    device_types: ['camera', 'nvr', 'dvr', 'video_intercom'],
    dependencies: [],
    permissions: [
      { code: 'cameras.view', name: 'View Cameras', description: 'View camera list and live streams' },
      { code: 'cameras.manage', name: 'Manage Cameras', description: 'Add, edit, and remove cameras' },
      { code: 'cameras.ptz', name: 'PTZ Control', description: 'Move PTZ cameras, go to a preset, run or stop a patrol' },
      { code: 'cameras.manage_ptz', name: 'Manage PTZ and Two-Way Audio', description: 'Save, edit and delete PTZ presets and patrol tours, configure auto-tracking, and talk through a camera\'s speaker' },
      { code: 'cameras.playback', name: 'View Recordings', description: 'View recorded footage' },
      { code: 'cameras.export', name: 'Export Recordings', description: 'Download recorded footage' },
      { code: 'cameras.nvr', name: 'Manage NVRs', description: 'Configure NVR/DVR devices' },
      { code: 'cameras.access', name: 'Manage Camera Access', description: 'Grant and revoke per-camera user permissions' },
    ],
    nav_items: [
      { path: '/cameras', label: 'Cameras', icon: 'video', order: 20, permission: 'cameras.view' },
      { path: '/cameras/live', label: 'Live View', icon: 'play', order: 1, parent: '/cameras', permission: 'cameras.view' },
      { path: '/cameras/list', label: 'Camera List', icon: 'list', order: 2, parent: '/cameras', permission: 'cameras.view' },
      { path: '/cameras/recordings', label: 'Recordings', icon: 'film', order: 3, parent: '/cameras', permission: 'cameras.playback' },
      { path: '/cameras/events', label: 'Events', icon: 'bell', order: 4, parent: '/cameras', permission: 'cameras.view' },
      { path: '/cameras/nvr', label: 'NVR Management', icon: 'hard-drive', order: 5, parent: '/cameras', permission: 'cameras.nvr' },
    ],
  },
  voip: {
    capabilities: ['phone_management', 'pbx_management', 'call_logs', 'extensions', 'ring_groups'],
    device_types: ['ip_phone', 'pbx', 'sip_gateway', 'analog_adapter', 'conference_phone', 'dect_base'],
    dependencies: [],
    permissions: [
      { code: 'voip.view', name: 'View VoIP', description: 'View phones, templates, and fleet dashboard' },
      { code: 'voip.manage_phones', name: 'Manage Phones', description: 'Add, edit, provision, and lifecycle-manage IP phones' },
      { code: 'voip.manage_extensions', name: 'Manage Extensions', description: 'Configure extensions and ring groups' },
      { code: 'voip.manage_pbx', name: 'Manage PBX', description: 'Configure PBX systems' },
      { code: 'voip.view_calls', name: 'View Call Logs', description: 'Access call detail records' },
      { code: 'voip.discovery', name: 'Run Discovery', description: 'Trigger network discovery scans for VoIP devices' },
    ],
    nav_items: [
      { path: '/voip', label: 'VoIP', icon: 'phone', order: 25, permission: 'voip.view' },
      { path: '/voip/fleet', label: 'Fleet Dashboard', icon: 'layout-dashboard', order: 0, parent: '/voip', permission: 'voip.view' },
      { path: '/voip/phones', label: 'Phones', icon: 'smartphone', order: 1, parent: '/voip', permission: 'voip.view' },
      { path: '/voip/discovery', label: 'Discovery', icon: 'radar', order: 2, parent: '/voip', permission: 'voip.manage_phones' },
      { path: '/voip/templates', label: 'Config Templates', icon: 'file-cog', order: 3, parent: '/voip', permission: 'voip.manage_phones' },
      { path: '/voip/firmware', label: 'Firmware', icon: 'hard-drive-download', order: 4, parent: '/voip', permission: 'voip.manage_phones' },
      { path: '/voip/extensions', label: 'Extensions', icon: 'hash', order: 5, parent: '/voip', permission: 'voip.view' },
      { path: '/voip/ring-groups', label: 'Ring Groups', icon: 'users', order: 6, parent: '/voip', permission: 'voip.manage_phones' },
      { path: '/voip/call-logs', label: 'Call Logs', icon: 'phone-call', order: 7, parent: '/voip', permission: 'voip.view_calls' },
      { path: '/voip/voicemails', label: 'Voicemail', icon: 'voicemail', order: 8, parent: '/voip', permission: 'voip.view' },
      { path: '/voip/pbx', label: 'PBX Systems', icon: 'server', order: 9, parent: '/voip', permission: 'voip.manage_pbx' },
    ],
  },
  firewall: {
    capabilities: ['firewall_rules', 'nat_management', 'vpn_management', 'ids_ips', 'gateway_orchestration', 'vlan_distribution', 'site_role_map', 'drift_detection', 'brownfield_import'],
    device_types: ['firewall', 'router', 'utm', 'vpn_gateway'],
    dependencies: [],
    permissions: [
      { code: 'firewall.view', name: 'View Firewall', description: 'View firewall rules and configuration' },
      { code: 'firewall.manage_rules', name: 'Manage Rules', description: 'Create, edit, and delete firewall rules' },
      { code: 'firewall.manage_nat', name: 'Manage NAT', description: 'Configure NAT rules and port forwarding' },
      { code: 'firewall.manage_vpn', name: 'Manage VPN', description: 'Configure VPN tunnels and connections' },
      { code: 'firewall.manage_ids', name: 'Manage IDS/IPS', description: 'Configure intrusion detection and prevention' },
      { code: 'firewall.view_logs', name: 'View Logs', description: 'View firewall and security logs' },
      { code: 'firewall.manage_gateways', name: 'Manage Gateways', description: 'Add, edit, and remove firewall gateway integrations' },
      { code: 'gateway.view', name: 'View Orchestration', description: 'View orchestration topology and canonical resources' },
      { code: 'gateway.manage_topology', name: 'Manage Topology', description: 'Create and edit site role maps (brain / limb)' },
      { code: 'gateway.manage_vlans', name: 'Manage Canonical VLANs', description: 'Create, edit, and delete canonical VLAN definitions' },
      { code: 'gateway.manage_dhcp', name: 'Manage DHCP', description: 'Manage DHCP scopes and reservations' },
      { code: 'gateway.manage_dns', name: 'Manage DNS', description: 'Manage DNS overrides and records' },
      { code: 'gateway.distribute', name: 'Distribute Resources', description: 'Push canonical resources to gateway devices' },
      { code: 'gateway.import', name: 'Brownfield Import', description: 'Run the brownfield import wizard' },
      { code: 'gateway.drift', name: 'Drift Detection', description: 'View and resolve configuration drift events' },
      { code: 'gateway.diagnostics', name: 'Run Diagnostics', description: 'Execute live diagnostics (ping, traceroute, DNS lookup)' },
    ],
    nav_items: [
      { path: '/firewall', label: 'Firewall', icon: 'shield', order: 35, permission: 'firewall.view' },
      { path: '/firewall/rules', label: 'Rules', icon: 'list', order: 1, parent: '/firewall', permission: 'firewall.view' },
      { path: '/firewall/nat', label: 'NAT', icon: 'arrow-right-left', order: 2, parent: '/firewall', permission: 'firewall.view' },
      { path: '/firewall/vpn', label: 'VPN', icon: 'lock', order: 3, parent: '/firewall', permission: 'firewall.view' },
      { path: '/firewall/gateways', label: 'Gateways', icon: 'server', order: 6, parent: '/firewall', permission: 'firewall.view' },
      { path: '/firewall/orchestration', label: 'Orchestration', icon: 'git-merge', order: 7, parent: '/firewall', permission: 'gateway.view' },
    ],
  },
  access_control: {
    capabilities: ['door_management', 'card_management', 'access_schedules', 'access_events'],
    device_types: ['access_controller', 'door', 'reader', 'io_module'],
    dependencies: [],
    permissions: [
      { code: 'access.view', name: 'View Access Control', description: 'View doors, readers, and access events' },
      { code: 'access.manage_doors', name: 'Manage Doors', description: 'Add, edit, and configure doors and readers' },
      { code: 'access.manage_credentials', name: 'Manage Credentials', description: 'Issue and revoke access cards/credentials' },
      { code: 'access.manage_schedules', name: 'Manage Schedules', description: 'Configure access schedules and time zones' },
      { code: 'access.door_control', name: 'Door Control', description: 'Lock, unlock, and control doors remotely' },
      { code: 'access.view_events', name: 'View Events', description: 'View access event history' },
    ],
    nav_items: [
      { path: '/access', label: 'Access Control', icon: 'door-open', order: 30, permission: 'access.view' },
      { path: '/access/doors', label: 'Doors', icon: 'door-closed', order: 1, parent: '/access', permission: 'access.view' },
      { path: '/access/credentials', label: 'Credentials', icon: 'credit-card', order: 2, parent: '/access', permission: 'access.view' },
      { path: '/access/cardholders', label: 'Cardholders', icon: 'users', order: 3, parent: '/access', permission: 'access.view' },
      { path: '/access/schedules', label: 'Schedules', icon: 'clock', order: 4, parent: '/access', permission: 'access.manage_schedules' },
      { path: '/access/events', label: 'Events', icon: 'list', order: 5, parent: '/access', permission: 'access.view_events' },
      { path: '/access/controllers', label: 'Controllers', icon: 'cpu', order: 6, parent: '/access', permission: 'access.manage_doors' },
    ],
  },
  backup: {
    capabilities: ['backup_create', 'backup_restore', 'backup_schedule', 'backup_cloud'],
    device_types: [],
    dependencies: [],
    permissions: [
      { code: 'backup.view', name: 'View Backups', description: 'View backup history and status' },
      { code: 'backup.create', name: 'Create Backups', description: 'Create new backups' },
      { code: 'backup.restore', name: 'Restore Backups', description: 'Restore from backups' },
      { code: 'backup.delete', name: 'Delete Backups', description: 'Delete backup files' },
      { code: 'backup.schedule', name: 'Manage Schedules', description: 'Create and manage backup schedules' },
      { code: 'backup.settings', name: 'Backup Settings', description: 'Configure backup storage and encryption settings' },
    ],
    nav_items: [
      { path: '/backup', label: 'Config Backup', icon: 'archive', order: 80, permission: 'backup.view' },
      { path: '/backup/history', label: 'Snapshot History', icon: 'history', order: 1, parent: '/backup', permission: 'backup.view' },
      { path: '/backup/schedules', label: 'Schedules', icon: 'calendar', order: 2, parent: '/backup', permission: 'backup.schedule' },
      { path: '/backup/settings', label: 'Storage Settings', icon: 'settings', order: 3, parent: '/backup', permission: 'backup.settings' },
    ],
  },
  ai: {
    capabilities: [],
    device_types: [],
    dependencies: [],
    permissions: [
      { code: 'ai.chat', name: 'Use AI Chat', description: 'Send messages to the AI assistant' },
      { code: 'ai.admin', name: 'AI Admin', description: 'Configure AI providers and settings' },
    ],
    nav_items: [
      { path: '/ai', label: 'AI Assistant', icon: 'Brain', order: 90, permission: 'ai.chat' },
    ],
  },
  collector: {
    capabilities: ['traffic_analytics'],
    device_types: [],
    dependencies: [],
    permissions: [
      { code: 'collector.logs.read', name: 'View Logs', description: 'Search and view collected syslog and SNMP logs' },
      { code: 'collector.flows.read', name: 'View Flows', description: 'View NetFlow traffic records' },
      { code: 'collector.config', name: 'Configure Collector', description: 'Enable/disable collector services and set ports' },
    ],
    nav_items: [
      { path: '/collector', label: 'Observability', icon: 'Radio', order: 85, permission: 'collector.logs.read' },
      { path: '/collector/logs', label: 'Log Explorer', icon: 'ScrollText', order: 86, permission: 'collector.logs.read' },
    ],
  },
  hypervisor: {
    capabilities: ['device_management', 'device_backup', 'bulk_operations'],
    device_types: ['hypervisor'],
    dependencies: [],
    permissions: [
      { code: 'hypervisor.view', name: 'View Hypervisor', description: 'View cluster, nodes, VMs, and containers' },
      { code: 'hypervisor.manage_vms', name: 'Manage VMs', description: 'Start, stop, reboot VMs and containers' },
      { code: 'hypervisor.manage_snapshots', name: 'Manage Snapshots', description: 'Create, rollback, and delete snapshots' },
      { code: 'hypervisor.manage_backups', name: 'Manage Backups', description: 'View and trigger backup jobs' },
      { code: 'hypervisor.manage_nodes', name: 'Manage Nodes', description: 'Reboot nodes and manage node settings' },
    ],
    nav_items: [
      { path: '/hypervisor', label: 'Hypervisor', icon: 'server', order: 30, permission: 'hypervisor.view' },
      { path: '/hypervisor/nodes', label: 'Nodes', icon: 'cpu', order: 1, parent: '/hypervisor', permission: 'hypervisor.view' },
      { path: '/hypervisor/vms', label: 'Virtual Machines', icon: 'monitor', order: 2, parent: '/hypervisor', permission: 'hypervisor.view' },
      { path: '/hypervisor/containers', label: 'Containers', icon: 'box', order: 3, parent: '/hypervisor', permission: 'hypervisor.view' },
      { path: '/hypervisor/storage', label: 'Storage', icon: 'hard-drive', order: 4, parent: '/hypervisor', permission: 'hypervisor.view' },
    ],
  },
  storage: {
    capabilities: [],
    device_types: [],
    dependencies: [],
    permissions: [
      { code: 'storage.view', name: 'View Storage', description: 'View storage appliance health, pools, and datasets' },
      { code: 'storage.write', name: 'Write to Storage', description: 'Stage blob writes to a storage appliance dataset (apply requires sign-off)' },
    ],
    nav_items: [],
  },
};
