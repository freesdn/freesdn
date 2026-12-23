// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The SDN inspections of the demo's Proxmox cluster, built from its own zones, VNets, guests and interfaces, in the
 * shape of app/modules/hypervisor/sdn_schemas.py. One VNet (vlab) is configured but not applied yet.
 */
import type {
  SdnAttachmentInspection, SdnDependencyInspection, SdnDryRunObservation, SdnInspection,
} from '@/lib/api/hypervisor';
import {
  demoHypervisorGuests, demoHypervisorNodeNetwork, demoHypervisorNodes, demoHypervisorSdnControllers,
  demoHypervisorSdnVnets, demoHypervisorSdnZones,
} from './fixtures';

type Row = Record<string, unknown>;
const without = (row: Row, ...keys: string[]): Row => Object.fromEntries(Object.entries(row).filter(([key]) => !keys.includes(key)));
const split = (value: string | null) => (value ? value.split(' ') : null);

const zones = demoHypervisorSdnZones.map((z) => without(z, 'state', 'pending'));
const vnets = demoHypervisorSdnVnets.map((v) => without(v, 'state'));
const waiting = demoHypervisorSdnVnets.filter((v) => v.state === 'pending').map((v) => v.vnet);
const running = vnets.filter((v) => !waiting.includes(String(v.vnet)));
const controllers = demoHypervisorSdnControllers.map((c) => without(c, 'state'));

function stamp() {
  const now = new Date().toISOString();
  return { now, read: { status: 'available' as const, omitted_fields: 0, observed_at: now } };
}

function inspection(controller_id: string): SdnInspection {
  const { now, read } = stamp();
  return {
    controller_id, started_at: now, finished_at: now,
    resources: [
      { resource: 'zones', configured: { ...read, items: zones }, running: { ...read, items: zones }, pending: { ...read, items: [] } },
      { resource: 'vnets', configured: { ...read, items: vnets }, running: { ...read, items: running }, pending: { ...read, items: vnets.filter((v) => !running.includes(v)).map((v) => ({ ...v, state: 'new' })) } },
      { resource: 'controllers', configured: { ...read, items: controllers }, running: { ...read, items: controllers }, pending: { ...read, items: [] } },
    ],
    permissions_status: 'available', audit_at_sdn: true, allocate_at_sdn: false, audit_propagates: true, allocate_propagates: false,
    pending_state: 'changes_detected', visibility: 'partial_or_unverified', atomic_snapshot: false, writes_enabled: false,
    unobserved_resources: ['subnets', 'ipams', 'dns', 'fabrics', 'prefix-lists', 'route-maps'],
  };
}

function dependencies(controller_id: string): SdnDependencyInspection {
  const { now, read } = stamp();
  const scope = { ...read, content_scope: 'allowlisted_fields' as const };
  const views = [['configured', vnets], ['running', running]] as const;
  const collections: SdnDependencyInspection['collections'] = views.flatMap(([view, rows]) => [
    { ...scope, resource: 'zones' as const, view, items: zones },
    { ...scope, resource: 'vnets' as const, view, items: rows },
    { ...scope, resource: 'controllers' as const, view, items: controllers },
    ...rows.map((v) => ({ ...scope, resource: 'subnets' as const, view, parent_id: String(v.vnet), items: [] })),
  ]);
  return {
    controller_id, started_at: now, finished_at: now, collections,
    references: views.flatMap(([view, rows]) => rows.map((v) => ({
      source_resource: 'vnets' as const, source_id: String(v.vnet), field: 'zone', view,
      target_resource: 'zones' as const, target_id: String(v.zone), target_view: view, status: 'visible' as const,
    }))),
    pending_state: 'changes_detected', subnet_parent_limit: 32, subnet_parents_selected: vnets.length,
    subnet_parents_omitted_by_limit: 0, subnet_parent_inventory_complete: false,
    request_limit: 121, requests_made: collections.length, response_limit_reached: false,
    visibility: 'partial_or_unverified', atomic_snapshot: false, dependency_graph_complete: false, writes_enabled: false,
    unobserved_dependencies: ['guest_nic_references', 'host_network_interfaces', 'provider_version_and_plugin_support'],
  };
}

function attachments(controller_id: string): SdnAttachmentInspection {
  const { now, read } = stamp();
  const inventory = (count: number, selection_limit: number) =>
    ({ ...read, visible_count: count, selected: Math.min(count, selection_limit), omitted_by_limit: Math.max(0, count - selection_limit), selection_limit, visibility_complete: false as const });
  const guests = demoHypervisorGuests.slice(0, 32);
  return {
    controller_id, started_at: now, finished_at: now,
    guest_inventory: inventory(demoHypervisorGuests.length, 32),
    node_inventory: inventory(demoHypervisorNodes.length, 8),
    vnets: [
      { ...read, view: 'configured', identities: vnets.map((v) => String(v.vnet)) },
      { ...read, view: 'running', identities: running.map((v) => String(v.vnet)) },
    ],
    // As each guest's config in the demo says: net0 on the plain bridge vmbr0, VLAN 10, so no VNet is involved.
    guests: guests.flatMap((g) => (['current', 'pending_merged'] as const).map((view) => ({
      ...read, node: g.node, vmid: g.vmid, guest_type: g.vm_type as 'qemu' | 'lxc', view,
      nics: [{
        key: 'net0', bridge: 'vmbr0', tag: 10, omitted_options: 0,
        configured_vnet: 'not_visible' as const, running_vnet: 'not_visible' as const, host_interface: 'visible' as const,
      }],
    }))),
    hosts: demoHypervisorNodes.map(({ node }) => ({
      ...read, node, view: 'native_report' as const,
      interfaces: demoHypervisorNodeNetwork.filter((i) => i.node === node).map((i) => ({
        iface: i.iface, interface_type: i.type, active: i.active, exists: true, bridge_ports: split(i.bridge_ports), slaves: split(i.bond_slaves),
      })),
    })),
    request_limit: 76, requests_made: 4 + guests.length * 2 + demoHypervisorNodes.length, response_limit_reached: false,
    visibility: 'partial_or_unverified', atomic_snapshot: false, dependency_graph_complete: false, connectivity_verified: false, writes_enabled: false,
  };
}

function dryRun(controller_id: string, node: string): SdnDryRunObservation {
  const known = demoHypervisorNodes.some((n) => n.node === node);
  // Applying would add the bridge of vlab, whose zone lives on the third node only.
  const adds = node === 'pve-node-03';
  return {
    controller_id, node, observed_at: new Date().toISOString(), content_withheld: true, connectivity_verified: false,
    status: known ? 'available' : 'unavailable',
    interfaces: known ? { changed: adds, added_lines: adds ? 6 : 0, removed_lines: 0 } : null,
    frr: known ? { changed: false, added_lines: 0, removed_lines: 0 } : null,
  };
}

/** The answer of `/hypervisor/controllers/{id}/sdn/...` for the read-only inspections; null for any other path. */
export function demoSdnInspectionReply(controllerId: string, rest: string) {
  if (rest === '/sdn/inspection') return inspection(controllerId);
  if (rest === '/sdn/dependencies') return dependencies(controllerId);
  if (rest === '/sdn/attachments') return attachments(controllerId);
  const node = rest.match(/^\/sdn\/nodes\/([^/]+)\/dry-run$/);
  return node ? dryRun(controllerId, decodeURIComponent(node[1])) : null;
}
