// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The backend applies queued changes to one object in the order they were made (7d2738acb): applying a change is
 * refused (409) while an older change to the same object is still pending or being applied. The object is the
 * controller's feature and target (and vendor site). Not held: a change with no target (a create), a direct write
 * (`direct.*`, never queued), a controllerless overlay change, and rows staged together (one `created_at`).
 * Where the target does not name one object alone, one key of the payload completes it (`TARGET_WITHIN`).
 *
 * This mirrors that rule over the rows a page already has, so it can say so before the click. The backend stays
 * the judge: a row this list does not hold can still refuse the apply, and its message is shown as sent.
 */
export interface OrderedChange {
  id: string;
  controller_id: string | null;
  feature: string;
  target_id: string | null;
  omada_site_id?: string | null;
  status: string;
  created_at: string;
  payload?: Record<string, unknown> | null;
}

/**
 * The backend's `_TARGET_WITHIN` (adapter_staging.py), kept the same: a service runs on every node, a snapshot's name
 * is unique only within its guest, a port only within its switch. A server without that table refuses more, and its
 * message is shown as sent.
 */
const TARGET_WITHIN: Record<string, string> = {
  'proxmox.node.service_action': 'node',
  'proxmox.snapshot.create': 'vmid',
  'proxmox.snapshot.delete': 'vmid',
  'proxmox.snapshot.rollback': 'vmid',
  'switch.port.bounce': 'port_index',
  'switch.port.enabled': 'port_index',
  'switch.port.poe': 'port_index',
  'unifi.clients.block': 'site',
  'unifi.clients.forget': 'site',
  'unifi.clients.unblock': 'site',
  'unifi.devices.port_override': 'port_idx',
  'unifi.devices.set_port_poe': 'port_idx',
  'unifi.radios.update': 'radio',
  'unifi.switch.port_profile': 'port_idx',
  'unifi.switch.power_cycle': 'port_idx',
  'unifi.switch.set_poe': 'port_idx',
  'unifi.switch.update_port': 'port_idx',
  'pbx.inbound_route.delete': 'cidnum',
};

/** Keys the server reads as a number: "05" may be port 5 too, so only two plainly written numbers tell objects apart. */
const NUMBERS_WITHIN = new Set(['port_idx', 'port_index', 'vmid']);
const PLAIN_NUMBER = /^(0|[1-9][0-9]*)$/;

/** Whether two changes with the same feature and target can be for the same object. A missing key equals an empty one. */
function sameWithin(a: OrderedChange, b: OrderedChange): boolean {
  const key = TARGET_WITHIN[a.feature];
  if (!key) return true;
  const [one, other] = [a, b].map((change) => String(change.payload?.[key] ?? ''));
  return one === other || (NUMBERS_WITHIN.has(key) && !(PLAIN_NUMBER.test(one) && PLAIN_NUMBER.test(other)));
}

/** The oldest pending or applying change that must go before `change`, or null when none in `all` does. */
export function olderChangeFirst<T extends OrderedChange>(change: T, all: readonly T[]): T | null {
  if (!change.controller_id || !change.target_id || change.feature.startsWith('direct.')) return null;
  const at = Date.parse(change.created_at);
  if (!Number.isFinite(at)) return null;
  let first: T | null = null;
  for (const c of all) {
    if (c.id === change.id || (c.status !== 'pending' && c.status !== 'applying')) continue;
    if (c.controller_id !== change.controller_id || c.feature !== change.feature || c.target_id !== change.target_id) continue;
    if ((c.omada_site_id ?? null) !== (change.omada_site_id ?? null)) continue;
    if (!sameWithin(c, change)) continue;
    const t = Date.parse(c.created_at);
    if (!(t < at)) continue;
    if (!first || t < Date.parse(first.created_at)) first = c;
  }
  return first;
}
