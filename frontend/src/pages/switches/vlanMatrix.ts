// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The VLAN matrix: from clicked cells to the change of each port, and from the answer to the ports it refused. */
import type { TFunction } from 'i18next';

/** One cell: untagged (native), tagged, or not on the port. */
export type CellState = 'U' | 'T' | '';

export interface MatrixPort {
  port_index: number;
  /** Null: the server did not read this port's VLANs. */
  native_vlan: number | null;
  tagged_vlans: number[];
  /** Whether `tagged_vlans` is all the port has; "all" when it carries every VLAN tagged, null when not known. */
  tagged_known: 'list' | 'all' | null;
  /** The server writes what is named in `changed_fields`, an empty tagged list too. */
  vlan_parts: boolean;
}

/**
 * What changes on one port. A part that did not change is left out, and `changed_fields` names the ones that did:
 * a server that knows it writes exactly those and refuses a row without it, an older one ignores it.
 */
export interface VlanAssignment {
  port_index: number;
  native_vlan?: number;
  tagged_vlans?: number[];
  changed_fields: ('native_vlan' | 'tagged_vlans')[];
}

/** The state of a cell before any edit. */
export function cellState(port: MatrixPort, vlan: number): CellState {
  if (port.native_vlan === vlan) return 'U';
  return port.tagged_known === 'all' || port.tagged_vlans.includes(vlan) ? 'T' : '';
}

/**
 * The next state of a clicked cell. The tagged VLANs of a port are written as a list that replaces what it has, so
 * where the list is not all of it only the untagged VLAN can be chosen.
 */
export function nextCellState(port: MatrixPort, vlan: number, state: CellState): CellState {
  if (port.tagged_known === 'list') return state === '' ? 'U' : state === 'U' ? 'T' : '';
  if (state !== 'U') return 'U';
  const before = cellState(port, vlan);
  return before === 'U' ? '' : before;
}

/**
 * The changes behind the edited cells ("port:vlan" -> state). `cannotClear` lists the ports that would only lose a
 * VLAN, which must not be sent: a port keeps its untagged VLAN until it gets another, and a server without
 * `vlan_parts` sends nothing for an empty tagged list and reports it as done.
 */
export function compileVlanEdits(
  ports: MatrixPort[], edits: Map<string, CellState>,
): { assignments: VlanAssignment[]; cannotClear: number[] } {
  const assignments: VlanAssignment[] = [];
  const cannotClear: number[] = [];
  for (const port of ports) {
    let native = port.native_vlan;
    let tagged = [...port.tagged_vlans];
    let edited = false;
    for (const [key, state] of edits) {
      const [index, vlan] = key.split(':').map(Number);
      if (index !== port.port_index) continue;
      edited = true;
      if (state === 'U') native = vlan;
      else if (native === vlan) native = null;
      tagged = tagged.filter((v) => v !== vlan);
      if (state === 'T') tagged.push(vlan);
    }
    if (!edited) continue;
    // Not all of it is known: the list stays out of the request.
    if (port.tagged_known !== 'list') tagged = [...port.tagged_vlans];
    const clearsTagged = tagged.length === 0 && port.tagged_vlans.length > 0;
    if ((native === null && port.native_vlan !== null) || (clearsTagged && !port.vlan_parts)) {
      cannotClear.push(port.port_index);
      continue;
    }
    const same = tagged.length === port.tagged_vlans.length && tagged.every((v) => port.tagged_vlans.includes(v));
    const moved = native !== null && native !== port.native_vlan;
    if (!moved && same) continue;
    assignments.push({
      port_index: port.port_index,
      ...(moved ? { native_vlan: native as number } : {}),
      ...(same ? {} : { tagged_vlans: tagged }),
      changed_fields: [...(moved ? ['native_vlan' as const] : []), ...(same ? [] : ['tagged_vlans' as const])],
    });
  }
  return { assignments, cannotClear };
}

/** The answer to a bulk assignment. `success` only says that at least one port was accepted. */
export interface VlanAssignmentResult {
  failed?: number;
  results?: { port: number; success: boolean; error?: string }[];
}

/** The refused ports, those with the same reason together. */
export function refusedPorts(answer: VlanAssignmentResult): { ports: number[]; reason: string | null }[] {
  const byReason = new Map<string, number[]>();
  for (const r of answer.results ?? []) {
    if (r.success) continue;
    const reason = r.error ?? '';
    byReason.set(reason, [...(byReason.get(reason) ?? []), r.port]);
  }
  return [...byReason].map(([reason, ports]) => ({ ports, reason: reason || null }));
}

/** The refused ports with their reasons as one line of text; empty when there are none. */
export function refusedText(t: TFunction, answer: VlanAssignmentResult): string {
  return refusedPorts(answer)
    .map((r) => `${t('switches:VlansTab.matrix.ports', { count: r.ports.length, ports: r.ports.join(', ') })}: ${r.reason ?? t('switches:SwitchesPage.portDialog.refused')}`)
    .join('; ');
}

/** The ports in a list like "1, 2, 5-8", or the first entry that is no port number and no range of them. */
export function parsePortList(text: string): { ports: number[]; bad?: string } {
  const ports = new Set<number>();
  for (const entry of text.split(',').map((e) => e.trim()).filter(Boolean)) {
    const match = /^(\d{1,3})(?:\s*-\s*(\d{1,3}))?$/.exec(entry);
    const first = Number(match?.[1]);
    const last = Number(match?.[2] ?? match?.[1]);
    if (!match || first < 1 || last < first) return { ports: [], bad: entry };
    for (let port = first; port <= last; port += 1) ports.add(port);
  }
  return { ports: [...ports] };
}
