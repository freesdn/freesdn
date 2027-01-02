// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The port dialog's form: what the server reported, and the one request for what the user changed.
 *
 * A value the server did not report is null, shown as "Not reported" and never sent. Rate limiting, storm control
 * and isolation are in no answer at all. MTU, PoE mode, power limit and port security have no write on any switch
 * FreeSDN manages: the dialog shows what is known of them and never sends them.
 */
import type { PortUpdate, SwitchPort } from '@/lib/api';

export interface PortForm {
  name: string;
  enabled: boolean;
  flow_control: boolean | null;
  vlan_mode: string | null;
  native_vlan: number | null;
  /** As typed: parsed when it is saved, so "10,20" can be typed. */
  tagged_vlans: string;
  /**
   * Whether `tagged_vlans` is all the port has: 'list' when it is, 'all' for a port that carries every VLAN tagged,
   * null when the server does not know. A list replaces what the port has, so it is only offered for 'list'.
   */
  tagged_known: 'list' | 'all' | null;
  /** The server writes only the VLAN parts it is sent. One that does not say so fills in the rest: it gets all. */
  vlan_parts: boolean;
  poe_enabled: boolean | null;
  rate_limit_enabled: boolean | null;
  rate_limit_ingress: number;
  rate_limit_egress: number;
  /** Only off can be sent: a switch takes no threshold from FreeSDN. */
  storm_control_enabled: false | null;
  isolation_enabled: boolean | null;
}

/** What the server says about the tagged VLANs of a port, and how it takes a change to them. */
export function vlanFacts(port: SwitchPort): Pick<PortForm, 'tagged_known' | 'vlan_parts'> {
  // Both fields came with the server that writes only what it is sent.
  const parts = port.uncertain !== undefined || port.vlan_config?.tagged_mode !== undefined;
  const tagged = port.vlan_config?.tagged_mode ?? null;
  return { vlan_parts: parts, tagged_known: !parts || tagged === 'none' ? 'list' : tagged };
}

export function portFormFrom(port: SwitchPort): PortForm {
  const vlan = port.vlan_config;
  return {
    name: port.name,
    enabled: port.enabled,
    flow_control: port.flow_control,
    vlan_mode: vlan?.mode ?? null,
    native_vlan: vlan?.native_vlan ?? null,
    tagged_vlans: (vlan?.tagged_vlans ?? []).join(', '),
    ...vlanFacts(port),
    poe_enabled: port.poe_config?.enabled ?? null,
    rate_limit_enabled: null,
    rate_limit_ingress: 0,
    rate_limit_egress: 0,
    storm_control_enabled: null,
    isolation_enabled: null,
  };
}

/** The VLAN ids in a comma-separated list, or the first entry that is not a whole number from 1 to 4094. */
export function parseVlanList(text: string): { vlans: number[]; bad?: string } {
  const entries = text.split(',').map((v) => v.trim()).filter(Boolean);
  const bad = entries.find((v) => !/^\d+$/.test(v) || Number(v) < 1 || Number(v) > 4094);
  return bad === undefined ? { vlans: [...new Set(entries.map(Number))] } : { vlans: [], bad };
}

/** The tagged VLANs the port would get: an access port carries none. */
const taggedOf = (form: PortForm) => (form.vlan_mode === 'access' ? [] : parseVlanList(form.tagged_vlans).vlans);

/** The lowest rate limit a switch takes, in kbps. 0 is no limit in that direction. */
export const MIN_RATE = 64;

/** What stops a save: a tagged entry that is no VLAN, VLANs without a native one, a limit that limits nothing. */
export type PortProblem = { field: 'tagged'; bad: string } | { field: 'native' } | { field: 'rate' };

const vlanDiff = (form: PortForm, was: PortForm) => ({
  native: form.native_vlan !== was.native_vlan,
  tagged: [...taggedOf(form)].sort().join() !== [...taggedOf(was)].sort().join(),
  // A port that carries all VLANs, or VLANs nobody knows, has an empty list too: choosing "access" is a change.
  access: form.vlan_mode === 'access' && was.vlan_mode !== 'access',
});

const vlanChanged = (form: PortForm, was: PortForm) => Object.values(vlanDiff(form, was)).some(Boolean);

const rateChanged = (form: PortForm, was: PortForm) =>
  form.rate_limit_enabled !== null
  && (['rate_limit_enabled', 'rate_limit_ingress', 'rate_limit_egress'] as const).some((f) => form[f] !== was[f]);

export function portProblem(form: PortForm, was: PortForm): PortProblem | null {
  const { bad } = form.vlan_mode === 'access' ? { bad: undefined } : parseVlanList(form.tagged_vlans);
  if (bad !== undefined) return { field: 'tagged', bad };
  // A server that takes the VLANs only together falls back to VLAN 1, so the native one has to be known.
  if (!form.vlan_parts && vlanChanged(form, was) && form.native_vlan === null) return { field: 'native' };
  if (form.rate_limit_enabled && rateChanged(form, was)) {
    const rates = [form.rate_limit_ingress, form.rate_limit_egress];
    if (rates.every((r) => r === 0) || rates.some((r) => r > 0 && r < MIN_RATE)) return { field: 'rate' };
  }
  return null;
}

/** What a save switches off, as labels (keys under SwitchesPage.portDialog): the user is asked before it is sent. */
export function switchedOff(form: PortForm, was: PortForm): string[] {
  const off = (field: 'flow_control' | 'poe_enabled' | 'rate_limit_enabled' | 'storm_control_enabled') =>
    form[field] === false && was[field] !== false;
  return [
    ...(off('poe_enabled') ? ['tabs.poe'] : []),
    ...(off('flow_control') ? ['flowControl'] : []),
    ...(off('rate_limit_enabled') ? ['rateLimiting'] : []),
    ...(off('storm_control_enabled') ? ['stormControl'] : []),
  ];
}

/** The VLANs to send: only what was changed to a server that leaves the rest alone, all of them to one that does not. */
function vlanUpdate(form: PortForm, was: PortForm): NonNullable<PortUpdate['vlan_config']> {
  if (!form.vlan_parts) {
    return {
      mode: form.vlan_mode ?? (taggedOf(form).length ? 'trunk' : 'access'),
      native_vlan: form.native_vlan ?? undefined,
      tagged_vlans: taggedOf(form),
    };
  }
  const diff = vlanDiff(form, was);
  return {
    ...(diff.access ? { mode: 'access' } : {}),
    ...(diff.native && form.native_vlan !== null ? { native_vlan: form.native_vlan } : {}),
    // "access" takes the tagged VLANs off by itself.
    ...(diff.tagged && !diff.access ? { tagged_vlans: taggedOf(form) } : {}),
  };
}

/** What a save sends, and the labels (keys under SwitchesPage.portDialog) of what it changes. */
export interface PortSave {
  update: PortUpdate;
  labels: string[];
}

/**
 * The one request for what differs from `was`, or null when nothing was changed.
 *
 * One request for all of it: the switch takes a port as a whole, so it is written once. Sent one by one, a refusal or a
 * closed page left the port with some of it. `changed_fields` names what the user changed, and the server writes exactly
 * that. `confirm_switch_off` says that switching off is meant; the page asks first (`switchedOff`).
 */
export function portSave(form: PortForm, was: PortForm): PortSave | null {
  const update: PortUpdate = { changed_fields: [] };
  const labels: string[] = [];
  const changed = (field: keyof PortForm) => form[field] !== was[field];
  const put = <F extends PortUpdate['changed_fields'][number]>(field: F, value: PortUpdate[F], label: string) => {
    update[field] = value;
    update.changed_fields.push(field);
    labels.push(label);
  };

  if (changed('name') && form.name.trim()) put('name', form.name.trim(), 'portName');
  if (vlanChanged(form, was)) put('vlan_config', vlanUpdate(form, was), 'tabs.vlan');
  if (form.flow_control !== null && changed('flow_control')) put('flow_control', form.flow_control, 'flowControl');
  if (form.isolation_enabled !== null && changed('isolation_enabled')) {
    put('port_isolation', form.isolation_enabled, 'portIsolation');
  }
  if (rateChanged(form, was)) {
    put('rate_limit', form.rate_limit_enabled
      // 0 is sent too: a way that is left out keeps the limit the port has.
      ? { bandwidth_ctrl_type: 1, ingress_rate: form.rate_limit_ingress, egress_rate: form.rate_limit_egress }
      : { bandwidth_ctrl_type: 0, confirm_switch_off: true }, 'rateLimiting');
  }
  if (form.storm_control_enabled === false && changed('storm_control_enabled')) {
    put('storm_control', {
      broadcast_enabled: false, multicast_enabled: false, unknown_unicast_enabled: false, confirm_switch_off: true,
    }, 'stormControl');
  }
  if (form.poe_enabled !== null && changed('poe_enabled')) put('poe_config', { enabled: form.poe_enabled }, 'poeEnabled');
  if (changed('enabled')) put('enabled', form.enabled, 'portEnabled');
  return labels.length ? { update, labels } : null;
}
