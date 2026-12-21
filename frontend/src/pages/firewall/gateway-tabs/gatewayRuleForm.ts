// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The firewall rule dialog's form, read from a rule row and turned back into an edit.
 *
 * Rows come in each vendor's own words: OPNsense (`source_net`, `destination_net`, `interface_name`, `sequence`,
 * `enabled: '1'`), pfSense REST API v2 (`type`, `source`, `destination`, `interface: string[]`, `descr`,
 * `disabled`), MikroTik (`accept` / `drop`, `src-address`, `dst-port`, `comment`, `disabled: 'true'`). The dialog
 * shows them in the request's words (`GatewayRulePushRequest`).
 *
 * An edit sends only what changed (the rule PUT takes every field as optional since 62ce1d02 and writes only the
 * fields it names). An emptied address or port goes as `null`, which clears that match ("any"), or is refused with
 * the reason where a vendor cannot carry the clear; an emptied description or interface goes as `''`.
 */
/* eslint-disable @typescript-eslint/no-explicit-any */
import type { GatewayRulePushRequest, GatewayRuleUpdateRequest } from '@/lib/api';

export const RULE_ACTIONS = ['allow', 'block', 'reject'] as const;
export const RULE_PROTOCOLS = ['any', 'tcp', 'udp', 'tcp/udp', 'icmp'] as const;

/** The editable text and switch fields, in the request's words. */
export type RuleForm = Required<Pick<GatewayRulePushRequest,
  'action' | 'protocol' | 'enabled' | 'log'>> & {
  source_address: string;
  source_port: string;
  dest_address: string;
  dest_port: string;
  interface: string;
  description: string;
};

export const emptyRuleForm: RuleForm = {
  action: 'allow',
  protocol: 'any',
  source_address: '',
  source_port: '',
  dest_address: '',
  dest_port: '',
  description: '',
  enabled: true,
  log: false,
  interface: '',
};

const ACTION_WORDS: Record<string, string> = { pass: 'allow', accept: 'allow', allow: 'allow', block: 'block', drop: 'block', deny: 'block', reject: 'reject' };

const text = (...values: unknown[]): string => {
  for (const v of values) {
    if (Array.isArray(v)) return v.map(String).join(',');
    if (typeof v === 'string' || typeof v === 'number') return String(v).trim();
  }
  return '';
};

/** `any` is the empty field (the placeholder says "any"), so an untouched "any" is not an edit. */
const address = (...values: unknown[]): string => {
  const v = text(...values);
  return v.toLowerCase() === 'any' ? '' : v;
};

const truthy = (v: unknown) => v === true || v === 1 || v === '1' || v === 'true' || v === 'yes';

export function ruleToForm(rule: any): { form: RuleForm; sequence: string } {
  const r = rule && typeof rule === 'object' ? rule : {};
  const rawAction = text(r.action, r.type).toLowerCase();
  const disabled = truthy(r.disabled) || r.enabled === false || r.enabled === '0' || r.enabled === 0;
  return {
    form: {
      action: ACTION_WORDS[rawAction] ?? (rawAction || 'allow'),
      protocol: text(r.protocol).toLowerCase() || 'any',
      source_address: address(r.source_net, r.source, r['src-address']),
      source_port: text(r.source_port, r['src-port']),
      dest_address: address(r.destination_net, r.destination, r['dst-address']),
      dest_port: text(r.destination_port, r['dst-port']),
      interface: text(r.interface_name, r.interface),
      description: text(r.description, r.descr, r.comment),
      enabled: !disabled,
      log: truthy(r.log),
    },
    sequence: text(r.sequence),
  };
}

/**
 * The PUT body for an edit, or `null` when nothing changed. `sequence` is compared and sent only when
 * `positioned` (OPNsense); other vendors refuse it.
 */
export function ruleEdits(
  before: { form: RuleForm; sequence: string },
  form: RuleForm,
  sequence: string,
  positioned: boolean,
): GatewayRuleUpdateRequest | null {
  const body: Record<string, unknown> = {};
  (Object.keys(form) as (keyof RuleForm)[]).forEach((k) => {
    const now = typeof form[k] === 'string' ? (form[k] as string).trim() : form[k];
    if (now === before.form[k]) return;
    body[k] = now === '' && CLEARED_BY_NULL.has(k) ? null : now;
  });
  if (positioned && sequence.trim() !== before.sequence && sequence.trim() !== '') body.sequence = Number(sequence);
  return Object.keys(body).length === 0 ? null : (body as GatewayRuleUpdateRequest);
}

/** The matches a null clears (back to "any"); the backend reads a null anywhere else as "no change". */
const CLEARED_BY_NULL = new Set<keyof RuleForm>(['source_address', 'source_port', 'dest_address', 'dest_port']);
