// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The id a gateway's firewall rule is addressed by in a write (delete,
 * toggle, update) through `/firewall/gateways/{id}/firewall-rules/{rule}`.
 *
 * pfSense (REST API v2): the rule's `tracker`. The v2 `id` is the rule's
 * position in the list, which shifts whenever another rule is added, moved or
 * removed, so it is never used: a rule without a tracker gets no id (and no
 * delete button) rather than a position that may name another rule. pfSense
 * makes a tracker from the clock in seconds, so rules made in one second share
 * it (EasyRule): the backend gives those rows a `rule_ref` (`pfref.` plus the
 * tracker and the fields that tell them apart), which is sent instead.
 *
 * OPNsense 26.x lists its automatic rules (default deny, IPv6 ICMP ...) and its
 * old rules page's among the others. Its API cannot change them: the backend
 * marks each row `automatic` / `editable` (19c76e563) and refuses a write to one
 * with a 409, so such a row gets no id.
 *
 * Other vendors: their native id (`uuid` for OPNsense, `id` / `.id`
 * elsewhere), as before.
 */

/* eslint-disable @typescript-eslint/no-explicit-any */
export function gatewayRuleVendorId(vendor: string | null | undefined, rule: any): string | null {
  if (!rule || typeof rule !== 'object') return null;
  if (vendor === 'pfsense') {
    if (typeof rule.rule_ref === 'string' && /^pfref\.[A-Za-z0-9_-]+$/.test(rule.rule_ref)) {
      return rule.rule_ref;
    }
    const tracker = rule.tracker;
    if (typeof tracker === 'number' && Number.isSafeInteger(tracker) && tracker >= 0) {
      return String(tracker);
    }
    if (typeof tracker === 'string' && /^\d+$/.test(tracker.trim())) return tracker.trim();
    return null;
  }
  if (vendor === 'opnsense' && isReadOnlyGatewayRow(rule)) return null;
  // RouterOS names a row `.id` (the backend takes it since D5 part 2); without it a MikroTik row had no id.
  const vid = rule.uuid || rule.id || rule.tracking_id || rule['.id'];
  return vid === undefined || vid === null || vid === '' ? null : String(vid);
}

/**
 * OPNsense 26.7 lists its automatic NAT rows too (the anti-lockout port
 * forwards `lockout_0`..`lockout_2`, the automatic source NAT rules): the API
 * cannot change them, so the NAT tab offers no edit or delete. Port forward
 * rows carry the device's row as `raw`.
 */
export function isAutomaticGatewayRow(row: any): boolean {
  return row?.automatic === true || row?.is_automatic === true || row?.raw?.is_automatic === true;
}

/** A row OPNsense's API cannot change: automatic, or `editable: false` (an old rules page or config.xml rule). */
export function isReadOnlyGatewayRow(row: any): boolean {
  return isAutomaticGatewayRow(row) || row?.editable === false;
}
