// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What "Distribute to limbs" (POST /firewall/reconciliation/{site}/distribute) did. A push to several limb
 * devices is not one transaction: limbs that took the VLANs keep them when a later one refuses. The reply counts
 * the writes (distributed, skipped, failed), gives the reasons (errors), and with partial_failure names in
 * failed_devices the limbs a retry can target with device_ids.
 *
 * A write whose answer was lost is unresolved, not failed: the limb may have the VLAN. The backend counts it under
 * `failed` and leaves its limb out of `failed_devices` (no retry until someone checks the limb and discards its
 * pending change), so an unresolved write is a failed detail whose limb is not in `failed_devices` (row 47).
 *
 * The counts are of writes, one per limb and VLAN, not of limbs. The first refused write stops the rest, which are
 * counted under `skipped`. Why a limb refused is only in the `details`; `errors` says at most that one did.
 *
 * The reply is also a 200 when nothing could be sent at all ("No limb devices assigned"): no write is counted and
 * only `errors` says so.
 */
export interface LimbDistributionOutcome {
  /** `nothingSent`: the run stopped before any write, for the reason in `errors`. */
  kind: 'complete' | 'partial' | 'failed' | 'nothingSent';
  distributed: number;
  /** Writes that did not land, refused or never sent: the limb does not have the VLAN from this run. */
  failed: number;
  /** Writes whose answer was lost: the limb may have the VLAN. */
  unresolved: number;
  errors: string[];
  /** Limb device ids to retry; null when the reply does not name them. */
  failedDevices: string[] | null;
}

type Dict = Record<string, unknown>;

const count = (value: unknown): number => (typeof value === 'number' && Number.isFinite(value) ? value : 0);

/** The most refusal reasons named: a limb that does not answer refuses every VLAN. */
const MAX_REASONS = 3;
/** Written on a write that was not sent because of another one: that one has the reason. */
const BECAUSE_OF_ANOTHER = /^not applied: (.* failed first$|the outcome on |the preflight of another )/;

/** Why writes were refused, each reason once, without those `errors` already gives. */
function refusals(details: Dict[], errors: string[]): string[] {
  const reasons = details
    .filter((d) => d.action === 'failed' || d.action === 'not_applied')
    .map((d) => (typeof d.error === 'string' ? d.error.trim() : ''))
    .filter((r) => r && !/^outcome unknown\b/i.test(r) && !BECAUSE_OF_ANOTHER.test(r) && !errors.some((e) => e.includes(r)));
  const once = [...new Set(reasons)];
  return once.length > MAX_REASONS ? [...once.slice(0, MAX_REASONS), '…'] : once;
}

export function readLimbDistribution(value: unknown): LimbDistributionOutcome {
  const raw = (typeof value === 'object' && value !== null ? value : {}) as Dict;
  const body = (typeof raw.data === 'object' && raw.data !== null && !('distributed' in raw) ? raw.data : raw) as Dict;
  const distributed = count(body.distributed);
  const failedWrites = count(body.failed);
  const listed = Array.isArray(body.errors) ? body.errors.filter((e): e is string => typeof e === 'string' && !!e.trim()) : [];
  const failedDevices = Array.isArray(body.failed_devices)
    ? body.failed_devices.filter((d): d is string => typeof d === 'string' && !!d)
    : null;
  // Only a reply that names its retryable limbs can tell an unresolved write from a failed one. The backend
  // leaves a whole limb out of failed_devices once any of its writes is unresolved, so a refused write on that
  // limb is not in the list either: each write's own error says which it was ("outcome unknown: ..."). The
  // device rule is only for a write that carries no error text.
  const details = (Array.isArray(body.details) ? body.details : []).filter((d): d is Dict => typeof d === 'object' && d !== null);
  const errors = [...listed, ...refusals(details, listed)];
  const unresolved = failedDevices === null
    ? 0
    : details
      .filter((d) => d.action === 'failed')
      .filter((d) => typeof d.error === 'string' && d.error.trim()
        ? /^outcome unknown\b/i.test(d.error.trim())
        : typeof d.device_id === 'string' && !failedDevices.includes(d.device_id)).length;
  const incomplete = failedWrites > 0 || body.partial_failure === true || (failedDevices?.length ?? 0) > 0;
  const failed = Math.max(0, failedWrites - unresolved) + (incomplete ? count(body.skipped) : 0);
  if (!incomplete) {
    const kind = errors.length === 0 ? 'complete' : distributed > 0 ? 'partial' : 'nothingSent';
    return { kind, distributed, failed, unresolved, errors, failedDevices };
  }
  return {
    // "None took" only when no write landed and none may have.
    kind: distributed > 0 || unresolved > 0 ? 'partial' : 'failed',
    distributed,
    failed,
    unresolved,
    errors,
    failedDevices: failedDevices && failedDevices.length > 0 ? failedDevices : null,
  };
}

/** What "Import from brain" (POST /firewall/reconciliation/{site}/import) did. It also answers 200 with only `errors`
 *  when the brain could not be read or the site has none. Since E528 `errors` also names what was left alone (a tag the
 *  brain has twice, a VLAN whose address was not read), beside VLANs it did read: that import is incomplete, not failed. */
export interface BrainImportOutcome {
  kind: 'complete' | 'partial' | 'failed';
  created: number;
  updated: number;
  unchanged: number;
  errors: string[];
  /** VLANs of the site that the brain does not have, by number and name. A distribution sends them all the same. */
  notOnBrain: string[];
}

export function readBrainImport(value: unknown): BrainImportOutcome {
  const raw = (typeof value === 'object' && value !== null ? value : {}) as Dict;
  const body = (typeof raw.data === 'object' && raw.data !== null ? raw.data : raw) as Dict;
  const created = count(body.created);
  const updated = count(body.updated);
  const errors = Array.isArray(body.errors) ? body.errors.filter((e): e is string => typeof e === 'string' && !!e.trim()) : [];
  const unchanged = count(body.unchanged);
  const kind = errors.length === 0 ? 'complete' : created + updated + unchanged > 0 ? 'partial' : 'failed';
  const notOnBrain = (Array.isArray(body.orphaned) ? (body.orphaned as Dict[]) : [])
    .filter((v) => typeof v?.vlan_id === 'number')
    .map((v) => (v.name && v.name !== `VLAN ${v.vlan_id}` ? `${v.vlan_id} (${v.name})` : `${v.vlan_id}`));
  return { kind, created, updated, unchanged, errors, notOnBrain };
}
