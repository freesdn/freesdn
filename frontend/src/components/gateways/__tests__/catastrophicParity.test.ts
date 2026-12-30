// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The backend refuses a destructive staged change (409) unless the apply carries `confirmed`, and the UI sends that
 * only for the features `isCatastrophic` knows. A feature missing here had an Apply that could never work: a Proxmox
 * backup restore or prune, and an Omada firmware upgrade. Both backend lists are read from their source: the vendor
 * pre-flights and the apply endpoint's admin-only prefixes. A feature counts whether or not a page stages it: the
 * API and the Fabric stage changes too.
 */
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import type { PendingChangeResponse } from '@/lib/api';
import { checkedOnTheRouter } from '@/lib/api/pendingChanges';
import { isCatastrophic } from '../PendingChangesDrawer';

const services = resolve(process.cwd(), '../backend/app/services');
const applyEndpoint = resolve(process.cwd(), '../backend/app/api/v1/endpoints/adapter_omada_vpn.py');
// A checkout of frontend/ alone has no backend to compare with; the monorepo and the public repository both do.
const noBackendTree = !existsSync(services) || !existsSync(applyEndpoint);

const read = (path: string) => readFileSync(path, 'utf8').replace(/\r\n/g, '\n');
const withoutComments = (src: string) => src.replace(/#.*$/gm, '');
const names = (block: string) => [...withoutComments(block).matchAll(/"([a-z0-9_.]+)"/g)].map((m) => m[1]);

/** Features a vendor pre-flight refuses without `confirmed`, whatever their operation. */
function preflightFeatures(src: string): string[] {
  const set = src.match(/^_CATASTROPHIC_FEATURES[^=]*= frozenset\(\n([\s\S]*?)^\)/m)?.[1] ?? '';
  const risks = [...withoutComments(src).matchAll(/"([a-z0-9_.]+)":\s*Risk\.CATASTROPHIC/g)].map((m) => m[1]);
  return [...names(set), ...risks];
}

const missing = (features: string[]) =>
  // "create": the delete rule must not hide a gap (a firmware upgrade and a backup delete are staged as "create").
  features.filter((feature) => !isCatastrophic({ feature, operation: 'create' } as PendingChangeResponse));

it('a change the server marks as needing the confirmation is asked about, whatever its feature', () => {
  const change = { feature: 'vendor.new.feature', operation: 'create' } as PendingChangeResponse;
  expect(isCatastrophic(change)).toBe(false);
  expect(isCatastrophic({ ...change, requires_confirmation: true })).toBe(true);
  // Its "no" counts too: the page's own list is only for an older server, which sends nothing.
  const listed = { ...change, feature: 'proxmox.backup.restore' };
  expect(isCatastrophic(listed)).toBe(true);
  expect(isCatastrophic({ ...listed, requires_confirmation: false })).toBe(false);
});

const reach = resolve(services, 'adapter_mikrotik_reach.py');
const reachSource = existsSync(reach) ? read(reach) : '';
// Before E1571 is in the backend of this tree there is nothing to compare with.
it.skipIf(!reachSource.includes('def asked_with_its_reason('))('looks at the router first for the deletes the server judges there, and still counts them as deletes', () => {
  const table = reachSource.match(/^_DELETES[^=]*= \{\n([\s\S]*?)^\}/m)?.[1] ?? '';
  const features = [...table.matchAll(/^\s+(_[A-Z_]+):/gm)].map((m) => reachSource.match(new RegExp(`^${m[1]} = "([a-z_.]+)"`, 'm'))?.[1] ?? m[1]);
  expect(features.length).toBeGreaterThan(3);
  const change = (feature: string, operation: string) => ({ feature, operation }) as PendingChangeResponse;
  expect(features.filter((f) => !checkedOnTheRouter(change(f, 'delete')))).toEqual([]);
  expect(features.filter((f) => !isCatastrophic(change(f, 'delete')) || checkedOnTheRouter(change(f, 'update')))).toEqual([]);
  // Nothing the server does not judge: its question would come without a reason.
  const known = [...new Set([...reachSource.matchAll(/"(mikrotik\.[a-z0-9_.]+)"/g)].map((m) => m[1]))];
  expect(known.filter((f) => checkedOnTheRouter(change(f, 'delete'))).sort()).toEqual([...features].sort());
});

it('a new TrueNAS pool is asked about, a scrub of one is not', () => {
  const asks = (feature: string) => isCatastrophic({ feature, operation: 'create' } as PendingChangeResponse);
  expect(['storage.pool', 'truenas.storage.pool', 'storage.pool.scrub', 'storage.scrub'].map(asks)).toEqual([true, true, false, false]);
});

describe.skipIf(noBackendTree)('the typed confirmation covers what the backend calls catastrophic', () => {
  const files = noBackendTree ? [] : readdirSync(services).filter((f) => /^adapter_.*_preflight\.py$/.test(f)).sort();

  it('finds the vendor pre-flights', () => {
    expect(files).toEqual(expect.arrayContaining([
      'adapter_mikrotik_preflight.py', 'adapter_omada_preflight.py', 'adapter_opnsense_preflight.py',
      'adapter_pfsense_preflight.py', 'adapter_proxmox_preflight.py', 'adapter_unifi_preflight.py',
    ]));
  });

  it.each(files)('%s', (file) => {
    const features = preflightFeatures(read(resolve(services, file)));
    expect(features.length, `no catastrophic features read from ${file}: has its list changed shape?`).toBeGreaterThan(2);
    expect(missing(features)).toEqual([]);
  });

  it('stopping or restarting a cluster-critical Proxmox service, which only the applier refuses', () => {
    const src = read(resolve(services, 'adapter_proxmox_node.py'));
    const set = (name: string) => {
      const block = src.match(new RegExp(`^${name}[^=]*= frozenset\\(([\\s\\S]*?)\\)\\n`, 'm'))?.[1] ?? '';
      return [...withoutComments(block).matchAll(/"([a-z-]+)"/g)].map((m) => m[1]);
    };
    const allowed = set('_ALLOWED_SERVICES');
    const critical = set('_CLUSTER_CRITICAL_SERVICES');
    const actions = set('_ALLOWED_SERVICE_ACTIONS');
    const disruptive = set('_DISRUPTIVE_SERVICE_ACTIONS');
    expect(allowed.length).toBeGreaterThan(5);
    expect(actions).toEqual(expect.arrayContaining(['start', 'stop', 'restart', 'reload']));
    expect(critical).toContain('corosync');
    expect(disruptive).toContain('restart');
    const asks = (target_id: string, action: string) =>
      isCatastrophic({ feature: 'proxmox.node.service_action', operation: 'create', target_id, payload: { action } } as unknown as PendingChangeResponse);
    for (const service of allowed) {
      for (const action of actions) {
        expect(asks(service, action), `${action} ${service}`).toBe(critical.includes(service) && disruptive.includes(action));
      }
    }
  });

  it('the admin-only prefixes of the apply endpoint', () => {
    const block = read(applyEndpoint).match(/^_CATASTROPHIC_FEATURE_PREFIXES = \(\n([\s\S]*?)^\)/m)?.[1] ?? '';
    const features = names(block);
    expect(features.length).toBeGreaterThan(30);
    expect(missing(features)).toEqual([]);
  });
});
