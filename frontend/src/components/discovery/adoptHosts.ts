// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { discoveryApi } from '@/lib/api/discovery';
import type { AdoptDeviceRequest, BulkAdoptResponse } from '@/lib/api';
import { getApiErrorMessage } from '@/lib/api/errors';

/** What the server takes in one request (discovery.py, BulkAdoptRequest). It refuses all of a longer one. */
const AT_ONCE = 100;

/**
 * Adopts any number of hosts, and answers as the server does for one request. The hosts of a refused request count
 * as failed, with its reason; when every request was refused, that is the error.
 */
export async function adoptHosts(hosts: AdoptDeviceRequest[]): Promise<BulkAdoptResponse> {
  const answer: BulkAdoptResponse = { total: hosts.length, succeeded: 0, failed: 0, results: [] };
  let anyAnswered = false;
  let refusal: unknown;
  for (let i = 0; i < hosts.length; i += AT_ONCE) {
    const part = hosts.slice(i, i + AT_ONCE);
    try {
      const { data } = await discoveryApi.bulkAdoptDevices(part);
      anyAnswered = true;
      answer.succeeded += data.succeeded;
      answer.failed += data.failed;
      answer.results.push(...(data.results ?? []));
    } catch (err) {
      refusal ??= err;
      answer.failed += part.length;
      answer.results.push(...part.map(({ ip_address }) => ({ ip_address, status: 'failed', error: getApiErrorMessage(err) })));
    }
  }
  if (!anyAnswered) throw refusal;
  return answer;
}
