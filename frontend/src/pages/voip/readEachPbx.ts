// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Reads one list from every PBX and keeps what answered. One PBX that did not answer used to fail the whole read, so
 * the overview hid every other PBX's queues and trunks behind one error. Fails only when no PBX answered.
 */
export async function readEachPbx<T>(
  pbxIds: string[],
  read: (id: string) => Promise<{ data: unknown }>,
): Promise<{ items: T[]; failed: string[] }> {
  const results = await Promise.allSettled(pbxIds.map(read));
  const failed = pbxIds.filter((_, i) => results[i].status === 'rejected');
  if (failed.length > 0 && failed.length === pbxIds.length) throw (results[0] as PromiseRejectedResult).reason;
  const items = results.flatMap((r) => {
    if (r.status !== 'fulfilled') return [];
    const data = r.value.data as { items?: T[] } | T[] | undefined;
    return (Array.isArray(data) ? data : data?.items ?? []) as T[];
  });
  return { items, failed };
}
