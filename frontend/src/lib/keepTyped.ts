// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A form that was filled from a reading gets a newer reading, for example because the server was away and is back.
 * The fields somebody has changed stay as they are, the others follow. Following with none went over what was being
 * typed; staying with all would send the old value of a field that a colleague has changed meanwhile.
 *
 * `filled`: what the last reading put into the form, or null when it is filled for the first time.
 */
export function keepTyped<T extends object>(form: T, filled: T | null, read: T): T {
  if (!filled) return read;
  const next = { ...read };
  for (const key of Object.keys(read) as (keyof T)[]) if (!same(form[key], filled[key])) next[key] = form[key];
  return next;
}

/** A form gives lists back as copies. */
const same = (a: unknown, b: unknown) =>
  a === b || (typeof a === 'object' && typeof b === 'object' && !!a && !!b && JSON.stringify(a) === JSON.stringify(b));

/**
 * The same for a list that is saved as a whole and whose entries keep their id. An entry nobody has touched follows the
 * reading: staying with the whole list took back what a colleague had changed in another entry.
 */
export function keepTypedEntries<T extends { id: number | string }>(form: T[], filled: T[] | null, read: T[]): T[] {
  return read.map((entry) => {
    const was = filled?.find(({ id }) => id === entry.id);
    const now = form.find(({ id }) => id === entry.id);
    return was && now ? keepTyped(now, was, entry) : entry;
  });
}
