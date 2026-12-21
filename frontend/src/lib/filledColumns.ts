// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN

/**
 * Drop the optional columns no row fills. Gateways send different fields for the same table (OpenWrt routes carry a
 * metric, OPNsense routes an MTU and protocol, pfSense neither), so a column for every vendor's field showed a
 * column of "-" on the others. `fills` names each optional column's value; a column not named there always shows.
 * While there are no rows every column stays, so the header does not change shape when the rows arrive empty.
 */
export function filledColumns<C extends { id: string }, R>(
  rows: readonly R[],
  columns: readonly C[],
  fills: Record<string, (row: R) => unknown>,
): C[] {
  if (rows.length === 0) return [...columns];
  return columns.filter((col) => {
    const pick = fills[col.id];
    if (!pick) return true;
    return rows.some((row) => {
      const v = pick(row);
      return v !== null && v !== undefined && !(typeof v === 'string' && v.trim() === '');
    });
  });
}
