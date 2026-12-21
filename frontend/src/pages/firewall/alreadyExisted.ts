// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A gateway create that met what the device already had (a MikroTik address list with the same entries, a VLAN that
 * was there) succeeds with `data.already_existed` and changes nothing (0481ce8e0). The page says so instead of
 * "created". Reads the axios response of a `GatewayWriteResponse`, or the write response itself.
 */
export function alreadyExisted(res: unknown): boolean {
  const body = (res as { data?: unknown } | null | undefined)?.data;
  const inner = (body as { data?: { already_existed?: unknown } } | undefined)?.data;
  const own = body as { already_existed?: unknown } | undefined;
  return inner?.already_existed === true || own?.already_existed === true;
}
