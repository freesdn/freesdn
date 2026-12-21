// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN

import { deviceHostValid } from '@/lib/hostUrl';
import { netProblem } from '@/lib/netInput';

/**
 * What the gateway forms accept as the address FreeSDN connects to. Add and edit share it: until 2026-12-08 the edit
 * dialog checked neither, so a host with a space saved and a port of "abc" was sent as no port at all.
 *
 * A host name, an IPv4 address or a bare IPv6 address. IPv6 is accepted since the device clients bracket it in their
 * URLs (backend `app/core/url_host.py`, 41207d39d); the form sends it bare. Brackets and a zone id (`%eth0`) are not
 * accepted: the server would put them into the URL as typed.
 */
export function gatewayHostValid(host: string): boolean {
  return deviceHostValid(host);
}

/** An empty port is allowed where the form falls back to the vendor default; anything else must be 1 to 65535. */
export function gatewayPortValid(port: string): boolean {
  return !netProblem('singlePort', port);
}
