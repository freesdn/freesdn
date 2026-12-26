// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { hostUrl } from '@/lib/hostUrl';

export type GuestConsoleResult = 'opened' | 'blocked' | 'no-address';

/** The port of Proxmox's own web pages. */
const PROXMOX_PORT = 8006;

/**
 * The address of Proxmox's own console page for a guest, or null when the server's address is not known. It sits on the
 * same port as the rest of its web pages and asks for the person's own sign-in there, so no ticket is in the address.
 */
export function guestConsoleUrl(
  server: { host?: string | null; port?: number | string | null } | null | undefined,
  guest: { node: string; vm_type: string; vmid: number },
): string | null {
  const base = hostUrl('https', server?.host, server?.port || PROXMOX_PORT);
  if (!base) return null;
  const query = new URLSearchParams({
    console: guest.vm_type === 'lxc' ? 'lxc' : 'kvm', novnc: '1', vmid: String(guest.vmid), node: guest.node, resize: 'off',
  });
  return `${base}/?${query}`;
}

/**
 * Opens a guest's console in Proxmox, in a new window. Call it straight from the click, or the browser blocks it.
 *
 * Until 27.01.0-beta.7 the page asked for a VNC ticket and opened `vnc_auto.html` on the port of the answer. That is
 * the raw VNC port, which serves no web page: the window stayed empty while the page said "Console opened", and the
 * ticket stood in its address. The window's opener link is cut, and the app sends no referrer (index.html).
 */
export function openGuestConsole(
  server: Parameters<typeof guestConsoleUrl>[0],
  guest: Parameters<typeof guestConsoleUrl>[1],
): GuestConsoleResult {
  const url = guestConsoleUrl(server, guest);
  if (!url) return 'no-address';
  const child = window.open('about:blank', '_blank');
  if (!child) return 'blocked';
  child.opener = null;
  child.location.replace(url);
  return 'opened';
}
