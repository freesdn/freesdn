// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN

type Port = number | string | null | undefined;

/**
 * A bare IPv6 address as a device host: no brackets and no zone id (`fe80::1%eth0`). The backend brackets it in its
 * URLs (`app/core/url_host.py`); a zone id stays refused because the HTTP libraries disagree on how to encode it.
 */
export function isBareIpv6(host: string): boolean {
  const h = host.trim();
  if (!h.includes(':') || !/^[0-9a-f:.]+$/i.test(h)) return false;
  try {
    // The URL parser knows every IPv6 spelling (`::`, embedded IPv4, zero compression).
    new URL(`http://[${h}]/`);
    return true;
  } catch {
    return false;
  }
}

const IPV4 = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?!$)|$)){4}$/;

/**
 * What a device form accepts as the host FreeSDN connects to: a host name, an IPv4 address or a bare IPv6 address.
 *
 * Not a URL (`https://pve.example.test`), not a host with its port (`pve.example.test:8006`) and not a host with a
 * space: the backend stores the host as typed and puts it into `scheme://host:port`, so any of those fails only at the
 * first connection, with an error that does not say why. Brackets and a zone id stay refused (see isBareIpv6).
 */
export function deviceHostValid(host: string): boolean {
  const h = host.trim();
  // Only digits and dots is an address, and no name: 10.10.40.300 is neither.
  if (/^[\d.]+$/.test(h)) return IPV4.test(h);
  if (/^[a-zA-Z0-9._-]+$/.test(h)) return true;
  return isBareIpv6(h);
}

/**
 * A host and port as one address: `198.51.100.30:443`, `[2001:db8::5]:443`, or the host alone when no port is known.
 *
 * A bare IPv6 address with a port must be bracketed; written as is (`2001:db8::5:443`) nobody can tell where the
 * address ends. A missing port is left out rather than written as ":null" or ":undefined".
 */
export function hostPort(host: string | null | undefined, port?: Port): string {
  const h = host?.trim() ?? '';
  if (!h) return '';
  if (port === null || port === undefined || port === '') return h;
  const bracketed = !h.startsWith('[') && (h.match(/:/g)?.length ?? 0) > 1 ? `[${h}]` : h;
  return `${bracketed}:${port}`;
}

/**
 * The address of a device's own web UI, from the host and port the inventory holds.
 *
 * A bare IPv6 address must be bracketed in a URL (`https://[2001:db8::5]:8443`); written as is, the browser reads its
 * last group as the port. A missing port is left out (the scheme's default) rather than written as ":null".
 */
export function hostUrl(scheme: 'http' | 'https', host: string | null | undefined, port?: Port): string | null {
  const h = host?.trim();
  if (!h) return null;
  const bracketed = !h.startsWith('[') && (h.match(/:/g)?.length ?? 0) > 1 ? `[${h}]` : h;
  const p = port === null || port === undefined || port === '' ? '' : `:${port}`;
  return `${scheme}://${bracketed}${p}`;
}
