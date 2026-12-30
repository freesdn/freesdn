// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN

/** Where each adapter answers when no port is typed (the backend's own defaults); 443 for the others. */
const DEFAULT_PORT: Record<string, number> = { omada: 8043, unifi: 8443, proxmox: 8006 };

/** An example address for the form. It was Omada's for every vendor, so an OPNsense owner copied port 8043. */
export function exampleAddress(adapterId: string): string {
  const port = DEFAULT_PORT[adapterId];
  return port ? `https://192.168.1.1:${port}` : 'https://192.168.1.1';
}

/**
 * Host and port as the server stores them, from what was typed in "Host/URL".
 *
 * The server saves the host and the port apart, and takes 443 when no port is
 * sent, while its connection test uses the adapter's own port. An address it
 * cannot split safely (http://, a path, an IPv6 address) is left as typed.
 */
export function controllerAddress(adapterId: string, typed: string): { host: string; port?: number } {
  const text = typed.trim();
  const match = /^(?:https:\/\/)?(\[[^\]]+\]|[^:/\s]+)(?::(\d{1,5}))?\/?$/i.exec(text);
  const fallback = DEFAULT_PORT[adapterId];
  if (!match) return fallback ? { host: text, port: fallback } : { host: text };
  const port = match[2] ? Number(match[2]) : fallback;
  return port ? { host: match[1], port } : { host: match[1] };
}
