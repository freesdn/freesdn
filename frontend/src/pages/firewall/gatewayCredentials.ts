// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Which credentials each gateway vendor takes, and the request fields each
 * set produces. Shared by the Add Gateway wizard and the Firewall page's
 * add/edit dialogs so the rules live in one place and match the backend
 * (`app/modules/firewall/gateway_credentials.py`):
 *
 * - OPNsense: an API key and its secret.
 * - pfSense (REST API package v2): an API key ALONE (v2 keys have no secret,
 *   sent as `X-API-Key`), or a local pfSense user's username and password
 *   (HTTP Basic). The backend refuses a secret, or both sets at once.
 * - MikroTik, OpenWrt: a username and password.
 */

export type GatewayAuthMode = 'api_key_secret' | 'api_key' | 'basic';

export interface GatewayCredentialFields {
  apiKey: string;
  apiSecret: string;
  username: string;
  password: string;
}

export interface GatewayCredentialPayload {
  api_key?: string;
  api_secret?: string;
  username?: string;
  password?: string;
}

/** The credential sets a vendor accepts; the first is the default. */
export function gatewayAuthModes(vendor: string | null | undefined): GatewayAuthMode[] {
  switch (vendor) {
    case 'opnsense':
      return ['api_key_secret'];
    case 'pfsense':
      return ['api_key', 'basic'];
    case 'mikrotik':
    case 'openwrt':
      return ['basic'];
    default:
      return [];
  }
}

export function defaultGatewayAuthMode(vendor: string | null | undefined): GatewayAuthMode | null {
  return gatewayAuthModes(vendor)[0] ?? null;
}

/** True when every field the mode needs is filled in. */
export function gatewayCredentialsComplete(
  mode: GatewayAuthMode | null,
  fields: GatewayCredentialFields,
): boolean {
  switch (mode) {
    case 'api_key_secret':
      return Boolean(fields.apiKey.trim() && fields.apiSecret.trim());
    case 'api_key':
      return Boolean(fields.apiKey.trim());
    case 'basic':
      return Boolean(fields.username.trim() && fields.password);
    default:
      return false;
  }
}

/**
 * The request fields for the mode: only that set's fields, and only the ones
 * filled in (an empty field on the edit dialog means "keep the stored one").
 * Fields typed for another mode or vendor are never sent.
 */
export function gatewayCredentialPayload(
  mode: GatewayAuthMode | null,
  fields: GatewayCredentialFields,
): GatewayCredentialPayload {
  const out: GatewayCredentialPayload = {};
  if (mode === 'api_key_secret' || mode === 'api_key') {
    if (fields.apiKey) out.api_key = fields.apiKey;
    if (mode === 'api_key_secret' && fields.apiSecret) out.api_secret = fields.apiSecret;
  } else if (mode === 'basic') {
    if (fields.username) out.username = fields.username;
    if (fields.password) out.password = fields.password;
  }
  return out;
}

/**
 * S4 for gateways (backend `held_to_their_address`): a stored secret is never sent to a new address, so a save that
 * changes the host or port needs the secret of the chosen set again (the backend answers 409 without it). The
 * field that carries it for each set: the OPNsense API secret, the pfSense API key (it is the secret), or the
 * password of a username + password set.
 */
export function gatewayMoveSecretField(mode: GatewayAuthMode | null): keyof GatewayCredentialFields | null {
  switch (mode) {
    case 'api_key_secret':
      return 'apiSecret';
    case 'api_key':
      return 'apiKey';
    case 'basic':
      return 'password';
    default:
      return null;
  }
}

const bareHost = (h: string) => h.trim().replace(/\.$/, '').toLowerCase();

/** Whether the edit sends the gateway's requests to another address (backend `_gateway_moves`). An emptied port keeps the stored one. */
export function gatewayMoves(stored: { host: string; port: number }, host: string, port: string): boolean {
  return bareHost(host) !== bareHost(stored.host) || (port.trim() !== '' && Number(port) !== stored.port);
}
