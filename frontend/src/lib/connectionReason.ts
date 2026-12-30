// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The reason of a failed connection, in the language of the page and with the names the vendor's form uses.
 *
 * The server answers with a few fixed English sentences and nothing of the device's own text
 * (core/controller_diagnostics.py, core/tls_errors.py, core/login_backoff.py, firewall/gateway_service.py,
 * setup/service.py). A sentence that is not one of them is shown as it came.
 */
import type { TFunction } from 'i18next';

const AUTH = 'auth';

/** Server sentence -> key under common:ConnectionReason. */
export const SENTENCES: Record<string, string> = {
  'Authentication failed. Verify your username and password are correct and the account has admin privileges.': AUTH,
  'Authentication failed - check credentials': AUTH,
  'Authentication failed': AUTH,
  'Authentication failed with the cloud API. Verify your Client ID, Client Secret, and Omada Controller ID are correct.': 'authCloud',
  'Proxmox authentication failed. If using API Token, verify the Token ID (user@realm!token-name) and Token Secret. If using username/password, check credentials and realm (pam/pve).': 'authProxmox',
  'Proxmox access denied. The user or API token lacks the required privileges. Ensure PVEAuditor or higher role is assigned.': 'deniedProxmox',
  'Proxmox API request failed.': 'proxmox',
  'Cannot reach the controller. Verify the host address, port, network access and the trusted TLS certificate configuration.': 'unreachable',
  'Connection failed - check host and port': 'unreachable',
  'Cannot reach the cloud endpoint. Check the cloud region and ensure outbound HTTPS (port 443) is not blocked.': 'unreachableCloud',
  'Connection timed out. The controller may be overloaded or unreachable.': 'timeout',
  'Connection timed out - device may be unreachable': 'timeout',
  'Connection failed': 'failed',
  'Connection test failed': 'failed',
  'Connection failed: check credentials and network.': 'failed',
  'Connection test failed. See the server logs for details': 'failedLog',
  'An unexpected error occurred': 'unexpected',
  'An unexpected error occurred. Check server logs for details.': 'unexpected',
  'Target host is not permitted (blocked loopback/link-local/metadata address)': 'blockedAddress',
  'Connection failed — target host is not permitted': 'blockedAddress',
  "Connection failed: the host's name has no address.": 'noAddress',
  'Controller operation failed. Check connectivity, credentials and configuration.': 'operation',
  'Discovery failed; verify controller connectivity and configuration.': 'discovery',
  'The devices were read, but not their ports, networks, Wi-Fi and clients. The next sync asks again.': 'detailsNotRead',
  'Nothing was contacted. Phones are added under VoIP, not as a controller.': 'nothingContacted',
};

/** The part of core/tls_errors.py that says why -> key under common:ConnectionReason.certificateReason. */
const CERTIFICATE: Record<string, string> = {
  'its issuer is unknown': 'issuer',
  'it is not valid yet': 'notYet',
  'it has expired': 'expired',
  'it is self-signed': 'selfSigned',
  'its chain ends in a self-signed certificate': 'selfSignedChain',
  'it was revoked': 'revoked',
  'it was issued for another host name': 'otherName',
  'it was issued for another IP address': 'otherAddress',
  'it could not be verified': 'unverified',
};

/** Vendors whose login is an API key: "check the username and password" would send their owner the wrong way. */
const AUTH_BY_VENDOR: Record<string, string> = { opnsense: 'authOpnsense', truenas: 'authTruenas', proxmox: 'authProxmox' };

const DEFAULT_USER = /^(.*?) No username was entered, so the test signed in as '([^']+)'/s;

export function connectionReason(t: TFunction, text: string, controllerType?: string): string {
  const say = (key: string, values?: Record<string, unknown>) => t(`common:ConnectionReason.${key}`, values ?? {});
  const said = text.trim();

  const defaultUser = DEFAULT_USER.exec(said);
  if (defaultUser) return `${connectionReason(t, defaultUser[1], controllerType)} ${say('defaultUser', { user: defaultUser[2] })}`;

  const certificate = /The TLS certificate was not accepted \(([^)]+)\)/.exec(said);
  if (certificate && CERTIFICATE[certificate[1]]) {
    return say('certificate', { reason: say(`certificateReason.${CERTIFICATE[certificate[1]]}`) });
  }
  if (said.includes('The console allows only a few logins per minute')) return say('loginLimit');

  const proxmoxStatus = /^Proxmox API request failed \(HTTP (\d{3})\)\.$/.exec(said);
  if (proxmoxStatus) return say('proxmoxStatus', { status: proxmoxStatus[1] });

  const key = SENTENCES[said];
  if (!key) return text;
  return say(key === AUTH ? AUTH_BY_VENDOR[(controllerType ?? '').toLowerCase()] ?? AUTH : key);
}
