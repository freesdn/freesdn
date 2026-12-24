// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN

/**
 * What the server records with its kind in front, "api_key.create" where everything else writes "create". The server
 * finds whole names only, so the filter and the export have to ask for each of them. A test compares this list with
 * the server's code.
 */
export const KINDS_IN_FRONT = [
  'api_key', 'backup', 'captive_portal', 'controller', 'credential', 'data_export', 'data_import', 'hotspot',
  'hotspot.vouchers', 'organization', 'role', 'site', 'sso_provider', 'user', 'wifi.radio_settings',
];

/** The names an action of the filter is recorded under. */
export const actionNames = (action: string): string[] =>
  ['create', 'update', 'delete'].includes(action) ? [action, ...KINDS_IN_FRONT.map((kind) => `${kind}.${action}`)] : [action];
