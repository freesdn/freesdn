// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN

/** For a change the server asked about first (`useAskedRequest`): the operator agreed. Never sent unasked. */
export const asked = (confirmed: boolean) => (confirmed ? { params: { confirmed: true } } : undefined);

/**
 * The same for a change with which an OPNsense reloads its firewall rules while it holds saved ones that cut FreeSDN
 * off: the operator agreed that it may start them.
 */
export const startsHeldChanges = (confirmed: boolean) => (confirmed ? { params: { confirm_cut_off: true } } : undefined);

/** The same for a controller at a public address: the operator agreed that its login is sent there. */
export const toPublicHost = (confirmed: boolean) => (confirmed ? { params: { confirm_public_host: true } } : undefined);

export interface DeleteOptions {
  /** The operator agreed to what the server asked about. */
  confirmed?: boolean;
  /** Only FreeSDN's record goes; the controller or gateway is not asked (`useRecordOnly`). */
  localOnly?: boolean;
}

export const deleteParams = ({ confirmed, localOnly }: DeleteOptions = {}) =>
  confirmed || localOnly
    ? { params: { ...(confirmed ? { confirmed: true } : {}), ...(localOnly ? { local_only: true } : {}) } }
    : undefined;

/** The end of a "kept" answer that tells API callers how to remove the record alone: the page has a button for it. */
const RECORD_ONLY_BY_API = /\s*To remove only FreeSDN's record,[^.]*\blocal_only=true\b\.?\s*$/i;

export const withoutRecordOnlyHint = (reason: string) => reason.replace(RECORD_ONLY_BY_API, '').trim() || reason;
