// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN

/**
 * What the operator agreed to. A rule or alias change has two questions, each with a flag of its own: MikroTik's
 * ("confirmed=true", which its text names) and OPNsense's ("cut_off"). Only the one that was asked is answered: the
 * server keeps the answer in the record of the change.
 */
export type Answer = boolean | 'cut_off';

/** For a change the server asked about first (`useAskedRequest`): the operator agreed. Never sent unasked. */
export const asked = (answer: Answer): { params: Record<string, true> } | undefined =>
  answer ? { params: { [answer === 'cut_off' ? 'confirm_cut_off' : 'confirmed']: true } } : undefined;

/**
 * The same for a change with which an OPNsense reloads its firewall rules while it holds saved ones that cut FreeSDN
 * off, or with which FreeSDN could be cut off for good: the operator agreed.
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
