// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import type { TFunction } from 'i18next';
import type { Trunk } from './types';

const SETTINGS = ['registered', 'online', 'configured', 'disabled'];

/**
 * What a trunk's `status` says. The backend works it out from the trunk's settings ("registered" = set to register
 * with the provider, "online" = accepts a registration) and does not ask the PBX, so it is named as a setting, in a
 * neutral colour. Exact words only: "unregistered" also holds "registered".
 */
export function trunkStatus(t: TFunction, status: string | null | undefined): { label: string; dot: string; text: string } {
  const s = (status ?? '').trim().toLowerCase();
  const disabled = s === 'disabled';
  return {
    label: SETTINGS.includes(s) ? t(`voip:PBXDetailPage.trunkStatus.${s}`) : status || t('voip:PBXDetailPage.common.unknown'),
    dot: disabled ? 'bg-muted-foreground/30' : 'bg-muted-foreground',
    text: disabled ? 'text-muted-foreground' : 'text-foreground',
  };
}

/** Channels in use and the trunk's limit: "-" for a number that was not sent, "∞" for a limit left open. */
export function trunkChannels(trunk: Trunk): { used: number | '-'; limit: string } {
  const limit = trunk.maxchans ?? trunk.max_channels;
  return {
    used: trunk.channels_used ?? '-',
    limit: limit == null ? '-' : Number(limit) > 0 ? String(limit) : '∞',
  };
}
