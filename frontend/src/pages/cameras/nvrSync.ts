// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import type { QueryClient } from '@tanstack/react-query';
import type { TFunction } from 'i18next';
import type { NVRSyncResponse } from '@/lib/api/types';

/**
 * A sync gives a camera that is new on a channel the access rights and the groups of the camera deleted there. Whoever
 * expected a new camera to start without them has to hear it. Undefined when nothing was taken over.
 */
export function takenOver(reply: Partial<NVRSyncResponse> | undefined, t: TFunction): string | undefined {
  const grants = reply?.grants_taken_over ?? 0;
  const groups = reply?.groups_taken_over ?? 0;
  return grants + groups > 0 ? t('NVRDetailPage.toasts.takenOver', { grants, groups }) : undefined;
}

/** A sync adds cameras, marks missing ones offline and copies access: the lists kept from before it are out of date. */
export function forgetAfterSync(queryClient: QueryClient): void {
  for (const key of [
    'cameras', 'camera', 'camera-groups', 'camera-group-detail', 'camera-access-grants',
    'nvrs', 'nvr-stats', 'nvr-detail', 'nvr-channels',
  ]) void queryClient.invalidateQueries({ queryKey: [key] });
}
