// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * PendingChangesBadge, header button + pending-count poll.
 *
 * Lives next to the Sync button on ``GatewayDetailPage`` (and the hypervisor,
 * storage and UniFi pages). Renders the count of staged-but-not-yet-applied
 * changes for THIS gateway, plus the changes whose outcome FreeSDN could not
 * verify, and opens the drawer when clicked. Polls every 8s so the counts stay
 * fresh even when the operator is staging from another tab.
 *
 * It shares the drawer's query (same key, same ``status: 'all'`` fetch).
 * Until 2026-12-08 it fetched only ``pending`` under the drawer's key, so
 * whichever ran last filled the cache: with the drawer open the badge counted
 * every applied and failed row as pending, and the drawer briefly showed only
 * pending rows. It also never showed a row that needs the operator: an
 * applied change with an ``unknown`` provider outcome (a Proxmox node reboot
 * or shutdown always ends there) or a ``reconciliation_required`` one. Such a
 * row blocks further writes to the controller until it is marked resolved,
 * and the badge read "Pending" with no count.
 */
import { useEffect, useRef } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery } from '@tanstack/react-query';
import { AlertTriangle, ClipboardList } from 'lucide-react';

import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import {
  listChangesForGateway,
  type GatewayVendor,
  type PendingChangeResponse,
} from '@/lib/api';

import { pendingChangesQueryKey } from './PendingChangesDrawer';

export interface PendingChangesBadgeProps {
  vendor: GatewayVendor;
  gatewayId: string;
  /** Open/close handler, typically the same useState pair as the drawer. */
  onOpenChange: (open: boolean) => void;
  /** Drawer state (used to nudge a refetch on open). */
  open: boolean;
}

/** A change the operator has to check by hand and mark resolved in the drawer. */
function needsReview(c: PendingChangeResponse): boolean {
  if (c.status === 'reconciliation_required') return true;
  return c.status === 'applied' && c.provider_task?.status === 'unknown';
}

export function PendingChangesBadge({
  vendor,
  gatewayId,
  onOpenChange,
  open,
}: PendingChangesBadgeProps) {
  const { t } = useTranslation('common');

  // Same key AND same fetch as the drawer, so the cache holds one shape and
  // opening the drawer does not trigger a duplicate fetch.
  const query = useQuery({
    queryKey: pendingChangesQueryKey(vendor, gatewayId),
    queryFn: () =>
      listChangesForGateway(vendor, gatewayId, { status: 'all' }),
    enabled: !!gatewayId,
    refetchInterval: 8_000,
    refetchOnWindowFocus: true,
    staleTime: 4_000,
  });

  const changes = query.data ?? [];
  const count = changes.filter((c) => c.status === 'pending').length;
  const reviewCount = changes.filter(needsReview).length;

  // The number pulses three times when it grows (the operator just staged something). `animate-ping` alone repeats
  // forever, so the marker is hidden again at the end.
  const prevCount = useRef<number | null>(null);
  const loaded = query.data !== undefined;
  const pulseRef = useRef<HTMLSpanElement | null>(null);
  useEffect(() => {
    if (!loaded) return; // the first count is no news
    if (prevCount.current !== null && count > prevCount.current && pulseRef.current) {
      pulseRef.current.classList.remove('animate-ping', 'hidden');
      // Force reflow so the same class can re-trigger.
      void pulseRef.current.offsetWidth;
      pulseRef.current.classList.add('animate-ping');
    }
    prevCount.current = count;
  }, [count, loaded]);

  // A list that never loaded is not "no pending changes": say so on the button and let the drawer show why.
  if (query.isError && !query.data) {
    return (
      <Button
        variant="ghost"
        size="sm"
        onClick={() => onOpenChange(!open)}
        aria-label={t('PendingChangesBadge.ariaLabel.openUnavailable')}
        title={t('PendingChangesBadge.title.unavailable')}
        className="text-warning"
      >
        <AlertTriangle className="h-4 w-4 mr-1" aria-hidden="true" />
        {t('PendingChangesBadge.label')}
      </Button>
    );
  }

  // Hide the count when there's nothing to apply or review. Operators got
  // annoyed by a permanent "Pending (0)" pill in earlier prototypes.
  if (count === 0 && reviewCount === 0) {
    return (
      <Button
        variant="ghost"
        size="sm"
        onClick={() => onOpenChange(!open)}
        aria-label={t('PendingChangesBadge.ariaLabel.open')}
        title={t('PendingChangesBadge.title.none')}
        className="text-muted-foreground"
      >
        <ClipboardList className="h-4 w-4 mr-1" />
        {t('PendingChangesBadge.label')}
      </Button>
    );
  }

  const titles: string[] = [];
  if (count > 0) {
    titles.push(
      count === 1
        ? t('PendingChangesBadge.title.one', { count })
        : t('PendingChangesBadge.title.many', { count }),
    );
  }
  if (reviewCount > 0) {
    titles.push(t('PendingChangesBadge.title.needsReview', { count: reviewCount }));
  }

  return (
    <Button
      variant="outline"
      size="sm"
      onClick={() => onOpenChange(!open)}
      aria-label={
        reviewCount > 0
          ? t('PendingChangesBadge.ariaLabel.openReview', { count, review: reviewCount })
          : t('PendingChangesBadge.ariaLabel.openStaged', { count })
      }
      title={titles.join(' ')}
    >
      <ClipboardList className="h-4 w-4 mr-1" />
      {t('PendingChangesBadge.label')}
      {count > 0 && (
        <span className="relative ml-2 inline-flex">
          <span
            ref={pulseRef}
            aria-hidden="true"
            data-testid="pending-pulse"
            onAnimationEnd={(e) => e.currentTarget.classList.add('hidden')}
            className="absolute inset-0 hidden rounded-full bg-primary opacity-75 [animation-iteration-count:3]"
          />
          <Badge variant="default" className="relative tabular-nums">
            {count}
          </Badge>
        </span>
      )}
      {reviewCount > 0 && (
        <Badge variant="warning" className="ml-2 tabular-nums" data-testid="pending-needs-review">
          <AlertTriangle className="h-3 w-3 mr-1" aria-hidden="true" />
          {t('PendingChangesBadge.needsReview', { count: reviewCount })}
        </Badge>
      )}
    </Button>
  );
}
