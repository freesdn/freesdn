// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useQuery } from '@tanstack/react-query';
import { integrationsApi, type EventCategory } from '@/lib/api';

/**
 * The events the server publishes, by category. Two pages read it under one cache key, one keeping the list and the
 * other the whole answer: an automation rule opened after the integration wizard crashed on `.map`, and the wizard
 * opened after a rule offered no events.
 */
export function useEventCategories(enabled: boolean) {
  return useQuery<EventCategory[]>({
    queryKey: ['event-categories'],
    queryFn: async () => (await integrationsApi.getEventCategories()).data.categories,
    staleTime: 5 * 60 * 1000,
    enabled,
  });
}
