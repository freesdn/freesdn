// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';

import { usersApi } from '@/lib/api';
import { Skeleton } from '@/components/ui/skeleton';
import { useAuthStore } from '@/stores/authStore';

/** A person by name, from the id a record carries (an incident's assignee, who started a job). Only an administrator may read other users; anyone else is told that it is somebody. */
export function AssigneeName({ userId }: { userId: string }) {
  const { t } = useTranslation('alerts');
  const me = useAuthStore((s) => s.user);
  const mine = me?.id === userId;
  const { data, isLoading } = useQuery({
    queryKey: ['users', userId],
    queryFn: async () => (await usersApi.getById(userId)).data,
    enabled: !mine && !!(me?.is_org_admin || me?.is_superuser),
  });
  if (isLoading) return <Skeleton className="h-4 w-24" />;
  const person = mine ? me : data;
  return <>{person?.full_name || person?.username || person?.email || t('AlertsPage.incidentDetail.anotherUser')}</>;
}
