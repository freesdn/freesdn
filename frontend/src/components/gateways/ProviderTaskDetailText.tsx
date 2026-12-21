// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useTranslation } from 'react-i18next';
import { cn } from '@/lib/utils';
import { providerTaskDetail } from './providerTaskDetail';

/**
 * What a Proxmox provider task's `detail` code means, in its tone: the Pending Changes drawer and the reviewed write
 * dialogs' receipts say the same thing. A verified or still-running outcome is not a warning; an unknown code stays one.
 */
export function ProviderTaskDetailText({ detail, className }: { detail?: string | null; className?: string }) {
  const { t } = useTranslation('common');
  if (!detail) return null;
  const d = providerTaskDetail(detail);
  return <p className={cn(d.tone === 'warning' ? 'text-warning' : 'text-muted-foreground', className)}>{t(d.key)}</p>;
}
