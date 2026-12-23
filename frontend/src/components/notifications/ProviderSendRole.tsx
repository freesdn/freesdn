// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useTranslation } from 'react-i18next';

import type { NotificationProvider } from '@/lib/api';
import { cn } from '@/lib/utils';
import { sendRole } from './sendOrder';

/** "Sends", "Backup, sends only when the default fails" or "Off". */
export function ProviderSendRole({ provider, channelProviders, className }: {
  provider: NotificationProvider;
  /** Every provider of the same channel, this one included. */
  channelProviders: NotificationProvider[];
  className?: string;
}) {
  const { t } = useTranslation('enterprise');
  const role = sendRole(provider);
  if (!role) return null;

  let text: string;
  if (role.kind === 'sends') text = t('providerSendRole.sends');
  else if (role.kind === 'off') text = t('providerSendRole.off');
  else if (channelProviders.some((p) => sendRole(p)?.kind === 'backup' && p.id !== provider.id)) {
    text = t('providerSendRole.backupNumbered', { position: role.position });
  } else if (channelProviders.some((p) => p.is_default && p.is_enabled)) text = t('providerSendRole.backup');
  else text = t('providerSendRole.backupNoDefault');

  return (
    <span className={cn('text-xs', role.kind === 'sends' ? 'text-success' : 'text-muted-foreground', className)}>
      {text}
    </span>
  );
}
