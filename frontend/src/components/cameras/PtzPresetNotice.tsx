// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What to say where a camera's PTZ presets would be listed when there is no
 * list. The backend lists the presets saved in FreeSDN, not the camera's own,
 * and a read that is running or failed knows nothing yet.
 */
import { useTranslation } from 'react-i18next';
import { Loader2 } from 'lucide-react';
import { ErrorState } from '@/components/ui/empty-state';

export function PtzPresetNotice({ isOnline, isError, error, isLoading, onRetry, className }: {
  isOnline: boolean;
  isError: boolean;
  error: unknown;
  isLoading: boolean;
  onRetry: () => void;
  className?: string;
}) {
  const { t } = useTranslation('common');
  if (isOnline && isError) return <ErrorState variant="compact" error={error} onRetry={onRetry} />;
  if (isOnline && isLoading) {
    return (
      <p className={className}>
        <Loader2 className="mr-1.5 inline h-3.5 w-3.5 animate-spin" aria-hidden="true" />
        {t('CameraLiveViewModal.presets.loading')}
      </p>
    );
  }
  return <p className={className}>{t(isOnline ? 'CameraLiveViewModal.presets.none' : 'CameraLiveViewModal.presets.offline')}</p>;
}
