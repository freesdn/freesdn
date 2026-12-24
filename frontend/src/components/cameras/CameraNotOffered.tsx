// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A camera feature the camera does not offer (the API's 501 since ffef2d6a2, with the camera's own reason:
 * notSupport, invalidOperation, RequestUrlNotFound, or "no PTZ"). It is the camera's answer, not a failure, so it is
 * shown as a plain note with no retry; asking again cannot change it. Any other error is the caller's to show.
 */
import type { ReactElement } from 'react';
import { useTranslation } from 'react-i18next';
import { Info } from 'lucide-react';
import { parseApiError } from '@/lib/api/errors';

export function CameraNotOffered({ error, recorder = false, className = '' }: { error: unknown; recorder?: boolean; className?: string }): ReactElement {
  const { t } = useTranslation('common');
  const detail = parseApiError(error).message;
  return (
    <div role="status" className={`flex items-start gap-2 rounded-md border bg-muted/40 px-4 py-3 text-sm text-muted-foreground ${className}`}>
      <Info className="h-4 w-4 mt-0.5 shrink-0" aria-hidden="true" />
      <div>
        <p>{t(recorder ? 'CameraNotOffered.recorder' : 'CameraNotOffered.text')}</p>
        {detail && <p className="mt-1 text-xs">{detail}</p>}
      </div>
    </div>
  );
}
