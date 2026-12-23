// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useTranslation } from 'react-i18next';
import { useAllCameras } from './useAllCameras';

/** What deleting these NVRs does: the server deletes their cameras with them, and leaves the recorders alone. */
export function NvrDeleteText({ nvrs }: { nvrs: { id: string; name: string }[] }) {
  const { t } = useTranslation('cameras');
  const { cameras, isRead } = useAllCameras(nvrs.length > 0);
  const ids = new Set(nvrs.map((n) => n.id));
  const count = cameras.filter((c) => c.nvr_id && ids.has(c.nvr_id)).length;
  return (
    <>
      <strong className="break-words">{nvrs.map((n) => n.name).join(', ')}</strong>
      {'. '}
      {!isRead ? t('NVRListPage.deleteDialog.camerasAll')
        : count ? t('NVRListPage.deleteDialog.camerasDeleted', { count }) : t('NVRListPage.deleteDialog.camerasNone')}
      {' '}{t('NVRListPage.deleteDialog.recorderStays')}
    </>
  );
}
