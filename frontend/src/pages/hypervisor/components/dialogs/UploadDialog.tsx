// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { StorageOperationDialog } from './StorageOperationDialog';

/** Where an upload goes, and the kinds of file that storage takes. */
export interface UploadTarget { node: string; storage: string; contents: ('iso' | 'vztmpl')[] }

export function UploadDialog({ open, onClose, onTracked, controllerId, storage, node, contents }: {
  open: boolean; onClose: () => void; onTracked: () => void;
  controllerId: string; storage: string; node: string; contents: UploadTarget['contents'];
}) {
  return open ? <StorageOperationDialog controllerId={controllerId} node={node} storage={storage}
    action="upload" contents={contents} onClose={onClose} onTracked={onTracked} /> : null;
}
