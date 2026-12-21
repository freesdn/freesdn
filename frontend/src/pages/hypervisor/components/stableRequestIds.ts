// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useCallback, useRef } from 'react';
import { newHypervisorRequestId } from '@/lib/api/hypervisor';

/**
 * One reviewed-request id per action key until `reset()`. A request Proxmox refuses at apply time stays pending
 * under its request_id: a retry with the same id returns or reapplies that one row, a new id adds another row
 * behind it. So a retry of the same action on the same target, while its dialog is open, must reuse the id
 * (2026-12-07: the snapshot list minted one per click). Opening the dialog again is a new request: `reset()`.
 */
export function useStableRequestIds() {
  const ids = useRef(new Map<string, string>());
  const idFor = useCallback((key: string) => {
    let id = ids.current.get(key);
    if (!id) {
      id = newHypervisorRequestId();
      ids.current.set(key, id);
    }
    return id;
  }, []);
  const reset = useCallback(() => ids.current.clear(), []);
  return { idFor, reset };
}
