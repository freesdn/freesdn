// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { describe, expect, it } from 'vitest';
import { renderHook } from '@testing-library/react';
import { useStableRequestIds } from '../stableRequestIds';

describe('useStableRequestIds', () => {
  it('reuses one id per action until reset, so a refused retry does not queue a second pending change', () => {
    const { result } = renderHook(() => useStableRequestIds());
    const first = result.current.idFor('rollback:pve1:qemu:101:before-upgrade');
    expect(result.current.idFor('rollback:pve1:qemu:101:before-upgrade')).toBe(first);
    expect(result.current.idFor('delete:pve1:qemu:101:before-upgrade')).not.toBe(first);
    result.current.reset();
    expect(result.current.idFor('rollback:pve1:qemu:101:before-upgrade')).not.toBe(first);
  });
});
