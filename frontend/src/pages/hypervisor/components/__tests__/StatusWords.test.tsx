// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { describe, expect, it } from 'vitest';
import { screen } from '@testing-library/react';
import { renderWithProviders } from '@/test-utils';
import { statusBadge } from '../StatusBadge';
import { pveSubscriptionLevel } from '../helpers';

describe('hypervisor status words', () => {
  it('shows a node state in words, not the raw value', () => {
    renderWithProviders(<>{statusBadge('online')}</>);
    expect(screen.getByText('Online')).toBeInTheDocument();
    expect(screen.queryByText('online')).not.toBeInTheDocument();
  });

  it("names Proxmox's subscription level codes and shows nothing for none", () => {
    expect(pveSubscriptionLevel('c')).toBe('Community');
    expect(pveSubscriptionLevel('p')).toBe('Premium');
    expect(pveSubscriptionLevel('')).toBeNull();
    expect(pveSubscriptionLevel(undefined)).toBeNull();
    expect(pveSubscriptionLevel('x')).toBe('x');
  });
});
