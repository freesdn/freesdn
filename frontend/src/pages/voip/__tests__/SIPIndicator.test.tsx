// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The SIP badge says registered or not in words, not by colour alone, and a phone that has not reported it reads
 * "-" instead of leaving its row blank (2026-12-08, ahead of the first real phone in the lab).
 */
import { expect, it } from 'vitest';
import { screen } from '@testing-library/react';
import { renderWithProviders } from '@/test-utils';
import { SIPIndicator } from '../components';

it('names a registered and an unregistered phone in words', () => {
  const { unmount } = renderWithProviders(<SIPIndicator registered />);
  expect(screen.getByText('SIP registered')).toBeInTheDocument();
  unmount();
  renderWithProviders(<SIPIndicator registered={false} />);
  expect(screen.getByText('SIP not registered')).toBeInTheDocument();
});

it('reads "-" when the phone has not reported its registration', () => {
  renderWithProviders(<SIPIndicator registered={undefined} />);
  expect(screen.getByTitle('SIP registration not reported')).toHaveTextContent('-');
});
