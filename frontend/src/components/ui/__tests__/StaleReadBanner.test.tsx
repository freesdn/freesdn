// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A detail page (gateway, camera, NVR) refetches its record every 30 s and keeps the last answer when a refresh
 * fails. Until 2026-12-08 nothing said so: a gateway kept reading "Online" and its last-seen time after the server
 * stopped answering. The banner says the refresh failed and how old the shown read is.
 */
import { expect, it, vi } from 'vitest';
import { fireEvent, screen } from '@testing-library/react';
import { renderWithProviders } from '@/test-utils';
import { StaleReadBanner } from '../empty-state';

it('says the refresh failed and how old the shown read is', () => {
  const retry = vi.fn();
  renderWithProviders(<StaleReadBanner show updatedAt={Date.now() - 5 * 60_000} onRetry={retry} />);
  expect(screen.getByRole('alert')).toHaveTextContent(/^Could not refresh\. This is what was read 5m ago\./);
  fireEvent.click(screen.getByRole('button'));
  expect(retry).toHaveBeenCalledTimes(1);
});

it('shows nothing while the record is current', () => {
  const { container } = renderWithProviders(<StaleReadBanner show={false} updatedAt={Date.now()} />);
  expect(container.querySelector('[role="alert"]')).toBeNull();
});
