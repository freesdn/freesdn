// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** A bar beside its number is a picture of it. A bar that has a name shows how far something is. */
import { render, screen } from '@testing-library/react';
import { expect, it } from 'vitest';
import { MetricBar } from '../metric-bar';
import { Progress } from '../progress';

it('is skipped by a screen reader without a name, and read with one', () => {
  render(<><Progress value={45} /><MetricBar value={45} /><Progress value={60} aria-label="Overall progress" /></>);
  expect(screen.getAllByRole('progressbar')).toHaveLength(1);
  expect(screen.getByRole('progressbar', { name: 'Overall progress' })).toHaveAttribute('aria-valuenow', '60');
  expect(screen.getByText('45%')).toBeInTheDocument();
});
