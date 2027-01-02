// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Counts of a thousand and more on tabs and in breakdowns: "20000" is hard to read, and the cards beside them write 20,000. */
import { render, screen } from '@testing-library/react';
import { expect, it } from 'vitest';
import { formatCount } from '@/lib/formatLocale';
import { MetricBreakdown } from '../metric-bar';
import { TabCount } from '../tabs';

it('writes the count of a tab with a thousands sign, and leaves a text alone', () => {
  render(<><TabCount>{20000}</TabCount><TabCount>500+</TabCount></>);
  expect(screen.getByText('20,000')).toBeInTheDocument();
  expect(screen.getByText('500+')).toBeInTheDocument();
});

it('writes both numbers of a breakdown with a thousands sign', () => {
  render(<MetricBreakdown items={[{ label: 'Online', value: 9270, total: 10000 }]} />);
  expect(screen.getByText(/9,270/)).toHaveTextContent('9,270 / 10,000');
});

it('writes a count as the language of the app does', () => {
  expect(formatCount(42637, 'es')).toBe('42.637');
  expect(formatCount(42637, 'en')).toBe('42,637');
});
