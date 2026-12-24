// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** E1254: at a window about 1,000 px wide the greeting had 57 px beside the icon, and "evening" broke inside the word. */
import { expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import { GreetingCard } from '../GreetingCard';

it('puts the icon above the text in a narrow tile, like the tiles beside it', () => {
  const { container } = render(<GreetingCard name="Demo" dateOverride={new Date(2026, 11, 23, 18)} />);
  const tile = container.firstElementChild as HTMLElement;
  expect(tile.className).toMatch(/(^|\s)@container(\s|$)/);
  const row = tile.firstElementChild as HTMLElement;
  expect(row.className).toMatch(/(^|\s)flex-col-reverse(\s|$)/);
  expect(row.className).toContain('@[13rem]:flex-row');
  expect(screen.getByText('Good evening, Demo')).toBeInTheDocument();
});
