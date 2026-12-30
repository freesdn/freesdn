// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { render, screen } from '@testing-library/react';
import { expect, it } from 'vitest';
import { Switch } from '../switch';

// The knob took the text colour, so in the light theme every switch had a black knob on a blue track.
it('has a knob in the card colour in the light theme and in the text colour in the dark one', () => {
  render(<Switch aria-label="LED" />);
  const knob = screen.getByRole('switch', { name: 'LED' }).firstElementChild!;
  expect(knob.className).toMatch(/(^| )bg-card /);
  expect(knob).toHaveClass('dark:bg-foreground');
});
