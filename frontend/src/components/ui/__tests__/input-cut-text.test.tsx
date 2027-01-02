// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** A text that does not fit into a field ends in "…". The device search said "Name, IP, MAC, model" and hid the rest. */
import { render, screen } from '@testing-library/react';
import { expect, it } from 'vitest';
import { Input } from '../input';

it('shows that a placeholder or a value goes on', () => {
  render(<Input placeholder="Name, IP, MAC, model or vendor" className="pl-10" />);
  expect(screen.getByPlaceholderText(/^Name/)).toHaveClass('text-ellipsis', 'text-sm', 'pl-10');
});
