// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Addresses, hostnames, interface names and user names are typed exactly: a `verbatim` input turns off the
 * phone keyboard's capitalization and autocorrect and the spell checker. A plain input keeps the defaults.
 */
import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import { Input } from '../input';

describe('Input verbatim', () => {
  it('turns off capitalization, autocorrect and spell check', () => {
    render(<Input verbatim aria-label="host" placeholder="router.example.com" />);
    const input = screen.getByRole('textbox', { name: 'host' });
    expect(input).toHaveAttribute('autocapitalize', 'none');
    expect(input).toHaveAttribute('autocorrect', 'off');
    expect(input).toHaveAttribute('spellcheck', 'false');
    expect(input).not.toHaveAttribute('verbatim');
  });

  it('leaves a plain input alone', () => {
    render(<Input aria-label="notes" />);
    const input = screen.getByRole('textbox', { name: 'notes' });
    expect(input).not.toHaveAttribute('autocapitalize');
    expect(input).not.toHaveAttribute('spellcheck');
  });
});
