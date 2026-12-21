// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { Input } from '../input';

/**
 * Email recipient lists and URL fields (webhook, Teams, OAuth redirect, plugin, controller, NetBird) were plain
 * text fields: a phone showed the letter keyboard without "@" or "/" and capitalised the first letter, so
 * "Ops@example.com" or "Https://..." had to be fixed by hand. An email or URL keyboard hint now also turns off
 * auto-capitalize, autocorrect and spelling marks, as `verbatim` does.
 */
describe('Input keyboard hint', () => {
  it.each(['email', 'url'] as const)('types a %s exactly', (mode) => {
    render(<Input aria-label="field" inputMode={mode} />);
    const field = screen.getByLabelText('field');
    expect(field).toHaveAttribute('inputmode', mode);
    expect(field).toHaveAttribute('autocapitalize', 'none');
    expect(field).toHaveAttribute('autocorrect', 'off');
    expect(field).toHaveAttribute('spellcheck', 'false');
  });

  it('leaves an ordinary text field alone', () => {
    render(<Input aria-label="name" />);
    expect(screen.getByLabelText('name')).not.toHaveAttribute('autocapitalize');
  });
});
