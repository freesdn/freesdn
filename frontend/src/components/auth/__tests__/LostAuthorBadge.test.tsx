// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { describe, expect, it } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import { LostAuthorBadge } from '../LostAuthorBadge';

describe('LostAuthorBadge', () => {
  it('is not there while the author may still change it, or the server says nothing about it', () => {
    const { container, rerender } = render(<LostAuthorBadge show={false} />);
    expect(container).toBeEmptyDOMElement();
    rerender(<LostAuthorBadge />);
    expect(container).toBeEmptyDOMElement();
  });

  it('says on a tap that it goes on, and what clears the mark', async () => {
    render(<LostAuthorBadge show />);
    fireEvent.click(screen.getByText('Author lost access'));
    const [text] = await screen.findAllByText(/goes on running/);
    expect(text).toHaveTextContent('Saving it again, or switching it off and on, clears this.');
  });
});
