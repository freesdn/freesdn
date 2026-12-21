// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A plain `<button>` inside a `<form>` submits it. Button defaults to `type="button"`, so a reveal, add-row or cancel
 * button in a form never sends the form; the form's own submit button says `type="submit"`.
 */
import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import { Button } from '../button';

describe('Button type', () => {
  it('does not submit the form it sits in unless it is the submit button', () => {
    const onSubmit = vi.fn((e: React.FormEvent) => e.preventDefault());
    render(
      <form onSubmit={onSubmit}>
        <Button>Show password</Button>
        <Button type="submit">Save</Button>
      </form>,
    );
    fireEvent.click(screen.getByRole('button', { name: 'Show password' }));
    expect(onSubmit).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(onSubmit).toHaveBeenCalledTimes(1);
  });

  it('leaves the type of an asChild element alone', () => {
    render(
      <Button asChild>
        <a href="/sites">Sites</a>
      </Button>,
    );
    expect(screen.getByRole('link', { name: 'Sites' }).hasAttribute('type')).toBe(false);
  });
});
