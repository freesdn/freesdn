// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Back or reload returned a filtered list unfiltered with an empty search box. The text is kept per history entry;
 * a search inside a dialog is not.
 */
import { describe, expect, it } from 'vitest';
import { useState } from 'react';
import { render, screen, fireEvent } from '@testing-library/react';
import { SearchBar } from '../search-bar';

function Page({ inDialog = false }: { inDialog?: boolean }) {
  const [q, setQ] = useState('');
  const bar = <SearchBar value={q} onChange={setQ} placeholder="Search rules" />;
  return inDialog ? <div role="dialog">{bar}</div> : <main>{bar}<output>{q}</output></main>;
}

describe('SearchBar remembers its text for the history entry', () => {
  it('puts the text back when the page mounts again', () => {
    const first = render(<Page />);
    fireEvent.change(screen.getByRole('textbox', { name: 'Search rules' }), { target: { value: 'dns' } });
    first.unmount();

    render(<Page />);
    expect(screen.getByRole('textbox', { name: 'Search rules' })).toHaveValue('dns');
    // The page's own state got it too, so the list is filtered, not just the box.
    expect(document.querySelector('output')?.textContent).toBe('dns');
  });

  it('forgets a cleared search', () => {
    const first = render(<Page />);
    const box = screen.getByRole('textbox', { name: 'Search rules' });
    fireEvent.change(box, { target: { value: 'dns' } });
    fireEvent.change(box, { target: { value: '' } });
    first.unmount();

    render(<Page />);
    expect(screen.getByRole('textbox', { name: 'Search rules' })).toHaveValue('');
  });

  it('does not remember a search inside a dialog', () => {
    const first = render(<Page inDialog />);
    fireEvent.change(screen.getByRole('textbox', { name: 'Search rules' }), { target: { value: 'dns' } });
    first.unmount();

    render(<Page inDialog />);
    expect(screen.getByRole('textbox', { name: 'Search rules' })).toHaveValue('');
  });
});
