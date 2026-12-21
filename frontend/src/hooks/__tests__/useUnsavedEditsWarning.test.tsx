// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, act, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider, useMutation } from '@tanstack/react-query';
import { forgetEdits, useUnsavedEditsWarning } from '../useUnsavedEditsWarning';

function unloadAsks(): boolean {
  const e = new Event('beforeunload', { cancelable: true });
  window.dispatchEvent(e);
  return e.defaultPrevented;
}

const followed: string[] = [];

function Page() {
  useUnsavedEditsWarning();
  const save = useMutation({ mutationFn: async () => 'ok' });
  return (
    <>
      <form onSubmit={(e) => e.preventDefault()}>
        <input aria-label="Site name" defaultValue="HQ" />
        <button type="submit">Submit</button>
      </form>
      <div data-remembered-search="Search">
        <form>
          <input aria-label="Search" />
        </form>
      </div>
      <button type="button" onClick={() => save.mutate()}>
        Save
      </button>
      {/* Stands in for React Router's Link: its own handler takes the click. */}
      <a
        href="/devices"
        onClick={(e) => {
          e.preventDefault();
          followed.push('/devices');
        }}
      >
        Devices
      </a>
    </>
  );
}

const setup = () =>
  render(
    <QueryClientProvider client={new QueryClient()}>
      <Page />
    </QueryClientProvider>,
  );

const edit = (name: string, value: string) => {
  const field = screen.getByRole('textbox', { name });
  fireEvent.focusIn(field);
  fireEvent.change(field, { target: { value } });
};

afterEach(() => {
  forgetEdits();
  followed.length = 0;
  vi.unstubAllGlobals();
});

describe('useUnsavedEditsWarning', () => {
  it('asks before unload when a form field was changed and not saved', () => {
    setup();
    expect(unloadAsks()).toBe(false);
    edit('Site name', 'HQ North');
    expect(unloadAsks()).toBe(true);
  });

  it('does not ask once the change is back to what it was', () => {
    setup();
    edit('Site name', 'HQ North');
    edit('Site name', 'HQ');
    expect(unloadAsks()).toBe(false);
  });

  it('does not count a search box', () => {
    setup();
    edit('Search', 'dns');
    expect(unloadAsks()).toBe(false);
  });

  it('stops asking after a successful save or a submit', async () => {
    setup();
    edit('Site name', 'HQ North');
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    });
    expect(unloadAsks()).toBe(false);

    edit('Site name', 'HQ South');
    fireEvent.submit(screen.getByRole('button', { name: 'Submit' }).closest('form')!);
    expect(unloadAsks()).toBe(false);
  });

  it('asks before an in-app link leaves the page with unsaved edits', async () => {
    const ask = vi.fn(() => false);
    vi.stubGlobal('confirm', ask);
    setup();
    fireEvent.click(screen.getByRole('link', { name: 'Devices' }));
    expect(ask).not.toHaveBeenCalled();
    expect(followed).toEqual(['/devices']);

    followed.length = 0;
    edit('Site name', 'HQ North');
    fireEvent.click(screen.getByRole('link', { name: 'Devices' }));
    await waitFor(() => expect(ask).toHaveBeenCalledTimes(1));
    expect(followed).toEqual([]);
    expect(unloadAsks()).toBe(true);

    ask.mockReturnValue(true);
    fireEvent.click(screen.getByRole('link', { name: 'Devices' }));
    await waitFor(() => expect(followed).toEqual(['/devices']));
    expect(ask).toHaveBeenCalledTimes(2);
    expect(unloadAsks()).toBe(false);
  });

  it('leaves new-tab and modified clicks alone', () => {
    const ask = vi.fn(() => false);
    vi.stubGlobal('confirm', ask);
    setup();
    edit('Site name', 'HQ North');
    fireEvent.click(screen.getByRole('link', { name: 'Devices' }), { ctrlKey: true });
    expect(ask).not.toHaveBeenCalled();
  });
});
