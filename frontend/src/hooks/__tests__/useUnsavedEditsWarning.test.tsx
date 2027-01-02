// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useState } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, act, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider, useMutation } from '@tanstack/react-query';
import { AxiosError, type AxiosResponse, type InternalAxiosRequestConfig } from 'axios';
import { api } from '@/lib/api/client';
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

/** The form was forgotten with the press of its button, so a page with a save that failed was left without a question. */
describe('a form that was sent', () => {
  const real = api.defaults.adapter;
  afterEach(() => { api.defaults.adapter = real; });
  const server = (status: number | null) => {
    api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
      if (status === null) throw new AxiosError('Network Error', 'ERR_NETWORK', config);
      const answer = { config, status, statusText: '', headers: {}, data: {} } as AxiosResponse;
      if (status >= 400) throw new AxiosError('no', 'ERR', config, undefined, answer);
      return answer;
    };
  };
  function SiteForm() {
    useUnsavedEditsWarning();
    const [mistake, setMistake] = useState(false);
    const [step, setStep] = useState(1);
    return (
      <form onSubmit={(e) => { e.preventDefault(); if (!mistake) void api.post('/sites/', {}).catch(() => {}); }}>
        {step === 1 && <input aria-label="Site name" aria-invalid={mistake || undefined} defaultValue="" />}
        <button type="button" onClick={() => setMistake(true)}>Make a mistake</button>
        <button type="button" onClick={() => setStep(2)}>Next</button>
        <button type="submit">Create</button>
      </form>
    );
  }
  const open = () => render(<QueryClientProvider client={new QueryClient()}><SiteForm /></QueryClientProvider>);
  const press = (name: string) => act(async () => { fireEvent.click(screen.getByRole('button', { name })); await new Promise((r) => setTimeout(r, 5)); });

  it.each([['the name is taken', 409, true], ['the server is away', null, true], ['it is saved', 200, false]])('when %s: %s, a question: %s', async (_why, status, asks) => {
    server(status);
    open();
    edit('Site name', 'HQ North');
    await press('Create');
    expect(unloadAsks()).toBe(asks);
  });

  it('is unsaved while the form itself shows a mistake', async () => {
    server(200);
    open();
    edit('Site name', 'HQ North');
    await press('Make a mistake');
    await press('Create');
    expect(unloadAsks()).toBe(true);
  });

  it('counts what was typed in an earlier step', async () => {
    open();
    edit('Site name', 'HQ North');
    await press('Next');
    expect(screen.queryByRole('textbox')).toBeNull();
    expect(unloadAsks()).toBe(true);
  });
});
