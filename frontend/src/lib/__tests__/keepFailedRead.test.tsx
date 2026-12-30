// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** A page that polls showed its error and its skeleton in turns while the server did not answer. */
import { useEffect } from 'react';
import { act, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useQuery, type QueryClient } from '@tanstack/react-query';
import { beforeEach, expect, it, vi } from 'vitest';
import { ErrorState } from '@/components/ui/empty-state';
import { makeTestQueryClient, renderWithProviders } from '@/test-utils';

let answers: { resolve: (value: string) => void; reject: (error: Error) => void }[];
let seen: string[];
const read = vi.fn(() => new Promise<string>((resolve, reject) => { answers.push({ resolve, reject }); }));
const settle = async (how: 'resolve' | 'reject', value: string) => {
  await waitFor(() => expect(answers.length).toBeGreaterThan(0));
  await act(async () => { const next = answers.shift()!; if (how === 'resolve') next.resolve(value); else next.reject(new Error(value)); });
};

function Page({ id = 'a' }: { id?: string }) {
  const query = useQuery({ queryKey: ['thing', id], queryFn: read });
  const shown = query.isLoading ? 'skeleton' : query.isError ? `error ${query.error.message}` : `data ${query.data}`;
  useEffect(() => { seen.push(shown); }, [shown]);
  if (query.isError && !query.data) return <ErrorState error={query.error} onRetry={() => void query.refetch()} />;
  return <p>{shown}</p>;
}
const open = (client: QueryClient = makeTestQueryClient()) => ({ client, ...renderWithProviders(<Page />, { queryClient: client }) });

beforeEach(() => { answers = []; seen = []; read.mockClear(); });

it('keeps the error while the next try runs, and shows what that one brings', async () => {
  const { client } = open();
  await settle('reject', 'down');
  await screen.findByRole('alert');
  act(() => { void client.refetchQueries(); });
  await waitFor(() => expect(client.isFetching()).toBe(1));
  expect(screen.getByRole('alert')).toBeInTheDocument();
  await settle('reject', 'still down');
  await waitFor(() => expect(seen[seen.length - 1]).toBe('error still down'));
  act(() => { void client.refetchQueries(); });
  await settle('resolve', 'x');
  expect(await screen.findByText('data x')).toBeInTheDocument();
  expect(seen).toEqual(['skeleton', 'error down', 'error still down', 'data x']);
});

it('"Try again" says that it works, keeps the focus and asks once', async () => {
  const user = userEvent.setup();
  open();
  await settle('reject', 'down');
  const again = await screen.findByRole('button', { name: 'Try again' });
  await user.click(again);
  await waitFor(() => expect(again).toHaveAttribute('aria-busy', 'true'));
  await user.click(again);
  expect(read).toHaveBeenCalledTimes(2);
  expect(again).toHaveFocus();
  await settle('reject', 'down');
  await waitFor(() => expect(again).toHaveAttribute('aria-busy', 'false'));
  expect(again).toHaveFocus();
});

it('starts afresh for another record, after a reset, and when the page is opened again', async () => {
  const client = makeTestQueryClient();
  client.setDefaultOptions({ queries: { retry: false, gcTime: Infinity, staleTime: 0 } });
  const { rerender, unmount } = open(client);
  await settle('reject', 'down');
  await screen.findByRole('alert');
  rerender(<Page id="b" />);
  expect(await screen.findByText('skeleton')).toBeInTheDocument();
  await settle('reject', 'down');
  await screen.findByRole('alert');
  act(() => { void client.resetQueries({ queryKey: ['thing', 'b'] }); });
  expect(await screen.findByText('skeleton')).toBeInTheDocument();
  await settle('reject', 'down');
  await screen.findByRole('alert');
  unmount();
  renderWithProviders(<Page id="b" />, { queryClient: client });
  expect(screen.getByText('skeleton')).toBeInTheDocument();
});

it('starts afresh when the read failed after the page was left', async () => {
  const client = makeTestQueryClient();
  client.setDefaultOptions({ queries: { retry: false, gcTime: Infinity, staleTime: 0 } });
  const { unmount } = open(client);
  await waitFor(() => expect(answers).toHaveLength(1));
  unmount();
  await settle('reject', 'down');
  await waitFor(() => expect(client.getQueryCache().find({ queryKey: ['thing', 'a'] })?.state.status).toBe('error'));
  seen = [];
  renderWithProviders(<Page />, { queryClient: client });
  await waitFor(() => expect(answers).toHaveLength(1));
  expect(screen.getByText('skeleton')).toBeInTheDocument();
  await settle('resolve', 'x');
  expect(await screen.findByText('data x')).toBeInTheDocument();
  expect(seen).toEqual(['skeleton', 'data x']);
});
