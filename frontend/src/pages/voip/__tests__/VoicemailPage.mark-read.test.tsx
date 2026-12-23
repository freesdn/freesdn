// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A voicemail's recording stays on the PBX and no endpoint returns it, so the list cannot play one. Until 2026-12-08
 * each row had a "Play" button ("Play & mark read" when unread) that only marked the message read, and did nothing
 * at all on a read one. It is now "Mark as read", shown only on an unread message.
 */
import type { AxiosResponse } from 'axios';
import { cleanup, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { useAuthStore, type User } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import VoicemailPage from '../VoicemailPage';

const oldAdapter = api.defaults.adapter;
const posts: string[] = [];
const voicemails = [
  { id: 'vm-new', extension_number: '101', caller_id: '+1 555 0100', duration: 42, message_date: '2026-12-07T09:30:00Z', is_read: false, is_urgent: false },
  { id: 'vm-old', extension_number: '102', caller_id: '+1 555 0101', duration: 15, message_date: '2026-12-06T16:05:00Z', is_read: true, is_urgent: false },
];

beforeEach(() => {
  posts.length = 0;
  useAuthStore.setState({
    user: { id: 'u1', username: 'u', email: 'u@example.invalid', organization_id: 'o1', role: 'admin', is_active: true, permissions: ['*'], roles: ['admin'] } as unknown as User,
    isAuthenticated: true,
  });
  api.defaults.adapter = async (config) => {
    let data: unknown = [];
    if (config.method === 'post') posts.push(String(config.url));
    else if (config.url === '/voip/voicemails/') data = { items: voicemails, total: voicemails.length };
    return { config, data, status: 200, statusText: '200', headers: {} } as AxiosResponse;
  };
});

afterEach(() => {
  cleanup();
  api.defaults.adapter = oldAdapter;
});

it('offers "Mark as read" on an unread voicemail only, and no play button', async () => {
  const user = userEvent.setup();
  renderWithProviders(<VoicemailPage />, { initialPath: '/voip/voicemail' });
  await screen.findByText('+1 555 0101');
  expect(screen.queryByRole('button', { name: /^Play/ })).not.toBeInTheDocument();
  const markRead = screen.getAllByRole('button', { name: 'Mark as read' });
  expect(markRead).toHaveLength(1);
  await user.click(markRead[0]);
  await waitFor(() => expect(posts).toContain('/voip/voicemails/vm-new/mark-read'));
});

// Until 2026-12-08 a search that matched no voicemail said "No voicemails", as if the mailbox were empty.
it('a search that matches nothing says so, not that there are no voicemails', async () => {
  const user = userEvent.setup();
  renderWithProviders(<VoicemailPage />, { initialPath: '/voip/voicemail' });
  await screen.findByText('+1 555 0101');
  const search = screen.getByPlaceholderText(/search/i);
  await user.type(search, 'nobody');
  expect(await screen.findByText(/nobody/)).toBeInTheDocument();
  expect(screen.queryByText('+1 555 0101')).not.toBeInTheDocument();
  expect(screen.queryByText(/^No voicemail messages/)).not.toBeInTheDocument();
  await user.clear(search);
  expect(await screen.findByText('+1 555 0101')).toBeInTheDocument();
});
