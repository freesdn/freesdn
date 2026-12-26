// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The agents pages offer an account only what the server takes from it: each action has its own permission. */
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { useAuthStore } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import { expectDisabled, signInAs, VIEW_ONLY_NOTE } from '@/pages/voip/__tests__/viewOnly';
import AgentsPage from '../AgentsPage';

const ADMIN_ONLY = 'Approving and removing agents needs an organization administrator.';
const WAIT = { timeout: 15_000 };
const oldAdapter = api.defaults.adapter;
const oldAuth = useAuthStore.getState();
beforeEach(() => { api.defaults.adapter = demoAxiosAdapter; });
afterEach(() => {
  api.defaults.adapter = oldAdapter;
  useAuthStore.setState(oldAuth);
});

async function openMenu() {
  renderWithProviders(<AgentsPage />, { initialPath: '/agents' });
  await userEvent.click((await screen.findAllByRole('button', { name: /^Actions for / }, WAIT))[0]);
  await screen.findByRole('menuitem', { name: 'Remove agent' });
}

it('a viewer can register, disable and remove nothing', async () => {
  signInAs('viewer', ['agent:read']);
  await openMenu();
  expectDisabled(['Disable agent', 'Remove agent'], 'menuitem');
  expect(screen.getByText(VIEW_ONLY_NOTE)).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Register agent', hidden: true })).toBeDisabled();
  expect(screen.queryAllByRole('checkbox', { hidden: true })).toHaveLength(0);
});

it('a site admin can disable an agent, but not remove it', async () => {
  signInAs('site_admin', ['agent:read', 'agent:create', 'agent:write']);
  await openMenu();
  expectDisabled(['Remove agent'], 'menuitem');
  expect(screen.getByRole('menuitem', { name: 'Disable agent' })).not.toHaveAttribute('aria-disabled', 'true');
  expect(screen.queryByText(VIEW_ONLY_NOTE)).not.toBeInTheDocument();
  expect(screen.getByText(ADMIN_ONLY)).toBeInTheDocument();
});

it('an organization admin can do both, and reads no note', async () => {
  signInAs('org_admin', ['agent:*']);
  await openMenu();
  expect(screen.getByRole('menuitem', { name: 'Remove agent' })).not.toHaveAttribute('aria-disabled', 'true');
  expect(screen.queryByText(ADMIN_ONLY)).not.toBeInTheDocument();
});

it('at a site where the account may only read, the menu of the agent says so', async () => {
  signInAs('site_admin', ['agent:read', 'agent:create', 'agent:write']);
  useAuthStore.setState((s) => ({ user: { ...s.user!, site_access: { elsewhere: 'write' } } }));
  await openMenu();
  expectDisabled(['Disable agent', 'Remove agent'], 'menuitem');
  expect(screen.getByText('Your access lets you view this agent, but not change it.')).toBeInTheDocument();
});
