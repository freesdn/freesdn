// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The page of a module that is switched off: a heading, and the way to the settings only for those who may open them. */
import { afterEach, beforeEach, expect, it } from 'vitest';
import { screen } from '@testing-library/react';

import { useAuthStore } from '@/stores/authStore';
import { useModuleStore } from '@/stores/moduleStore';
import { makeUser, renderWithProviders } from '@/test-utils';
import { ModuleGuard } from '../ModuleGuard';

const before = { user: useAuthStore.getState().user, modules: useModuleStore.getState() };
beforeEach(() => useModuleStore.setState({ isLoaded: true, enabledModules: [] }));
afterEach(() => {
  useAuthStore.setState({ user: before.user });
  useModuleStore.setState(before.modules);
});

const open = (permissions: string[]) => {
  useAuthStore.setState({ user: makeUser({ is_org_admin: false, permissions }) });
  renderWithProviders(<ModuleGuard moduleId="access_control"><p>Doors</p></ModuleGuard>);
};

it('leads to the module settings for an account that may open them', () => {
  open(['settings:read']);
  expect(screen.getByRole('heading', { level: 1 })).toBeInTheDocument();
  expect(screen.queryByText('Doors')).not.toBeInTheDocument();
  expect(screen.getByRole('link')).toHaveAttribute('href', '/settings/modules');
});

it('offers no way to settings that would answer "403"', () => {
  open(['device:read']);
  expect(screen.getByRole('heading', { level: 1 })).toBeInTheDocument();
  expect(screen.queryByRole('link')).not.toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Go back' })).toBeInTheDocument();
});
