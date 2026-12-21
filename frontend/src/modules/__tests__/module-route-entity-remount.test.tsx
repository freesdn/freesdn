// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * React Router keeps a page mounted when only its `:id` changes. Until 2026-12-08 a gateway page reached from another
 * gateway's page (a recent page in the command palette, back and forward) kept the first gateway's search, open
 * dialog and half-filled form. Module pages now start fresh for each id, and keep their state across a tab change.
 */
import { expect, it, vi } from 'vitest';
import { lazy, useState, type ReactNode } from 'react';
import { render, screen, act } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { createMemoryRouter, RouterProvider, Routes, useParams } from 'react-router-dom';

const { Page } = vi.hoisted(() => ({ Page: { current: null as null | (() => ReactNode) } }));

vi.mock('@/components/auth', () => ({
  ProtectedRoute: ({ children }: { children: ReactNode }) => <>{children}</>,
  ModuleGuard: ({ children }: { children: ReactNode }) => <>{children}</>,
}));
vi.mock('@/components/layout', () => ({ MainLayout: ({ children }: { children: ReactNode }) => <>{children}</> }));
vi.mock('@/modules', () => ({
  moduleManifests: [{
    id: 'firewall',
    routes: [{ path: '/firewall/gateways/:id/:tab?', component: lazy(async () => ({ default: () => <>{Page.current?.()}</> })) }],
  }],
}));

import { renderModuleRoutes } from '../ModuleRoutes';

function GatewayPage() {
  const { id, tab } = useParams();
  const [search, setSearch] = useState('');
  return (
    <div>
      <p>{`gateway ${id} ${tab ?? 'overview'}`}</p>
      <input aria-label="Search" value={search} onChange={(e) => setSearch(e.target.value)} />
    </div>
  );
}

it('a page starts fresh for another id and keeps its state across a tab change', async () => {
  Page.current = () => <GatewayPage />;
  const user = userEvent.setup();
  const router = createMemoryRouter([{ path: '*', element: <Routes>{renderModuleRoutes()}</Routes> }], {
    initialEntries: ['/firewall/gateways/a/rules'],
  });
  render(<RouterProvider router={router} />);
  await screen.findByText('gateway a rules');
  await user.type(screen.getByLabelText('Search'), 'wan');

  await act(() => router.navigate('/firewall/gateways/a/nat'));
  expect(await screen.findByText('gateway a nat')).toBeInTheDocument();
  expect(screen.getByLabelText('Search')).toHaveValue('wan');

  await act(() => router.navigate('/firewall/gateways/b/nat'));
  expect(await screen.findByText('gateway b nat')).toBeInTheDocument();
  expect(screen.getByLabelText('Search')).toHaveValue('');
});
