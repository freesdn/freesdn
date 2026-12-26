// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A module names in its manifest the permission without which the server refuses a page: the recorders are cameras.nvr,
 * which operators and viewers do not hold. They had the menu entry and a page that could only say "could not load".
 * The received logs are collector.logs.read, which viewers do not hold, and backups backup.view, which guests do not.
 */
import { Suspense, type ReactNode } from 'react';
import { render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, expect, it, vi } from 'vitest';

vi.mock('@/components/auth', async () => ({
  ProtectedRoute: (await vi.importActual<typeof import('@/components/auth/ProtectedRoute')>('@/components/auth/ProtectedRoute')).ProtectedRoute,
  ModuleGuard: ({ children }: { children: ReactNode }) => children,
}));
vi.mock('@/components/layout', () => ({ MainLayout: ({ children }: { children: ReactNode }) => children }));
vi.mock('@/pages/cameras/NVRListPage', () => ({ default: () => <p>Recorders</p> }));
vi.mock('@/pages/cameras/NVRDetailPage', () => ({ default: () => <p>Recorders</p> }));
vi.mock('@/pages/cameras/CamerasPage', () => ({ default: () => <p>Cameras</p> }));
vi.mock('@/pages/backups/BackupsPage', () => ({ default: () => <p>Backup list</p> }));
vi.mock('@/pages/storage-locations/StorageLocationsPage', () => ({ default: () => <p>Backup list</p> }));
vi.mock('@/pages/collector/CollectorPage', () => ({ default: () => <p>Received logs</p> }));
vi.mock('@/pages/collector/LogExplorerPage', () => ({ default: () => <p>Received logs</p> }));

import { useAuthStore } from '@/stores/authStore';
import { signInAs } from '@/pages/voip/__tests__/viewOnly';
import { renderModuleRoutes } from '../ModuleRoutes';

const before = useAuthStore.getState();
afterEach(() => useAuthStore.setState(before));

function openAs(role: string, permissions: string[], path: string) {
  signInAs(role, permissions);
  useAuthStore.setState({ isLoading: false, _isHydrated: true, _isAuthInitialized: true });
  render(
    <MemoryRouter initialEntries={[path]}>
      <Suspense fallback={null}>
        <Routes>
          {renderModuleRoutes()}
          <Route path="/unauthorized" element={<p>Not for you</p>} />
        </Routes>
      </Suspense>
    </MemoryRouter>,
  );
}

it.each(['/cameras/nvrs', '/cameras/nvrs/r-1', '/cameras/nvrs/r-1/storage'])('%s asks for cameras.nvr', async (path) => {
  openAs('operator', ['cameras.view', 'cameras.ptz'], path);
  expect(await screen.findByText('Not for you')).toBeInTheDocument();
});

it('opens the recorders for who holds it, and the other camera pages for everybody', async () => {
  openAs('site_admin', ['cameras.*'], '/cameras/nvrs');
  expect(await screen.findByText('Recorders')).toBeInTheDocument();
  openAs('viewer', ['cameras.view'], '/cameras');
  expect(await screen.findByText('Cameras')).toBeInTheDocument();
});

it.each(['/collector', '/collector/logs'])('%s asks for collector.logs.read', async (path) => {
  openAs('viewer', ['alert:read', 'event:read'], path);
  expect(await screen.findByText('Not for you')).toBeInTheDocument();
  openAs('operator', ['collector.logs.read'], path);
  expect(await screen.findByText('Received logs')).toBeInTheDocument();
});

it.each(['/backups', '/backups/schedules', '/backups/storage-locations'])('%s asks for backup.view', async (path) => {
  openAs('guest', ['device:read'], path);
  expect(await screen.findByText('Not for you')).toBeInTheDocument();
  openAs('viewer', ['backup.view'], path);
  expect(await screen.findByText('Backup list')).toBeInTheDocument();
});
