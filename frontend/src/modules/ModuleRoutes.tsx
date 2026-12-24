// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN - Module Routes
 * 
 * Renders all module-provided routes with:
 *   - ProtectedRoute wrapper (auth check)
 *   - MainLayout wrapper (sidebar + header)
 *   - ModuleGuard (module enablement check)
 *   - React.Suspense (lazy loading fallback)
 * 
 * Usage in App.tsx:
 *   <ModuleRoutes />
 * 
 * This replaces the static per-module <Route> blocks.
 */
import { Fragment, Suspense, type ReactNode } from 'react';
import { Route, useParams } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { PageSkeleton } from '@/components/ui/page-skeleton';
import { ProtectedRoute, ModuleGuard } from '@/components/auth';
import { MainLayout } from '@/components/layout';
import { moduleManifests } from '@/modules';

/**
 * Fallback component shown while a lazy-loaded module page is loading.
 */
function ModuleLoadingFallback() {
  // A page-shaped skeleton rather than a centred spinner (and an untranslated
  // "Loading module…"): the layout does not jump when the page arrives.
  const { t } = useTranslation('common');
  return (
    <>
      <span className="sr-only" role="status">
        {t('loading')}
      </span>
      <PageSkeleton variant="list" />
    </>
  );
}

/**
 * A fresh page for each device. React Router keeps a page mounted when only its `:id` changes (a recent page in the
 * command palette, back and forward between two gateways), so one device's search, open dialog or half-filled form
 * stayed on the next device's page, where a dialog would act on the new id. Keyed by `id` only: a tab change keeps
 * the page.
 */
function KeyedByEntity({ children }: { children: ReactNode }) {
  const { id } = useParams();
  return <Fragment key={id ?? ''}>{children}</Fragment>;
}

/**
 * Returns an array of <Route> elements for every registered module.
 * 
 * Must be spread/called inside a <Routes> element:
 *   <Routes>
 *     {renderModuleRoutes()}
 *   </Routes>
 * 
 * React Router requires direct children of <Routes> to be <Route> or
 * <React.Fragment> elements · a wrapper component won't work.
 */
export function renderModuleRoutes() {
  return moduleManifests.flatMap((mod) =>
    mod.routes.map((route) => (
      <Route
        key={`${mod.id}:${route.path}`}
        path={route.path}
        element={
          <ProtectedRoute requiredPermissions={route.permission ? [route.permission] : undefined}>
            <MainLayout>
              <ModuleGuard moduleId={mod.id}>
                <Suspense fallback={<ModuleLoadingFallback />}>
                  <KeyedByEntity>
                    <route.component />
                  </KeyedByEntity>
                </Suspense>
              </ModuleGuard>
            </MainLayout>
          </ProtectedRoute>
        }
      />
    ))
  );
}
