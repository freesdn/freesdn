// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { describe, expect, it } from 'vitest';
import { act, render, screen } from '@testing-library/react';
import type { ReactNode } from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import { MemoryRouter, Route, Routes, useLocation, useNavigate, useParams } from 'react-router-dom';
import { RouteSnapshot } from '../RouteSnapshot';

/**
 * A page fading out read the NEW address: a site page saw no site id and redirected every link out of it to the
 * site list. RouteSnapshot keeps the leaving page on the address it was shown for.
 */
function run(snapshot: boolean) {
  const seen: string[] = [];
  function SitePage() {
    const { siteId } = useParams();
    seen.push(siteId ?? 'none');
    const navigate = useNavigate();
    return <button onClick={() => navigate('/agents/a1')}>open agent</button>;
  }
  function Layout({ children }: { children: ReactNode }) {
    const location = useLocation();
    return (
      <AnimatePresence mode="wait">
        <motion.div key={location.pathname.split('/')[1]} exit={{ opacity: 0 }} transition={{ duration: 0.05 }}>
          {snapshot ? <RouteSnapshot>{children}</RouteSnapshot> : children}
        </motion.div>
      </AnimatePresence>
    );
  }
  render(
    <MemoryRouter initialEntries={['/sites/s1']}>
      <Routes>
        <Route path="/sites/:siteId" element={<Layout><SitePage /></Layout>} />
        <Route path="/agents/:id" element={<Layout><p>agent page</p></Layout>} />
      </Routes>
    </MemoryRouter>,
  );
  return seen;
}

describe('RouteSnapshot', () => {
  it('a leaving page keeps its own params', async () => {
    const seen = run(true);
    await act(async () => screen.getByRole('button', { name: 'open agent' }).click());
    expect(await screen.findByText('agent page')).toBeInTheDocument();
    expect(seen).not.toContain('none');
  });

  it('without it the leaving page reads the new address (the bug)', async () => {
    const seen = run(false);
    await act(async () => screen.getByRole('button', { name: 'open agent' }).click());
    expect(await screen.findByText('agent page')).toBeInTheDocument();
    expect(seen).toContain('none');
  });
});
