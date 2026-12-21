// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Demo shape audit, 2026-12-19: the agent detail page printed agent_type as its raw key ("scanner") in every
 * language; the demo hid it by sending "daemon", which is a release package type, not an agent type (the reply's
 * enum is site, scanner, collector, gateway). The page uses the agents list's labels now.
 */
import { afterEach, beforeEach, expect, it } from 'vitest';
import { screen } from '@testing-library/react';
import { api } from '@/lib/api/client';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { renderWithProviders } from '@/test-utils';
import { AgentDetailPage } from '../AgentDetailPage';

const oldAdapter = api.defaults.adapter;
beforeEach(() => { api.defaults.adapter = demoAxiosAdapter; });
afterEach(() => { api.defaults.adapter = oldAdapter; });

it('names the agent type in the page language', async () => {
  renderWithProviders(<AgentDetailPage />, { initialPath: '/agents/agent-hq', routePath: '/agents/:id' });
  const type = await screen.findByText('Type');
  expect(type.nextElementSibling).toHaveTextContent(/^Scanner$/);
});
