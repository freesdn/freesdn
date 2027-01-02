// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Each window writes to the target that was shown when it was opened: with the lists in another order, and without the target. */
import { windowsKeepTheirTarget } from '@/test-utils/shownTarget';
import AgentDetailPage from '../AgentDetailPage';

windowsKeepTheirTarget({ path: '/agents/agent-branch/overview', route: '/agents/:id/:tab?', page: <AgentDetailPage /> }, ['agent-branch'], [
  ['Run scan now', 'Start scan'],
  ['Configure offline alerts', 'Save'],
]);
