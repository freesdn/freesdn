// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A deleted automation rule keeps its run history: the run comes back with rule_id null and rule_name set to the
 * name it ran under. The history row used to slice rule_id for the short id, so one such row broke the whole list.
 */
import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import type { AutomationExecution } from '@/lib/api/types';
import { ExecutionRow } from '../AutomationPage';

vi.mock('react-i18next', () => ({ useTranslation: () => ({ t: (key: string) => key }) }));

const run = (over: Partial<AutomationExecution>): AutomationExecution => ({
  id: '0b6f2c1e-0000-4000-8000-000000000001',
  rule_id: '5d1e9a70-0000-4000-8000-000000000002',
  success: true,
  triggered_at: '2026-12-17T10:00:00Z',
  actions_executed: [],
  ...over,
});

const row = (execution: AutomationExecution, ruleName?: string) =>
  render(<table><tbody><ExecutionRow execution={execution} ruleName={ruleName} /></tbody></table>);

describe('execution history row', () => {
  it('shows the name a deleted rule ran under, marked deleted', () => {
    row(run({ rule_id: null, rule_name: 'Reboot stuck phones' }));
    expect(screen.getByText('Reboot stuck phones')).toBeInTheDocument();
    expect(screen.getByText('AutomationPage.executionRow.deletedRule')).toBeInTheDocument();
  });

  it('says "Deleted rule" when the name is not known either', () => {
    row(run({ rule_id: null, rule_name: null }));
    expect(screen.getByText('AutomationPage.executionRow.deletedRule')).toBeInTheDocument();
  });

  it('keeps the loaded rule name, and the short id otherwise, for a rule that still exists', () => {
    const { unmount } = row(run({}), 'Nightly backup');
    expect(screen.getByText('Nightly backup')).toBeInTheDocument();
    expect(screen.queryByText('AutomationPage.executionRow.deletedRule')).not.toBeInTheDocument();
    unmount();
    row(run({}));
    expect(screen.getByText('5d1e9a70…')).toBeInTheDocument();
  });
});
