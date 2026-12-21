// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A shaper rule targets a pipe or a queue, never both. The rules table showed them as two columns, one always "-",
 * which with Direction pushed Enabled under the pinned actions at 1440. One "Pipe or queue" column names which.
 */
import { describe, expect, it } from 'vitest';
import { screen, within } from '@testing-library/react';
import { renderWithProviders } from '@/test-utils';
import { GatewayShaperTab } from '../GatewayShaperTab';

const pipe = { uuid: 'p1', description: 'Guest uplink' };
const queue = { uuid: 'q1', description: 'Guest fair share', pipe: 'p1' };
const rule = (description: string, target: Record<string, string>) => ({
  uuid: `r-${description}`, description, interface: 'guest', protocol: 'ip', source: 'any', destination: 'any', direction: 'both', enabled: true,
  target_pipe: '', target_queue: '', ...target,
});

describe('shaper rules table', () => {
  it('names a rule target as a pipe or a queue in one column', () => {
    renderWithProviders(
      <GatewayShaperTab shaperPipes={[pipe]} shaperLoading={false} shaperQueues={[queue]}
        shaperRules={[rule('Downloads', { target_queue: 'q1' }), rule('Uploads', { target_pipe: 'p1' })]} />,
    );
    expect(screen.getAllByRole('columnheader', { name: /Pipe or queue/ })).toHaveLength(1);
    expect(within(screen.getByText('Downloads').closest('tr')!).getByText('Queue: Guest fair share')).toBeInTheDocument();
    expect(within(screen.getByText('Uploads').closest('tr')!).getByText('Pipe: Guest uplink')).toBeInTheDocument();
  });
});
