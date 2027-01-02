// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { expect, it } from 'vitest';
import { PageTabs } from '../PageTabs';

const tabs = [
  { value: 'vlans', label: 'VLANs', content: <p>list</p> },
  { value: 'alignment', label: 'Alignment', content: <p>compare</p> },
];

// /network/vlans with one controller showed a tab bar with the single tab "VLANs", under the page title "VLANs".
it('shows no tab bar when there is only one tab to open', () => {
  render(<MemoryRouter><PageTabs basePath="/network/vlans" tabs={[tabs[0]!, { ...tabs[1]!, hidden: true }]} /></MemoryRouter>);
  expect(screen.queryByRole('tab')).not.toBeInTheDocument();
  expect(screen.getByText('list')).toBeInTheDocument();
  // The panel is a stop of the Tab key; without the strip it had no name.
  expect(screen.getByRole('tabpanel', { name: 'VLANs' })).not.toHaveAttribute('aria-labelledby');
});

it('shows the tab bar as soon as there is a choice', () => {
  render(<MemoryRouter><PageTabs basePath="/network/vlans" tabs={tabs} /></MemoryRouter>);
  expect(screen.getAllByRole('tab').map((tab) => tab.textContent)).toEqual(['VLANs', 'Alignment']);
  expect(screen.getByRole('tabpanel', { name: 'VLANs' })).toBeInTheDocument();
});
