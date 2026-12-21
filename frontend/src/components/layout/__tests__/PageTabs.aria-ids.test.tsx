// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Screen reader pass of 2026-12-19: /network/vlans hides its alignment tab with one controller, but Radix still
 * rendered an empty panel for it, labelled by the trigger that was not there. Every aria-labelledby and
 * aria-controls on the tabs must name an element on the page.
 */
import { render } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { expect, it } from 'vitest';
import { PageTabs } from '../PageTabs';

const TABS = [
  { value: 'vlans', label: 'VLANs', content: <p>list</p> },
  { value: 'alignment', label: 'Alignment', hidden: true, content: <p>alignment</p> },
];

function dangling(container: HTMLElement) {
  return [...container.querySelectorAll('[aria-labelledby], [aria-controls]')].flatMap((el) =>
    ['aria-labelledby', 'aria-controls'].flatMap((a) => (el.getAttribute(a) ?? '').split(' ').filter(Boolean))
      .filter((id) => !document.getElementById(id)));
}

it.each([['/vlans', 'list'], ['/vlans/alignment', 'alignment']])('%s names only elements that exist', (url, shown) => {
  const { container, getByText } = render(
    <MemoryRouter initialEntries={[url]}>
      <Routes><Route path="/vlans/:tab?" element={<PageTabs tabs={TABS} basePath="/vlans" />} /></Routes>
    </MemoryRouter>,
  );
  expect(getByText(shown)).toBeInTheDocument();
  expect(dangling(container)).toEqual([]);
});
