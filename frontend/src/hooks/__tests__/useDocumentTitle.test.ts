// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { renderHook } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { BASE_DOCUMENT_TITLE, useDocumentTitle } from '../useDocumentTitle';

describe('useDocumentTitle', () => {
  it('puts the page title in front of the base title and restores it on unmount', () => {
    const { rerender, unmount } = renderHook(({ title }) => useDocumentTitle(title), {
      initialProps: { title: 'Devices' as string | undefined },
    });
    expect(document.title).toBe(`Devices · ${BASE_DOCUMENT_TITLE}`);
    rerender({ title: 'HQ-FW-01' });
    expect(document.title).toBe(`HQ-FW-01 · ${BASE_DOCUMENT_TITLE}`);
    rerender({ title: undefined });
    expect(document.title).toBe(BASE_DOCUMENT_TITLE);
    rerender({ title: 'Alerts' });
    unmount();
    expect(document.title).toBe(BASE_DOCUMENT_TITLE);
  });
});
