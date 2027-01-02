// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { act, renderHook } from '@testing-library/react';
import { beforeEach, describe, expect, it } from 'vitest';
import { useSiteStore } from '@/stores/siteStore';
import { useSiteAtOpening } from '../useSiteAtOpening';

const [a, b, c] = ['a', 'b', 'c'].map((id) => ({ id, name: id.toUpperCase() }));
const { setSites, selectSite } = useSiteStore.getState();
const form = (open: boolean) => renderHook((props: { open: boolean }) => useSiteAtOpening(props.open), { initialProps: { open } });

describe('useSiteAtOpening', () => {
  beforeEach(() => {
    useSiteStore.setState({ sites: [a, b, c], selectedSiteId: 'a' });
  });

  it('keeps the removed site while the form is open, and lets it go when the form closes', () => {
    const { result, rerender } = form(true);
    act(() => setSites([b, c]));
    expect(result.current).toBe('a');
    act(() => setSites([b]));
    expect(result.current).toBe('a');
    rerender({ open: false });
    expect(result.current).toBeNull();
    rerender({ open: true });
    expect(result.current).toBeNull();
  });

  it('follows the site the user chooses beside an open form, also after the first one was removed', () => {
    const { result } = form(true);
    act(() => selectSite('b'));
    expect(result.current).toBe('b');
    act(() => selectSite(null));
    expect(result.current).toBeNull();
    act(() => selectSite('b'));
    act(() => setSites([a, c]));
    expect(result.current).toBe('b');
    act(() => selectSite('c'));
    expect(result.current).toBe('c');
  });

  it('gives a closed form the site of the header', () => {
    const { result } = form(false);
    act(() => setSites([b, c]));
    expect(result.current).toBeNull();
    act(() => selectSite('c'));
    expect(result.current).toBe('c');
  });
});
