// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A search that filters a list tells screen readers how many items are left (WCAG 4.1.3), once typing pauses, and
 * says nothing before the search has been changed (data arriving after the first render also changes the count).
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, render, screen } from '@testing-library/react';
import { SearchBar } from '../search-bar';

beforeEach(() => vi.useFakeTimers());
afterEach(() => vi.useRealTimers());

describe('SearchBar result count', () => {
  it('stays quiet until the search changes, even when the count does', () => {
    const { rerender } = render(<SearchBar value="" onChange={() => {}} resultCount={0} />);
    rerender(<SearchBar value="" onChange={() => {}} resultCount={40} />);
    act(() => vi.advanceTimersByTime(1000));
    expect(screen.getByTestId('search-results-status')).toHaveTextContent('');
  });

  it('announces the count after a pause in typing', () => {
    const { rerender } = render(<SearchBar value="" onChange={() => {}} resultCount={40} />);
    rerender(<SearchBar value="co" onChange={() => {}} resultCount={12} />);
    act(() => vi.advanceTimersByTime(200));
    rerender(<SearchBar value="cor" onChange={() => {}} resultCount={3} />);
    act(() => vi.advanceTimersByTime(300));
    expect(screen.getByTestId('search-results-status')).toHaveTextContent('');
    act(() => vi.advanceTimersByTime(400));
    expect(screen.getByTestId('search-results-status')).toHaveTextContent('3 results');
  });

  it('says one result and no results', () => {
    const { rerender } = render(<SearchBar value="" onChange={() => {}} resultCount={40} />);
    rerender(<SearchBar value="a" onChange={() => {}} resultCount={1} />);
    act(() => vi.advanceTimersByTime(700));
    expect(screen.getByTestId('search-results-status')).toHaveTextContent('1 result');
    rerender(<SearchBar value="ax" onChange={() => {}} resultCount={0} />);
    act(() => vi.advanceTimersByTime(700));
    expect(screen.getByTestId('search-results-status')).toHaveTextContent('No results');
  });

  it('waits for a server search to finish, then reads its count', () => {
    const { rerender } = render(<SearchBar value="" onChange={() => {}} resultCount={500} />);
    rerender(<SearchBar value="core" onChange={() => {}} resultCount={500} resultsPending />);
    act(() => vi.advanceTimersByTime(2000));
    expect(screen.getByTestId('search-results-status')).toHaveTextContent('');
    rerender(<SearchBar value="core" onChange={() => {}} resultCount={7} />);
    act(() => vi.advanceTimersByTime(700));
    expect(screen.getByTestId('search-results-status')).toHaveTextContent('7 results');
  });

  it('does not repeat itself when a live refresh changes the count', () => {
    const { rerender } = render(<SearchBar value="" onChange={() => {}} resultCount={50} />);
    rerender(<SearchBar value="err" onChange={() => {}} resultCount={9} />);
    act(() => vi.advanceTimersByTime(700));
    expect(screen.getByTestId('search-results-status')).toHaveTextContent('9 results');
    rerender(<SearchBar value="err" onChange={() => {}} resultCount={11} />);
    act(() => vi.advanceTimersByTime(700));
    expect(screen.getByTestId('search-results-status')).toHaveTextContent('9 results');
  });

  it('has no status region when no count is given', () => {
    render(<SearchBar value="" onChange={() => {}} />);
    expect(screen.queryByTestId('search-results-status')).toBeNull();
  });
});
