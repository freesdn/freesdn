// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { describe, it, expect, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { EmptyState, ErrorState } from '../empty-state';

describe('EmptyState', () => {
  it('renders title + optional description', () => {
    render(<EmptyState title="No devices" description="Add a device to get started" />);
    expect(screen.getByText('No devices')).toBeInTheDocument();
    expect(screen.getByText('Add a device to get started')).toBeInTheDocument();
  });

  it('fires the primary action onClick', async () => {
    const onClick = vi.fn();
    const user = userEvent.setup();
    render(
      <EmptyState
        title="No devices"
        action={{ label: 'Add device', onClick }}
      />
    );
    await user.click(screen.getByRole('button', { name: /add device/i }));
    expect(onClick).toHaveBeenCalledOnce();
  });

  it('fires both primary and secondary action handlers', async () => {
    const primary = vi.fn();
    const secondary = vi.fn();
    const user = userEvent.setup();
    render(
      <EmptyState
        title="Empty"
        action={{ label: 'Primary', onClick: primary }}
        secondaryAction={{ label: 'Secondary', onClick: secondary }}
      />
    );
    await user.click(screen.getByRole('button', { name: 'Primary' }));
    await user.click(screen.getByRole('button', { name: 'Secondary' }));
    expect(primary).toHaveBeenCalledOnce();
    expect(secondary).toHaveBeenCalledOnce();
  });

  it('renders compact variant without action when none provided', () => {
    render(<EmptyState title="Nothing here" variant="compact" />);
    expect(screen.getByText('Nothing here')).toBeInTheDocument();
    expect(screen.queryByRole('button')).not.toBeInTheDocument();
  });
});

describe('ErrorState with the text of the page and the error', () => {
  const failed = (status: number, message: string) =>
    Object.assign(new Error('failed'), { isAxiosError: true, response: { status, data: { error: { code: status, message } } } });

  it.each([
    [403, 'Your account may not read this.', true],
    [503, 'The device is busy. Nothing was sent to it; try again in a few seconds.', true],
    [500, 'Internal server error', false],
    [502, 'Controller communication error', false],
  ])('after a %s it gives the reason of the server: %s', (status, message, shown) => {
    render(<ErrorState message="Failed to load the pools." error={failed(status, message)} />);
    expect(screen.getByRole('alert')).toHaveTextContent(shown ? message : 'Failed to load the pools.');
    expect(screen.getByRole('alert')).not.toHaveTextContent(shown ? 'Failed to load the pools.' : message);
  });

  it('keeps the text of the page when there is no error or no answer', () => {
    const { rerender } = render(<ErrorState message="Failed to load the pools." error={null} />);
    expect(screen.getByRole('alert')).toHaveTextContent('Failed to load the pools.');
    rerender(<ErrorState message="Failed to load the pools." error={new Error('Network Error')} />);
    expect(screen.getByRole('alert')).toHaveTextContent('Failed to load the pools.');
  });
});
