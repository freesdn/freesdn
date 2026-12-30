// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { createInstance } from 'i18next';
import { I18nextProvider } from 'react-i18next';
import esCommon from '../../../../public/locales/es/common.json';
import { describe, it, expect, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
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

describe('ErrorState for a function that is not offered', () => {
  const sentence = 'This version of the Omada controller does not offer this function';
  const notOffered = Object.assign(new Error('failed'), { isAxiosError: true, response: { status: 501, data: { error: { code: 501, message: sentence } } } });

  it.each(['default', 'compact', 'card'] as const)('gives the answer of the controller and no retry (%s)', (variant) => {
    render(<ErrorState variant={variant} message="Failed to load anomalies" error={notOffered} onRetry={() => undefined} />);
    expect(screen.getByRole('status')).toHaveTextContent('FreeSDN cannot read this from this version of the Omada controller.');
    expect(screen.queryByText('Failed to load anomalies')).toBeNull();
    expect(screen.queryByRole('alert')).toBeNull();
    expect(screen.queryByRole('button')).toBeNull();
  });

  it('says that one sentence in the language of the page, and any other as the server sent it', async () => {
    const es = createInstance();
    await es.init({ lng: 'es', defaultNS: 'common', resources: { es: { common: esCommon } }, interpolation: { escapeValue: false }, react: { useSuspense: false } });
    const { rerender } = render(<I18nextProvider i18n={es}><ErrorState error={notOffered} /></I18nextProvider>);
    expect(screen.getByRole('status')).toHaveTextContent('FreeSDN no puede leer esto de esta versión del controlador Omada.');
    const other = Object.assign(new Error('failed'), { isAxiosError: true, response: { status: 501, data: { error: { code: 501, message: 'The camera has no holiday schedule' } } } });
    rerender(<I18nextProvider i18n={es}><ErrorState error={other} /></I18nextProvider>);
    expect(screen.getByRole('status')).toHaveTextContent('The camera has no holiday schedule');
  });
});

describe('ErrorState in place of a whole page', () => {
  it('is the heading of the page and leads back to the list', () => {
    render(<MemoryRouter><ErrorState error={new Error('x')} back={{ label: 'Back to NVR list', to: '/cameras/nvrs' }} /></MemoryRouter>);
    expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('This page could not be loaded');
    expect(screen.getByRole('link', { name: 'Back to NVR list' })).toHaveAttribute('href', '/cameras/nvrs');
  });

  it('stays a second heading inside a page', () => {
    render(<ErrorState error={new Error('x')} />);
    expect(screen.queryByRole('heading', { level: 1 })).toBeNull();
    expect(screen.getByRole('heading', { level: 2 })).toHaveTextContent('Error');
    expect(screen.queryByRole('link')).toBeNull();
  });
});
