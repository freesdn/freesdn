// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Both Add device tabs asked for a "Port", but not the same one: Discover connects to the device's web API (an
 * NVR's web port, 80 by default; 31fbb78bc made the Hikvision adapter use it), while a manually added camera's port
 * is where its stream is read (RTSP, 554). Each field now says which port it is.
 */
import { describe, expect, it, vi } from 'vitest';
import { fireEvent, screen } from '@testing-library/react';
import { renderWithProviders } from '@/test-utils';
import { AddDeviceDialog } from '../AddDeviceDialog';

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    sitePickerQuery: { queryKey: ['sites', 'picker'], queryFn: async () => ({ data: { items: [], total: 0 } }) },
  };
});

describe('Add device ports', () => {
  it('names the web port when discovering and the RTSP port when adding by hand', async () => {
    renderWithProviders(<AddDeviceDialog open onOpenChange={vi.fn()} />);
    const web = await screen.findByRole('spinbutton', { name: 'Web port' });
    // A phone keyboard makes the first letter a capital: "admin" was sent as "Admin".
    expect(screen.getByLabelText('Username')).toHaveAttribute('autocapitalize', 'none');
    expect(web).toHaveValue(80);
    expect(screen.getByText(/web page, usually 80/)).toBeInTheDocument();

    const manual = screen.getByRole('tab', { name: /manual/i });
    fireEvent.mouseDown(manual);
    fireEvent.click(manual);
    const rtsp = await screen.findByRole('spinbutton', { name: 'RTSP port' });
    expect(rtsp).toHaveValue(554);
    expect(screen.getByLabelText('Username')).toHaveAttribute('autocapitalize', 'none');
    expect(screen.queryByRole('spinbutton', { name: 'Port' })).not.toBeInTheDocument();
    // A standalone camera's web API port is its own field, empty (not known) until the user knows it.
    const web2 = screen.getByPlaceholderText('Not set');
    expect(web2).toHaveValue(null);
    expect(screen.getByText(/Empty: 80 for Hikvision, otherwise the RTSP port/)).toBeInTheDocument();
  });
});
