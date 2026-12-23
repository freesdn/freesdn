// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * AccessModeStep: "Monitor only" is a safety choice, so it has to be in force
 * on the server before the wizard goes on to the step that adds controllers.
 */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { AccessModeStep } from '@/pages/setup/steps/AccessModeStep';
import { useSetupStore } from '@/stores/setupStore';
import { systemApi } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';

const getMode = vi.spyOn(systemApi, 'getAdapterReadOnly');
const setMode = vi.spyOn(systemApi, 'setAdapterReadOnly');

type Reply = Awaited<ReturnType<typeof systemApi.getAdapterReadOnly>>;
const reply = (data: Record<string, unknown>) => ({ data }) as unknown as Reply;

const OFF = { read_only: false, env_read_only: false, setting_read_only: null, enforced_by: 'none', can_disable: true };
const ON = { read_only: true, env_read_only: false, setting_read_only: true, enforced_by: 'setting', can_disable: true };
const ENV = { read_only: true, env_read_only: true, setting_read_only: null, enforced_by: 'environment', can_disable: false };

beforeEach(() => {
  useSetupStore.getState().reset();
  getMode.mockReset().mockResolvedValue(reply(OFF));
  setMode.mockReset().mockResolvedValue(reply(ON));
});

async function ready() {
  const button = screen.getByRole('button', { name: /continue/i });
  await waitFor(() => expect(button).toBeEnabled());
  return button;
}

describe('AccessModeStep', () => {
  it('switches read-only on when Monitor only is confirmed, and waits for the answer', async () => {
    const user = userEvent.setup();
    const onNext = vi.fn();
    let answer: (value: Reply) => void = () => {};
    setMode.mockReturnValue(new Promise<Reply>((resolve) => { answer = resolve; }));
    renderWithProviders(<AccessModeStep onNext={onNext} onPrevious={vi.fn()} />);

    const next = await ready();
    await user.click(screen.getByRole('radio', { name: /monitor only/i }));
    await user.click(next);

    expect(setMode).toHaveBeenCalledTimes(1);
    expect(setMode).toHaveBeenCalledWith(true);
    expect(onNext).not.toHaveBeenCalled();

    answer(reply(ON));
    await waitFor(() => expect(onNext).toHaveBeenCalledTimes(1));
    expect(useSetupStore.getState().accessMode).toBe('monitor');
  });

  it('stays on the step and says the install can still change devices when the switch fails', async () => {
    const user = userEvent.setup();
    const onNext = vi.fn();
    setMode.mockRejectedValue({
      response: { status: 503, data: { detail: 'Could not save the setting: the database is unavailable.' } },
    });
    renderWithProviders(<AccessModeStep onNext={onNext} onPrevious={vi.fn()} />);

    const next = await ready();
    await user.click(screen.getByRole('radio', { name: /monitor only/i }));
    await user.click(next);

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent(/can still change devices/i);
    expect(alert).toHaveTextContent(/the database is unavailable/i);
    expect(onNext).not.toHaveBeenCalled();
    expect(useSetupStore.getState().accessMode).toBe('manage');
  });

  it('stays on the step when the server answers but is not read-only', async () => {
    const user = userEvent.setup();
    const onNext = vi.fn();
    setMode.mockResolvedValue(reply(OFF));
    renderWithProviders(<AccessModeStep onNext={onNext} onPrevious={vi.fn()} />);

    const next = await ready();
    await user.click(screen.getByRole('radio', { name: /monitor only/i }));
    await user.click(next);

    expect(await screen.findByRole('alert')).toHaveTextContent(/can still change devices/i);
    expect(onNext).not.toHaveBeenCalled();
  });

  it('sends nothing for Manage', async () => {
    const user = userEvent.setup();
    const onNext = vi.fn();
    renderWithProviders(<AccessModeStep onNext={onNext} onPrevious={vi.fn()} />);

    await user.click(await ready());

    expect(onNext).toHaveBeenCalledTimes(1);
    expect(setMode).not.toHaveBeenCalled();
    expect(useSetupStore.getState().accessMode).toBe('manage');
  });

  it.each([
    ['the server setting', ENV, /ADAPTER_READ_ONLY/],
    ['an earlier choice', ON, /already on/i],
  ])('does not offer Manage while %s keeps read-only on', async (_name, state, text) => {
    const user = userEvent.setup();
    const onNext = vi.fn();
    getMode.mockResolvedValue(reply(state));
    renderWithProviders(<AccessModeStep onNext={onNext} onPrevious={vi.fn()} />);

    const next = await ready();
    const manage = screen.getByRole('radio', { name: /^manage/i });
    expect(manage).toHaveAttribute('aria-disabled', 'true');
    expect(screen.getByRole('radio', { name: /monitor only/i })).toBeChecked();
    expect(screen.getByText(text)).toBeInTheDocument();

    await user.click(manage);
    expect(manage).not.toBeChecked();
    await user.click(next);

    expect(onNext).toHaveBeenCalledTimes(1);
    expect(setMode).not.toHaveBeenCalled();
    expect(useSetupStore.getState().accessMode).toBe('monitor');
  });

  it('says so when the current mode cannot be read', async () => {
    getMode.mockRejectedValue(new Error('offline'));
    renderWithProviders(<AccessModeStep onNext={vi.fn()} onPrevious={vi.fn()} />);
    expect(await screen.findByText(/could not check whether read-only mode is on/i)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /retry/i })).toBeInTheDocument();
  });
});
