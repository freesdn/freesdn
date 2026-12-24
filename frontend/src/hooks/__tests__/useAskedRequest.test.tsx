// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A change the server asks about first (409 "confirmation_required") goes out unconfirmed, shows the question, and is
 * sent again, confirmed, only when the operator agrees. Any other refusal is final.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { AxiosError, type AxiosResponse, type InternalAxiosRequestConfig } from 'axios';

import { useAskedRequest } from '@/hooks/useAskedRequest';
import { api, gatewayApi, gatewayOrchApi } from '@/lib/api';
import type { Answer } from '@/lib/api/asked';
import { DeleteResourceDialog } from '@/pages/firewall/GatewayResourceDialogs';
import { renderWithProviders } from '@/test-utils';

const GW = '12345678-1234-4123-8123-123456789abc';
const refusal = (type: string | undefined, message: string, confirm_with?: string) => {
  const config = {} as InternalAxiosRequestConfig;
  return new AxiosError('x', 'ERR_BAD_REQUEST', config, {}, {
    status: 409, statusText: 'Conflict', headers: {}, config, data: { error: { code: 409, type, message, confirm_with } },
  } as AxiosResponse);
};
const QUESTION = 'This could cut FreeSDN off from this router: the rule lets it in. Nothing was written; send it again with confirmed=true to proceed';

function Page({ send, done }: { send: (confirmed: boolean, answer: Answer) => Promise<unknown>; done: (value: unknown) => void }) {
  const ask = useAskedRequest();
  return <button type="button" onClick={() => { ask(send).then((v) => done(v), (e) => done(`failed: ${(e as AxiosError).code}`)); }}>Change</button>;
}

const send = vi.fn();
const done = vi.fn();
beforeEach(() => { send.mockReset(); done.mockReset(); });
async function press() {
  const user = userEvent.setup();
  renderWithProviders(<Page send={send} done={done} />);
  await user.click(screen.getByRole('button', { name: 'Change' }));
  return user;
}

describe('a change the server asks about first', () => {
  it('goes through at once when there is no question', async () => {
    send.mockResolvedValue('written');
    await press();
    await waitFor(() => expect(done).toHaveBeenCalledWith('written'));
    expect(send.mock.calls).toEqual([[false, false]]);
  });

  it('shows the question without the part for API callers, and is sent again confirmed', async () => {
    send.mockRejectedValueOnce(refusal('confirmation_required', QUESTION)).mockResolvedValueOnce('written');
    const user = await press();
    const dialog = await screen.findByRole('alertdialog');
    expect(dialog).toHaveTextContent('the rule lets it in. Nothing was written.');
    expect(dialog).not.toHaveTextContent('confirmed=true');
    expect(send).toHaveBeenCalledTimes(1);
    await user.click(screen.getByRole('button', { name: 'Continue' }));
    await waitFor(() => expect(done).toHaveBeenCalledWith('written'));
    expect(send.mock.calls).toEqual([[false, false], [true, true]]);
  });

  it.each([
    // The field decides, whatever the text says (E1001).
    ['confirm_cut_off', QUESTION, 'cut_off'],
    ['confirmed', 'This could cut FreeSDN off from this router.', true],
    // An older server has no such field.
    [undefined, QUESTION, true],
    [undefined, 'This could cut FreeSDN off from this firewall.', 'cut_off'],
  ])('answers with the flag the reply names: %s', async (flag, text, answer) => {
    send.mockRejectedValueOnce(refusal('confirmation_required', text, flag)).mockResolvedValueOnce('written');
    const user = await press();
    await user.click(await screen.findByRole('button', { name: 'Continue' }));
    await waitFor(() => expect(done).toHaveBeenCalledWith('written'));
    expect(send.mock.calls[1]).toEqual([true, answer]);
  });

  it('is not sent again after a no, which is no failure', async () => {
    send.mockRejectedValue(refusal('confirmation_required', QUESTION));
    const user = await press();
    await user.click(await screen.findByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(done).toHaveBeenCalledWith(undefined));
    expect(send).toHaveBeenCalledTimes(1);
  });

  it('is asked too about a controller at a public address, a question that has no type', async () => {
    send.mockRejectedValueOnce(refusal(undefined, "This controller's host resolves to a PUBLIC address; its stored credentials would be sent there. Resubmit with confirm_public_host=true to allow a public-internet controller.")).mockResolvedValueOnce('written');
    const user = await press();
    const dialog = await screen.findByRole('alertdialog');
    expect(dialog).toHaveTextContent('its stored credentials would be sent there.');
    expect(dialog).not.toHaveTextContent(/Resubmit|confirm_public_host/);
    await user.click(screen.getByRole('button', { name: 'Continue' }));
    await waitFor(() => expect(done).toHaveBeenCalledWith('written'));
    expect(send.mock.calls).toEqual([[false, false], [true, true]]);
  });

  it.each([undefined, 'conflict'])('offers no way round a refusal of type %s', async (type) => {
    send.mockRejectedValue(refusal(type, 'This would cut FreeSDN off.'));
    await press();
    await waitFor(() => expect(done).toHaveBeenCalledWith('failed: ERR_BAD_REQUEST'));
    expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument();
    expect(send).toHaveBeenCalledTimes(1);
  });
});

describe('the requests of the gateway pages', () => {
  const sent: string[] = [];
  beforeEach(() => {
    sent.length = 0;
    api.defaults.adapter = async (config) => {
      sent.push(`${config.method} ${api.getUri(config).replace(/^.*\/firewall/, '')}`);
      return { data: {}, status: 200, statusText: 'OK', headers: {}, config };
    };
  });

  it('carry no confirmation unless the operator gave it', async () => {
    const calls = [
      (c?: boolean) => gatewayApi.pushRule('g', {} as never, c),
      (c?: boolean) => gatewayApi.updateFirewallRule('g', 'r', {}, c),
      (c?: boolean) => gatewayApi.deleteVendorRule('g', 'r', c),
      (c?: boolean) => gatewayApi.createAlias('g', {} as never, c),
      (c?: boolean) => gatewayApi.deleteAlias('g', 'a', c),
      (c?: boolean) => gatewayOrchApi.triggerDistribution({} as never, c),
      (c?: boolean) => gatewayOrchApi.retryDistribution('d', c),
      (c?: boolean) => gatewayOrchApi.rollbackDistribution('d', c),
    ];
    for (const call of calls) await call();
    expect(sent.filter((line) => line.includes('confirmed'))).toEqual([]);
    sent.length = 0;
    for (const call of calls) await call(true);
    expect(sent).toHaveLength(calls.length);
    expect(sent.filter((line) => !line.endsWith('confirmed=true'))).toEqual([]);
  });

  it('say for the changes that reload the rules of an OPNsense that it may start what it holds back', async () => {
    const calls = [
      (c?: boolean) => gatewayApi.createStaticRoute('g', {} as never, c),
      (c?: boolean) => gatewayApi.updateStaticRoute('g', 'r', {} as never, c),
      (c?: boolean) => gatewayApi.deleteStaticRoute('g', 'r', c),
      (c?: boolean) => gatewayApi.createWireGuardServer('g', {} as never, c),
      (c?: boolean) => gatewayApi.updateWireGuardServer('g', 's', {} as never, c),
      (c?: boolean) => gatewayApi.deleteWireGuardServer('g', 's', c),
      (c?: boolean) => gatewayApi.createWireGuardPeer('g', {} as never, c),
      (c?: boolean) => gatewayApi.updateWireGuardPeer('g', 'p', {} as never, c),
      (c?: boolean) => gatewayApi.deleteWireGuardPeer('g', 'p', c),
      (c?: boolean) => gatewayApi.createOpenVPNInstance('g', {} as never, c),
      (c?: boolean) => gatewayApi.updateOpenVPNInstance('g', 'o', {}, c),
      (c?: boolean) => gatewayApi.deleteOpenVPNInstance('g', 'o', c),
      (c?: boolean) => gatewayApi.createDHCPStaticMapping('g', {} as never, c),
      (c?: boolean) => gatewayApi.updateDHCPStaticMapping('g', 'm', {} as never, c),
      (c?: boolean) => gatewayApi.deleteDHCPStaticMapping('g', 'm', c),
      (c?: boolean) => gatewayApi.controlService('g', 'unbound', { action: 'restart' }, c),
      (c?: boolean) => gatewayApi.applyIPsecChanges('g', c),
      (c?: boolean) => gatewayApi.createSourceNATRule('g', {} as never, c),
      (c?: boolean) => gatewayApi.updateSourceNATRule('g', 'n', {}, c),
      (c?: boolean) => gatewayApi.deleteSourceNATRule('g', 'n', c),
      (c?: boolean) => gatewayApi.updateAlias('g', 'a', {} as never, c),
    ];
    for (const call of calls) await call();
    expect(sent.filter((line) => line.includes('confirm'))).toEqual([]);
    sent.length = 0;
    for (const call of calls) await call(true);
    expect(sent).toHaveLength(calls.length);
    expect(sent.filter((line) => !line.endsWith('?confirm_cut_off=true'))).toEqual([]);
  });

  // OPNsense's question names no flag of its own; the server keeps the answer in the record of the change.
  it.each([
    ['MikroTik', QUESTION, 'confirmed=true'],
    ['OPNsense', 'Nothing could put this change back. Make it only with another way in to the firewall.', 'confirm_cut_off=true'],
  ])('answer for a rule or an alias only what %s asked', async (_vendor, question, flag) => {
    const calls = [
      (a: Answer) => gatewayApi.pushRule('g', {} as never, a),
      (a: Answer) => gatewayApi.updateFirewallRule('g', 'r', {}, a),
      (a: Answer) => gatewayApi.deleteVendorRule('g', 'r', a),
      (a: Answer) => gatewayApi.createAlias('g', {} as never, a),
      (a: Answer) => gatewayApi.deleteAlias('g', 'a', a),
    ];
    send.mockImplementation(async (confirmed: boolean, answer: Answer) => {
      if (!confirmed) throw refusal('confirmation_required', question);
      for (const call of calls) await call(answer);
    });
    const user = await press();
    await user.click(await screen.findByRole('button', { name: 'Continue' }));
    await waitFor(() => expect(done).toHaveBeenCalled());
    expect(sent.map((line) => line.split('?')[1])).toEqual(calls.map(() => flag));
  });

  it('name the restart and the halt for what they are', async () => {
    await gatewayApi.rebootGateway('g');
    await gatewayApi.haltGateway('g', true);
    expect(sent).toEqual(['post /gateways/g/reboot?confirm=true', 'post /gateways/g/halt?confirm=true&confirm_cut_off=true']);
  });
});

describe('a gateway dialog', () => {
  it('stays open after a no, and closes after a yes', async () => {
    const user = userEvent.setup();
    const close = vi.fn();
    const remove = vi.fn(async (confirmed: boolean) => {
      if (!confirmed) throw refusal('confirmation_required', QUESTION);
      return { data: { success: true } };
    });
    renderWithProviders(
      <DeleteResourceDialog open onOpenChange={close} gatewayId={GW} resourceLabel="Rule" resourceName="Let FreeSDN in" deleteFn={remove} queryKeys={[]} />,
    );
    await user.click(screen.getByRole('button', { name: 'Delete' }));
    await user.click(await screen.findByRole('button', { name: 'Cancel', hidden: false }));
    await waitFor(() => expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument());
    expect(close).not.toHaveBeenCalled();
    expect(remove.mock.calls).toEqual([[false, false]]);

    await user.click(screen.getByRole('button', { name: 'Delete' }));
    await user.click(await screen.findByRole('button', { name: 'Continue' }));
    await waitFor(() => expect(close).toHaveBeenCalledWith(false));
    expect(remove.mock.calls).toEqual([[false, false], [false, false], [true, true]]);
  });
});
