// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** A click on the words beside a switch did nothing where the label was not linked to it, also where it had a hand cursor. */
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { expect, it, vi } from 'vitest';
import { Input } from '../input';
import { Label } from '../label';
import { Switch } from '../switch';

it('goes to the field with its own name', async () => {
  const user = userEvent.setup();
  const dhcp = vi.fn();
  const other = vi.fn();
  render(
    <div>
      <div><Label>Rule name <span>*</span></Label><Input aria-label="Rule name" /></div>
      <div>
        <Switch aria-label="Other" onCheckedChange={other} />
        <div><div><Label>DHCP server</Label><p>Help</p></div><Switch aria-label="DHCP server" onCheckedChange={dhcp} /></div>
      </div>
    </div>,
  );
  await user.click(screen.getByText('DHCP server'));
  expect(dhcp).toHaveBeenCalledTimes(1);
  expect(dhcp).toHaveBeenCalledWith(true);
  expect(other).not.toHaveBeenCalled();
  await user.click(screen.getByText('Rule name'));
  expect(screen.getByRole('textbox', { name: 'Rule name' })).toHaveFocus();
});

it('goes there also when it is linked to an id that nothing has, as a form label beside a picker', async () => {
  const user = userEvent.setup();
  render(<div><Label htmlFor="nothing">Site</Label><Input aria-label="Site" /></div>);
  await user.click(screen.getByText('Site'));
  expect(screen.getByRole('textbox', { name: 'Site' })).toHaveFocus();
});

it('leaves a heading and a disabled field alone, and turns a linked switch once', async () => {
  const user = userEvent.setup();
  const change = vi.fn();
  const linked = vi.fn();
  render(
    <>
      <div><Label>Status</Label><Switch aria-label="Maintenance" onCheckedChange={change} /></div>
      <div><Label>Mesh</Label><Switch aria-label="Mesh" disabled onCheckedChange={change} /></div>
      <div><Label htmlFor="x">Quiet hours</Label><Switch id="x" aria-label="Quiet hours" onCheckedChange={linked} /></div>
    </>,
  );
  await user.click(screen.getByText('Status'));
  await user.click(screen.getByText('Mesh'));
  expect(change).not.toHaveBeenCalled();
  await user.click(screen.getByText('Quiet hours'));
  expect(linked).toHaveBeenCalledTimes(1);
});
