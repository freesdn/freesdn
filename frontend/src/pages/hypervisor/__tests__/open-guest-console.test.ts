// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The guest console opened `vnc_auto.html` on the port of a VNC ticket. That port speaks VNC and serves no web page, so
 * the window stayed empty while the page said "Console opened", and the ticket stood in its address. It now opens
 * Proxmox's own console page, on the port of its web pages, where the person signs in themselves.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, expect, it, vi } from 'vitest';
import { guestConsoleUrl, openGuestConsole } from '../openGuestConsole';

const vm = { node: 'pve-1', vm_type: 'qemu', vmid: 100 };

afterEach(() => vi.restoreAllMocks());

it('is the console page of Proxmox, for a VM and for a container', () => {
  expect(guestConsoleUrl({ host: 'pve.example.test', port: 8006 }, vm))
    .toBe('https://pve.example.test:8006/?console=kvm&novnc=1&vmid=100&node=pve-1&resize=off');
  expect(guestConsoleUrl({ host: '2001:db8::5', port: 443 }, { ...vm, vm_type: 'lxc', node: 'a&b' }))
    .toBe('https://[2001:db8::5]:443/?console=lxc&novnc=1&vmid=100&node=a%26b&resize=off');
  expect(guestConsoleUrl({ host: 'pve.example.test', port: null }, vm)).toContain('https://pve.example.test:8006/?');
});

it('opens it in a window of its own, without a link back', () => {
  const child = { opener: {} as unknown, location: { replace: vi.fn() } };
  vi.spyOn(window, 'open').mockReturnValue(child as unknown as Window);
  expect(openGuestConsole({ host: 'pve.example.test', port: 8006 }, vm)).toBe('opened');
  expect(child.opener).toBeNull();
  expect(child.location.replace).toHaveBeenCalledWith(expect.stringContaining('?console=kvm&'));
});

it('says when the browser blocked the window or the address is not known', () => {
  const open = vi.spyOn(window, 'open').mockReturnValue(null);
  expect(openGuestConsole({ host: 'pve.example.test' }, vm)).toBe('blocked');
  open.mockClear();
  // Never the address FreeSDN itself is opened under: that is no Proxmox.
  expect(openGuestConsole({ host: null }, vm)).toBe('no-address');
  expect(openGuestConsole(undefined, vm)).toBe('no-address');
  expect(open).not.toHaveBeenCalled();
});

it('the Hypervisor page asks for no console ticket', () => {
  const page = readFileSync(join(__dirname, '..', 'HypervisorPage.tsx'), 'utf-8');
  expect(page).toContain('openGuestConsole(');
  expect(page).not.toMatch(/getConsoleProxy|vnc_auto/);
});
