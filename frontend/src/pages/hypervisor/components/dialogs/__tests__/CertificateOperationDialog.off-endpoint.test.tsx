// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A certificate change on a node FreeSDN does not connect to ends "Outcome unverified" and holds later Proxmox writes
 * until it is marked resolved, and Proxmox may refuse that node's reads (596) for up to a minute afterwards (main
 * agent, lab run 2026-12-08). Until then the dialog said neither; the review and the receipt now say both, and only
 * for such a node.
 */
import { beforeEach, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { AxiosHeaders } from 'axios';
import { CertificateOperationDialog } from '../CertificateOperationDialog';
import { hypervisorApi } from '@/lib/api';
import { useUIStore } from '@/stores';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', () => ({ hypervisorApi: { reviewCertificate: vi.fn(), uploadCustomCertificate: vi.fn(), deleteCustomCertificate: vi.fn(), renewAcmeCertificate: vi.fn() } }));
const ok = <T,>(data: T) => ({ data, status: 202, statusText: 'Accepted', headers: {}, config: { headers: new AxiosHeaders() } });
const review = (endpoint: string) => ({ expected_digest: 'a'.repeat(64), snapshot: { action: 'delete' as const, node: 'pve2', endpoint_node: endpoint, overwrite: false, restart: false, acme_force: false, expected_domains: [], inventory: {}, candidate: null } });

beforeEach(() => {
  vi.resetAllMocks(); useUIStore.setState({ readOnlyMode: false });
  vi.mocked(hypervisorApi.deleteCustomCertificate).mockResolvedValue(ok({ action: 'delete', target: 'pve2', request_id: 'id', change_id: 'receipt', status: 'applied', message: 'Recorded', provider_task: { status: 'unknown' } }));
});

async function run(endpoint: string) {
  vi.mocked(hypervisorApi.reviewCertificate).mockResolvedValue(ok(review(endpoint)));
  const user = userEvent.setup();
  renderWithProviders(<CertificateOperationDialog controllerId="controller" node="pve2" action="delete" onClose={vi.fn()} onTracked={vi.fn()} />);
  await user.click(screen.getByRole('button', { name: 'Validate and review' }));
  await user.type(await screen.findByLabelText('Type the exact node to confirm: pve2'), 'pve2');
  return user;
}

it('says a change on a node other than the endpoint ends unverified and holds later writes', async () => {
  const user = await run('pve1');
  expect(screen.getByText(/pve2 is not the node FreeSDN connects to \(pve1\)/)).toHaveTextContent('mark it resolved in Pending changes');
  await user.click(screen.getByRole('button', { name: 'Submit reviewed certificate change' }));
  expect(await screen.findByText(/Proxmox may refuse reads of pve2/)).toBeInTheDocument();
});

it('says neither for the endpoint node itself', async () => {
  const user = await run('pve2');
  expect(screen.queryByText(/is not the node FreeSDN connects to/)).toBeNull();
  await user.click(screen.getByRole('button', { name: 'Submit reviewed certificate change' }));
  await screen.findByText(/Acceptance does not prove activation/);
  expect(screen.queryByText(/Proxmox may refuse reads/)).toBeNull();
});
