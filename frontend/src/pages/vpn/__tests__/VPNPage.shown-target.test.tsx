// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Each window writes to the target that was shown when it was opened: with the lists in another order, and without the target. */
import { demoIds } from '@/demo/identity';
import { windowsKeepTheirTarget } from '@/test-utils/shownTarget';
import VPNPage from '../VPNPage';

windowsKeepTheirTarget({ path: '/vpn', page: <VPNPage />, site: demoIds.hq }, [demoIds.hq], [
  ['Disconnect: HQ to Branch (wg0)', 'Disconnect'],
  ['Edit connection: HQ to Branch (wg0)', 'Update connection'],
  ['Delete connection: HQ to Branch (wg0)', 'Delete'],
  ['Disconnect: HQ to Datacenter (wg1)', 'Disconnect'],
  ['Disconnect: Branch to Datacenter (wg2)', 'Disconnect'],
  ['Disconnect: Tailscale (admin tailnet)', 'Disconnect'],
  ['Disconnect: NetBird (hypervisor mesh)', 'Disconnect'],
]);
