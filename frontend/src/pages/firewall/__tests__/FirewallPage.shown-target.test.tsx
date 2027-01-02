// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Each window writes to the target that was shown when it was opened: with the lists in another order, and without the target. */
import { demoIds } from '@/demo/identity';
import { windowsKeepTheirTarget } from '@/test-utils/shownTarget';
import FirewallPage from '../FirewallPage';

windowsKeepTheirTarget({ path: '/firewall/gateways', route: '/firewall/*', page: <FirewallPage />, site: demoIds.hq }, [demoIds.opnsense, demoIds.hq], [
  ['Add gateway', 'Add gateway'],
  ['Add gateway', 'Test connection'],
  ['Actions for HQ Edge (OPNsense CARP pair)', 'Delete', 'Delete gateway'],
  ['Actions for HQ Edge (OPNsense CARP pair)', 'Test connection'],
  ['Actions for HQ Edge (OPNsense CARP pair)', 'Sync now'],
  ['Actions for HQ Edge (OPNsense CARP pair)', 'Edit gateway', 'Save changes'],
  ['Actions for HQ Edge (OPNsense CARP pair)', 'Edit gateway', 'Test connection'],
]);
