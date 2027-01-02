// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Each tab stages its change on the UniFi controller that was shown when the form was filled in. */
import { demoIds } from '@/demo/identity';
import { windowsKeepTheirTarget } from '@/test-utils/shownTarget';
import UniFiControllerPage from '../UniFiControllerPage';

windowsKeepTheirTarget({ path: `/firewall/unifi/${demoIds.unifi}`, route: '/firewall/unifi/:id', page: <UniFiControllerPage /> }, [demoIds.unifi], [
  [/^Open pending changes panel/, /^Discard unifi/, 'Discard'],
  ['Block: br-lt-301', /^(Stage|Block)/],
  ['Networks', { fill: 'page' }, 'Stage VLAN create', 'Stage VLAN create'],
  ['DNS', { fill: 'page' }, 'Stage create', 'Stage'],
  ['Routing', { fill: 'page' }, 'Stage create', 'Stage'],
]);
