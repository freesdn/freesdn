// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Each window writes to the target that was shown when it was opened: with the lists in another order, and without the target. */
import { demoIds } from '@/demo/identity';
import { windowsKeepTheirTarget } from '@/test-utils/shownTarget';
import AccessPointsPage from '../AccessPointsPage';

windowsKeepTheirTarget({ path: '/access-points', page: <AccessPointsPage />, site: demoIds.hq }, [demoIds.hq], [
  ['Actions for HQ-Lobby-AP-01', 'Forget', 'Forget'],
  ['Actions for HQ-Lobby-AP-01', 'Upgrade', 'Upgrade'],
  ['Actions for HQ-Lobby-AP-01', 'Reboot', 'Reboot'],
  ['Actions for HQ-Lobby-AP-01', 'Locate'],
]);

windowsKeepTheirTarget({ path: '/access-points/dev-ap-lobby/clients', route: '/access-points/:deviceId/:tab', page: <AccessPointsPage /> }, ['dev-ap-lobby'], [
  ['More actions', 'Locate (flash LED)'],
  ['More actions', 'Rename', 'Save'],
  ['More actions', 'Reboot', 'Reboot'],
  ['More actions', 'Forget device', 'Forget'],
]);
