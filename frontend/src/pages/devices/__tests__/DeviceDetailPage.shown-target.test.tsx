// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Each window writes to the target that was shown when it was opened: with the lists in another order, and without the target. */
import { windowsKeepTheirTarget } from '@/test-utils/shownTarget';
import DeviceDetailPage from '../DeviceDetailPage';

windowsKeepTheirTarget({ path: '/devices/dev-sw-hq-idf2-02/network', route: '/devices/:deviceId/:tab', page: <DeviceDetailPage /> }, ['dev-sw-hq-idf2-02'], [
  ['Reboot', 'Reboot'],
  ['More actions', 'Assign credential', 'Save'],
  ['More actions', 'Remove device', 'Delete'],
]);
