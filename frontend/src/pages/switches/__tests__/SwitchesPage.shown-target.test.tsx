// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Each window writes to the target that was shown when it was opened: with the lists in another order, and without the target. */
import { demoIds } from '@/demo/identity';
import { windowsKeepTheirTarget } from '@/test-utils/shownTarget';
import SwitchesPage from '../SwitchesPage';

windowsKeepTheirTarget({ path: '/switches/dev-sw-core/profiles', route: '/switches/:deviceId/:tab', page: <SwitchesPage />, site: demoIds.hq }, [demoIds.hq], [
  ['Create profile', 'Create'],
]);

windowsKeepTheirTarget({ path: '/switches/dev-sw-hq-idf3-02/ports', route: '/switches/:deviceId/:tab', page: <SwitchesPage /> }, ['dev-sw-hq-idf3-02'], [
  ['1', 'Flow control', 'Save changes'],
  ['Actions for Port 1', 'Disable PoE'],
  ['Actions for Port 1', 'PoE power cycle'],
]);
