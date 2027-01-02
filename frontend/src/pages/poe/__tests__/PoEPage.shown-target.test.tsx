// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Each window writes to the target that was shown when it was opened: with the lists in another order, and without the target. */
import { demoIds } from '@/demo/identity';
import { windowsKeepTheirTarget } from '@/test-utils/shownTarget';
import PoEPage from '../PoEPage';

windowsKeepTheirTarget({ path: '/poe/ports', route: '/poe/:tab', page: <PoEPage />, site: demoIds.hq }, [demoIds.hq], [
  ['Actions for Omada OC300 Controller HQ-Core-SW-01', 'Disable PoE'],
  ['Actions for Omada OC300 Controller HQ-Core-SW-01', 'Power cycle'],
  ['Actions for Omada OC300 Controller HQ-Core-SW-01', 'Configure', 'PoE enabled', 'Save changes'],
  ['Actions for Spare HQ-Core-SW-01', 'Enable PoE'],
]);
