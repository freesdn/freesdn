// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Each window writes to the target that was shown when it was opened: with the lists in another order, and without the target. */
import { demoIds } from '@/demo/identity';
import { windowsKeepTheirTarget } from '@/test-utils/shownTarget';
import PhonesListPage from '../PhonesListPage';

windowsKeepTheirTarget({ path: '/voip/phones', page: <PhonesListPage />, site: demoIds.hq }, [demoIds.hq], [
  ['Add phone', 'Add phone'],
  ['Actions for Office Manager 102', 'Re-provision', 'Provision and reboot'],
  ['Actions for Office Manager 102', 'Decommission', 'Decommission phone'],
  [{ tick: /^Select (?!all)/ }, 'Connect', /^Connect/],
  [{ tick: /^Select (?!all)/ }, 'Reboot', /^Reboot/],
]);
