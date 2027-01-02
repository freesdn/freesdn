// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Each window writes to the target that was shown when it was opened: with the lists in another order, and without the target. */
import { windowsKeepTheirTarget } from '@/test-utils/shownTarget';
import PhoneDetailPage from '../PhoneDetailPage';

windowsKeepTheirTarget({ path: '/voip/phones/dev-phone-101', route: '/voip/phones/:id', page: <PhoneDetailPage /> }, ['dev-phone-101'], [
  ['Provision', 'Provision and reboot'],
]);
