// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN

/** Where a key means something else than the shortcuts of a camera wall: the arrows of a player move in its recording. */
const OWN_KEYS = 'input, textarea, select, video, [role="menu"], [role="listbox"], [role="combobox"], [role="tablist"], [role="slider"]';

export const hasOwnKeys = (target: EventTarget | null) => target instanceof Element && target.closest(OWN_KEYS) !== null;
