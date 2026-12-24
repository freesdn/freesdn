// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { z } from 'zod';

type Rules = (n: z.ZodCoercedNumber) => z.ZodType<number>;

/**
 * A number typed into a form. `z.coerce.number()` alone reads an emptied field as 0, so where 0 is allowed the form
 * saved a 0 nobody typed (an automation rule lost its cooldown). Here an emptied field is refused: "Enter a number".
 */
export const typedNumber = (rules: Rules) =>
  z.preprocess((v) => (typeof v === 'string' && v.trim() === '' ? NaN : v), rules(z.coerce.number()));

/** The same for a value that may be not set: an empty field is null. */
export const typedNumberOrNone = (rules: Rules) =>
  z.preprocess((v) => (typeof v === 'string' && v.trim() === '' ? null : v), rules(z.coerce.number()).nullable());
