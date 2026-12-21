// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Messages for zod checks that carry none of their own. A form field such as `port: z.coerce.number().int().min(1)
 * .max(65535)` used to show zod's default in every language ("Too big: expected number to be <=65535"). zod only asks
 * this for an issue whose schema gave no message, so every explicit message (and the errors:formMessages lookup that
 * translates them) keeps priority. Issues this does not know return undefined and keep zod's default.
 */
import { z } from 'zod';

type Translate = (key: string, options?: Record<string, unknown>) => string;

type Issue = {
  code?: string;
  origin?: string;
  expected?: string;
  format?: string;
  minimum?: number | bigint;
  maximum?: number | bigint;
  inclusive?: boolean;
  input?: unknown;
};

export function zodMessage(issue: Issue, t: Translate): string | undefined {
  const k = (key: string, options?: Record<string, unknown>) => t(`errors:zod.${key}`, options);
  switch (issue.code) {
    case 'invalid_type':
      if (issue.expected === 'int') return k('wholeNumber');
      if (issue.expected === 'number') return k('number');
      return issue.input === undefined ? k('required') : undefined;
    case 'too_small': {
      const minimum = String(issue.minimum);
      if (issue.origin === 'number' || issue.origin === 'bigint') {
        return issue.inclusive === false ? k('moreThan', { minimum }) : k('atLeast', { minimum });
      }
      if (issue.origin === 'string') return Number(issue.minimum) <= 1 ? k('required') : k('minLength', { minimum });
      if (issue.origin === 'array' || issue.origin === 'set') {
        return Number(issue.minimum) <= 1 ? k('atLeastOne') : k('minItems', { minimum });
      }
      return undefined;
    }
    case 'too_big': {
      const maximum = String(issue.maximum);
      if (issue.origin === 'number' || issue.origin === 'bigint') {
        return issue.inclusive === false ? k('lessThan', { maximum }) : k('atMost', { maximum });
      }
      if (issue.origin === 'string') return k('maxLength', { maximum });
      if (issue.origin === 'array' || issue.origin === 'set') return k('maxItems', { maximum });
      return undefined;
    }
    case 'invalid_format':
      if (issue.format === 'email') return k('email');
      if (issue.format === 'url') return k('url');
      return undefined;
    default:
      return undefined;
  }
}

/** Installs the messages for every zod schema; `t` is read at parse time, so they follow the current language. */
export function installZodMessages(t: Translate): void {
  z.config({ customError: (issue) => zodMessage(issue as Issue, t) });
}
