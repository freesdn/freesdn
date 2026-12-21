// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Every form control pointed aria-describedby at its item's description id, whether the item showed a description
 * or not, so most fields named an id that was not on the page (the keyboard and screen-reader pass of 2026-12-19
 * found it in every form dialog). A control now names only the description and error message that exist.
 */
import { zodResolver } from '@hookform/resolvers/zod';
import { render, screen, waitFor } from '@testing-library/react';
import { useEffect } from 'react';
import { useForm } from 'react-hook-form';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { Form, FormControl, FormDescription, FormField, FormItem, FormLabel, FormMessage } from '../form';

const schema = z.object({ name: z.string().min(1, 'Enter a name') });

function Field({ description, invalid }: { description?: boolean; invalid?: boolean }) {
  const form = useForm<z.infer<typeof schema>>({ resolver: zodResolver(schema), defaultValues: { name: '' } });
  useEffect(() => {
    if (invalid) void form.trigger('name');
  }, [form, invalid]);
  return (
    <Form {...form}>
      <FormField
        control={form.control}
        name="name"
        render={({ field }) => (
          <FormItem>
            <FormLabel>Name</FormLabel>
            <FormControl>
              <input {...field} />
            </FormControl>
            {description && <FormDescription>Shown in lists.</FormDescription>}
            <FormMessage />
          </FormItem>
        )}
      />
    </Form>
  );
}

const ids = (el: HTMLElement) => (el.getAttribute('aria-describedby') ?? '').split(/\s+/).filter(Boolean);

describe('FormControl aria-describedby', () => {
  it('names nothing when the item has no description and no error', () => {
    render(<Field />);
    expect(screen.getByLabelText('Name')).not.toHaveAttribute('aria-describedby');
  });

  it('names the description when there is one', () => {
    render(<Field description />);
    const input = screen.getByLabelText('Name');
    expect(ids(input)).toHaveLength(1);
    expect(document.getElementById(ids(input)[0])).toHaveTextContent('Shown in lists.');
  });

  it('names only ids on the page once there is an error', async () => {
    render(<Field invalid />);
    const input = screen.getByLabelText('Name');
    await waitFor(() => expect(input).toHaveAttribute('aria-invalid', 'true'));
    expect(ids(input)).toHaveLength(1);
    expect(document.getElementById(ids(input)[0])).toHaveTextContent('Enter a name');
  });
});
