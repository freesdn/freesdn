// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** In a form the picker dropped the id it was given: a click on its label did nothing, its error message was not read. */
import type { AxiosResponse } from 'axios';
import { screen } from '@testing-library/react';
import { useForm } from 'react-hook-form';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { Form, FormControl, FormField, FormItem, FormLabel, FormMessage } from '@/components/ui/form';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import { ScopeTargetSelect } from '../ScopeTargetSelect';

const oldAdapter = api.defaults.adapter;
beforeEach(() => {
  api.defaults.adapter = async (config): Promise<AxiosResponse> =>
    ({ config, data: { items: [{ id: 's1', name: 'Branch office' }], total: 1 }, status: 200, statusText: 'OK', headers: {} });
});
afterEach(() => { api.defaults.adapter = oldAdapter; });

// One object: a new one with every render would start the next render.
const FORM = { defaultValues: { site_id: '' }, errors: { site_id: { type: 'required', message: 'Choose a site first' } } } as const;

function SiteForm() {
  const form = useForm<{ site_id: string }>(FORM);
  return (
    <Form {...form}>
      <FormField
        control={form.control}
        name="site_id"
        render={({ field }) => (
          <FormItem>
            <FormLabel>Where it applies</FormLabel>
            <FormControl>
              <ScopeTargetSelect kind="site" value={field.value} onChange={field.onChange} label="Where it applies" />
            </FormControl>
            <FormMessage />
          </FormItem>
        )}
      />
    </Form>
  );
}

it('is the field its label and its error message belong to', async () => {
  renderWithProviders(<SiteForm />);
  const picker = await screen.findByRole('combobox', { name: 'Where it applies' });
  expect((screen.getByText('Where it applies', { selector: 'label' }) as HTMLLabelElement).control).toBe(picker);
  expect(picker).toHaveAccessibleDescription('Choose a site first');
  expect(picker).toHaveAttribute('aria-invalid', 'true');
});
