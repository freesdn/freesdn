// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { describe, it, expect, vi } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { z } from 'zod';
import { FormDialog } from '../form-dialog';
import { FormControl, FormField, FormItem, FormLabel, FormMessage } from '../form';
import { Input } from '../input';

const schema = z.object({
  name: z.string().min(1, 'Name is required'),
  port: z.coerce.number().int().positive('Port must be positive'),
});

type FormValues = z.infer<typeof schema>;

function Harness({
  open = true,
  onSubmit = vi.fn(),
  onOpenChange = vi.fn(),
  defaultValues = { name: '', port: 443 } as Partial<FormValues>,
}: {
  open?: boolean;
  onSubmit?: (values: FormValues) => Promise<void> | void;
  onOpenChange?: (open: boolean) => void;
  defaultValues?: Partial<FormValues>;
}) {
  return (
    <FormDialog<FormValues>
      open={open}
      onOpenChange={onOpenChange}
      title="Add controller"
      description="Register a new controller"
      schema={schema}
      defaultValues={defaultValues as FormValues}
      onSubmit={onSubmit}
      submitLabel="Create"
    >
      {(form) => (
        <>
          <FormField
            control={form.control}
            name="name"
            render={({ field }) => (
              <FormItem>
                <FormLabel>Name</FormLabel>
                <FormControl>
                  <Input placeholder="My controller" {...field} />
                </FormControl>
                <FormMessage />
              </FormItem>
            )}
          />
          <FormField
            control={form.control}
            name="port"
            render={({ field }) => (
              <FormItem>
                <FormLabel>Port</FormLabel>
                <FormControl>
                  <Input type="number" {...field} />
                </FormControl>
                <FormMessage />
              </FormItem>
            )}
          />
        </>
      )}
    </FormDialog>
  );
}

describe('FormDialog', () => {
  it('renders the title, description, fields, and footer buttons', () => {
    render(<Harness />);
    expect(screen.getByText('Add controller')).toBeInTheDocument();
    expect(screen.getByText('Register a new controller')).toBeInTheDocument();
    expect(screen.getByLabelText(/name/i)).toBeInTheDocument();
    expect(screen.getByLabelText(/port/i)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Create' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Cancel' })).toBeInTheDocument();
  });

  it('shows zod validation errors when fields are invalid', async () => {
    const onSubmit = vi.fn();
    const user = userEvent.setup();
    render(<Harness onSubmit={onSubmit} />);
    await user.click(screen.getByRole('button', { name: 'Create' }));
    expect(await screen.findByText('Name is required')).toBeInTheDocument();
    expect(onSubmit).not.toHaveBeenCalled();
  });

  it('calls onSubmit with parsed values when fields are valid', async () => {
    const onSubmit = vi.fn();
    const user = userEvent.setup();
    render(<Harness onSubmit={onSubmit} defaultValues={{ name: '', port: 443 }} />);
    await user.type(screen.getByLabelText(/name/i), 'my-controller');
    await user.click(screen.getByRole('button', { name: 'Create' }));
    await waitFor(() => expect(onSubmit).toHaveBeenCalledOnce());
    const [values] = onSubmit.mock.calls[0];
    expect(values).toEqual({ name: 'my-controller', port: 443 });
  });

  it('shows server error banner when onSubmit throws', async () => {
    const onSubmit = vi.fn().mockRejectedValue(new Error('Backend says no'));
    const user = userEvent.setup();
    render(<Harness onSubmit={onSubmit} defaultValues={{ name: 'x', port: 1 }} />);
    await user.click(screen.getByRole('button', { name: 'Create' }));
    // An alert, so it is read out: the focus stays on the button below it.
    expect(await screen.findByRole('alert')).toHaveTextContent('Backend says no');
  });

  it('extracts axios-style detail field from a server error', async () => {
    const onSubmit = vi.fn().mockRejectedValue({
      response: { data: { detail: 'Controller name already exists' } },
    });
    const user = userEvent.setup();
    render(<Harness onSubmit={onSubmit} defaultValues={{ name: 'dup', port: 80 }} />);
    await user.click(screen.getByRole('button', { name: 'Create' }));
    expect(await screen.findByText('Controller name already exists')).toBeInTheDocument();
  });

  it('shows the standardized backend conflict message instead of the HTTP wrapper', async () => {
    const onSubmit = vi.fn().mockRejectedValue(Object.assign(new Error('Request failed with status code 400'), {
      response: { data: { error: { message: 'Multiple matching VPN profiles; select a profile' } } },
    }));
    const user = userEvent.setup();
    render(<Harness onSubmit={onSubmit} defaultValues={{ name: 'profile', port: 1194 }} />);
    await user.click(screen.getByRole('button', { name: 'Create' }));
    expect(await screen.findByText('Multiple matching VPN profiles; select a profile')).toBeInTheDocument();
    expect(screen.queryByText('Request failed with status code 400')).not.toBeInTheDocument();
  });

  it('preserves field details from a standardized validation response', async () => {
    const onSubmit = vi.fn().mockRejectedValue({
      response: { data: { error: { message: 'Validation error', details: [
        { field: 'body.port', message: 'must be between 1 and 65535', type: 'value_error' },
      ] } } },
    });
    const user = userEvent.setup();
    render(<Harness onSubmit={onSubmit} defaultValues={{ name: 'profile', port: 70000 }} />);
    await user.click(screen.getByRole('button', { name: 'Create' }));
    expect(await screen.findByText('port: must be between 1 and 65535')).toBeInTheDocument();
  });

  it('puts each 422 field message under its own input', async () => {
    const onSubmit = vi.fn().mockRejectedValue({
      response: {
        status: 422,
        data: {
          error: {
            code: 422,
            message: 'Validation error',
            details: [
              { field: 'body.name', message: 'Value error, name already in use', type: 'value_error' },
              { field: 'body.unknown_field', message: 'Extra inputs are not permitted', type: 'extra_forbidden' },
            ],
          },
        },
      },
    });
    const user = userEvent.setup();
    render(<Harness onSubmit={onSubmit} defaultValues={{ name: 'core-sw', port: 22 }} />);
    await user.click(screen.getByRole('button', { name: 'Create' }));
    // The banner lists everything; the field the form knows gets its own message.
    expect(
      await screen.findByText('name: name already in use; unknown_field: Extra inputs are not permitted'),
    ).toBeInTheDocument();
    expect(screen.getByText('name already in use')).toBeInTheDocument();
    expect(screen.getByLabelText(/name/i)).toHaveAttribute('aria-invalid', 'true');
  });

  it('calls onOpenChange(false) when Cancel is clicked', async () => {
    const onOpenChange = vi.fn();
    const user = userEvent.setup();
    render(<Harness onOpenChange={onOpenChange} />);
    await user.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(onOpenChange).toHaveBeenCalledWith(false);
  });

  it.each([[undefined, 'sm:max-w-[480px]', 'max-w-2xl'], ['max-w-2xl', 'max-w-2xl', 'sm:max-w-[480px]']])(
    'takes the width the page asks for (%s)',
    (contentClassName, has, hasNot) => {
      render(
        <FormDialog
          open onOpenChange={vi.fn()} title="Wide" schema={schema} defaultValues={{ name: '', port: 1 }}
          onSubmit={vi.fn()} contentClassName={contentClassName}
        >
          {() => null}
        </FormDialog>,
      );
      const classes = screen.getByRole('dialog').className.split(/\s+/);
      expect(classes).toContain(has);
      // Both together: from the `sm` breakpoint up the default would win.
      expect(classes).not.toContain(hasNot);
    },
  );

  it('does not render dialog content when open=false', () => {
    render(<Harness open={false} />);
    expect(screen.queryByText('Add controller')).not.toBeInTheDocument();
  });
});
