// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * shadcn-style Form primitives wired to react-hook-form's FormProvider.
 *
 * Provides:
 *  - <Form>          · alias for FormProvider
 *  - <FormField>     · controller + per-field context (name, id, error wiring)
 *  - <FormItem>      · vertical layout for label + control + message
 *  - <FormLabel>     · auto-associated with the FormControl via htmlFor
 *  - <FormControl>   · clones a single child input and wires id/aria-invalid/aria-describedby
 *  - <FormDescription> · helper text under the control
 *  - <FormMessage>   · validation error or custom message
 *
 * Usage inside a <FormDialog>:
 *
 *   <FormField
 *     name="email"
 *     render={({ field }) => (
 *       <FormItem>
 *         <FormLabel>Email</FormLabel>
 *         <FormControl><Input type="email" {...field} /></FormControl>
 *         <FormMessage />
 *       </FormItem>
 *     )}
 *   />
 */
import * as React from 'react';
import * as LabelPrimitive from '@radix-ui/react-label';
import { Slot } from '@radix-ui/react-slot';
import { useTranslation } from 'react-i18next';
import {
  Controller,
  type ControllerProps,
  type FieldPath,
  type FieldValues,
  FormProvider,
  useFormContext,
} from 'react-hook-form';
import { Label } from './label';
import { cn } from '../../lib/utils';

const Form = FormProvider;

// ── Per-field context ──────────────────────────────────────────────────────

type FormFieldContextValue<
  TFieldValues extends FieldValues = FieldValues,
  TName extends FieldPath<TFieldValues> = FieldPath<TFieldValues>,
> = { name: TName };

const FormFieldContext = React.createContext<FormFieldContextValue>({} as FormFieldContextValue);

const FormField = <
  TFieldValues extends FieldValues = FieldValues,
  TName extends FieldPath<TFieldValues> = FieldPath<TFieldValues>,
>({
  ...props
}: ControllerProps<TFieldValues, TName>) => (
  <FormFieldContext.Provider value={{ name: props.name }}>
    <Controller {...props} />
  </FormFieldContext.Provider>
);

const useFormField = () => {
  const fieldContext = React.useContext(FormFieldContext);
  const itemContext = React.useContext(FormItemContext);
  const { getFieldState, formState } = useFormContext();
  const fieldState = getFieldState(fieldContext.name, formState);

  if (!fieldContext) {
    throw new Error('useFormField must be used within <FormField>');
  }

  const { id, descriptions = 0 } = itemContext;
  const formDescriptionId = `${id}-form-item-description`;
  const formMessageId = `${id}-form-item-message`;

  return {
    id,
    name: fieldContext.name,
    formItemId: `${id}-form-item`,
    formDescriptionId,
    formMessageId,
    // Only ids that are on the page: a FormItem without a FormDescription pointed its control at a missing id.
    describedBy: [descriptions > 0 && formDescriptionId, fieldState.error && formMessageId].filter(Boolean).join(' ') || undefined,
    ...fieldState,
  };
};

// ── Per-item layout context ────────────────────────────────────────────────

type FormItemContextValue = {
  id: string;
  /** How many FormDescriptions this item shows, so a control points only at a description that exists. */
  descriptions?: number;
  setDescriptions?: React.Dispatch<React.SetStateAction<number>>;
};
const FormItemContext = React.createContext<FormItemContextValue>({} as FormItemContextValue);

const FormItem = React.forwardRef<HTMLDivElement, React.HTMLAttributes<HTMLDivElement>>(
  ({ className, ...props }, ref) => {
    const id = React.useId();
    const [descriptions, setDescriptions] = React.useState(0);
    const value = React.useMemo(() => ({ id, descriptions, setDescriptions }), [id, descriptions]);
    return (
      <FormItemContext.Provider value={value}>
        <div ref={ref} className={cn('space-y-2', className)} {...props} />
      </FormItemContext.Provider>
    );
  },
);
FormItem.displayName = 'FormItem';

const FormLabel = React.forwardRef<
  React.ElementRef<typeof LabelPrimitive.Root>,
  React.ComponentPropsWithoutRef<typeof LabelPrimitive.Root>
>(({ className, ...props }, ref) => {
  const { error, formItemId } = useFormField();
  return (
    <Label
      ref={ref}
      className={cn(error && 'text-destructive', className)}
      htmlFor={formItemId}
      {...props}
    />
  );
});
FormLabel.displayName = 'FormLabel';

const FormControl = React.forwardRef<
  React.ElementRef<typeof Slot>,
  React.ComponentPropsWithoutRef<typeof Slot>
>(({ ...props }, ref) => {
  const { error, formItemId, describedBy } = useFormField();
  return (
    <Slot
      ref={ref}
      id={formItemId}
      aria-describedby={describedBy}
      aria-invalid={!!error}
      {...props}
    />
  );
});
FormControl.displayName = 'FormControl';

/**
 * A group of controls (card pickers, button sets) standing in for one field: the FormControl wiring for a group.
 * Its error message is read out with the group, which a lone `FormMessage` beside the cards never was.
 */
const FormGroup = React.forwardRef<HTMLDivElement, React.HTMLAttributes<HTMLDivElement>>((props, ref) => {
  const { formItemId, describedBy } = useFormField();
  return (
    <div
      ref={ref}
      role="group"
      id={formItemId}
      aria-describedby={describedBy}
      {...props}
    />
  );
});
FormGroup.displayName = 'FormGroup';

const FormDescription = React.forwardRef<
  HTMLParagraphElement,
  React.HTMLAttributes<HTMLParagraphElement>
>(({ className, ...props }, ref) => {
  const { formDescriptionId } = useFormField();
  const { setDescriptions } = React.useContext(FormItemContext);
  React.useLayoutEffect(() => {
    setDescriptions?.((n) => n + 1);
    return () => setDescriptions?.((n) => n - 1);
  }, [setDescriptions]);
  return (
    <p
      ref={ref}
      id={formDescriptionId}
      className={cn('text-xs text-muted-foreground', className)}
      {...props}
    />
  );
});
FormDescription.displayName = 'FormDescription';

const FormMessage = React.forwardRef<
  HTMLParagraphElement,
  React.HTMLAttributes<HTMLParagraphElement>
>(({ className, children, ...props }, ref) => {
  const { error, formMessageId } = useFormField();
  const { t } = useTranslation('errors');
  // Schemas write their messages in English; errors:formMessages maps each one to the app language.
  const message = error ? String(error?.message ?? '') : '';
  const messages = t('formMessages', { returnObjects: true }) as Record<string, string> | string;
  const translated = typeof messages === 'object' && messages !== null ? messages[message] : undefined;
  const body = error ? translated || message : children;
  if (!body) return null;
  return (
    <p
      ref={ref}
      id={formMessageId}
      className={cn('text-xs font-medium text-destructive', className)}
      {...props}
    >
      {body}
    </p>
  );
});
FormMessage.displayName = 'FormMessage';

export {
  FormGroup,
  useFormField,
  Form,
  FormItem,
  FormLabel,
  FormControl,
  FormDescription,
  FormMessage,
  FormField,
};
