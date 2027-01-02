// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { fireEvent, render, screen } from '@testing-library/react';
import { useRef, useState } from 'react';
import { expect, it } from 'vitest';
import { useInlineFormFocus } from '../useInlineFormFocus';

/** "Add controller" in the setup wizard and "Enable MFA": the form took the button away, and the focus with it. */
function Page({ readFirst = false }) {
  const [step, setStep] = useState<string | false>(false);
  const opener = useRef<HTMLButtonElement>(null);
  const form = useInlineFormFocus<HTMLDivElement>(step, opener);
  if (!step) return <button ref={opener} onClick={() => setStep('login')}>Add</button>;
  return (
    <div ref={form} data-testid="form" tabIndex={readFirst ? -1 : undefined}>
      <button>Help</button>
      <input key={step} aria-label={step} />
      <button onClick={() => setStep('sites')}>Next</button>
      <button onClick={() => setStep(false)}>Cancel</button>
    </div>
  );
}
const press = (name: string) => { const button = screen.getByRole('button', { name }); button.focus(); fireEvent.click(button); };

it('goes to the first field, to the next step, and back to the button', () => {
  render(<Page />);
  expect(document.activeElement).toBe(document.body);
  press('Add');
  expect(screen.getByLabelText('login')).toHaveFocus();
  press('Next');
  expect(screen.getByLabelText('sites')).toHaveFocus();
  press('Cancel');
  expect(screen.getByRole('button', { name: 'Add' })).toHaveFocus();
});

it('goes to the text to read first, where there is one', () => {
  render(<Page readFirst />);
  press('Add');
  expect(screen.getByTestId('form')).toHaveFocus();
});
