// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A time field holds a text without a zone. In the night the clocks go back an hour comes twice, and a page that kept
 * only the text took the first one for the second: the evidence of 1:30 was exported from an hour earlier.
 */
import { fireEvent, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useState } from 'react';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { clockChangeAt, toLocalInput } from '@/lib/localInput';
import { LocalTimeInput } from '../local-time-input';

let tz: string | undefined;
beforeEach(() => { tz = process.env.TZ; process.env.TZ = 'America/New_York'; });
afterEach(() => { if (tz === undefined) delete process.env.TZ; else process.env.TZ = tz; });

const at = Date.parse;
let given: number | null = null;
function Field({ start, seconds }: { start: number | null; seconds?: boolean }) {
  const [value, setValue] = useState(start);
  given = value;
  return (
    <>
      <LocalTimeInput aria-label="Start" seconds={seconds} value={value} onChange={setValue} />
      <button onClick={() => setValue(at('2027-11-07T06:30:15Z'))}>Clip of the second hour</button>
    </>
  );
}
const type = (text: string) => fireEvent.change(screen.getByLabelText('Start'), { target: { value: text } });

it('keeps the exact instant it is given, seconds and all', () => {
  render(<Field start={at('2027-01-13T22:10:35Z')} seconds />);
  expect(screen.getByLabelText('Start')).toHaveValue('2027-01-13T17:10:35');
  expect(given).toBe(at('2027-01-13T22:10:35Z'));
  expect(screen.queryByRole('status')).not.toBeInTheDocument();
});

it('keeps the second of two equal hours, and says which one it is', async () => {
  const user = userEvent.setup();
  render(<Field start={null} seconds />);
  await user.click(screen.getByRole('button', { name: 'Clip of the second hour' }));
  expect(screen.getByLabelText('Start')).toHaveValue('2027-11-07T01:30:15');
  expect(given).toBe(at('2027-11-07T06:30:15Z'));
  expect(screen.getByRole('status')).toHaveTextContent('The clocks go back that night, so this time comes twice.');
  expect(screen.getByLabelText('Which of the two times')).toHaveDisplayValue(/The second one, 1:30\sAM EST/);
});

it('takes the first of two equal hours for a typed time, and offers the second', async () => {
  const user = userEvent.setup();
  render(<Field start={null} />);
  type('2027-11-07T01:30');
  expect(given).toBe(at('2027-11-07T05:30:00Z'));
  await user.selectOptions(screen.getByLabelText('Which of the two times'), 'second');
  expect(given).toBe(at('2027-11-07T06:30:00Z'));
  expect(screen.getByLabelText('Start')).toHaveValue('2027-11-07T01:30');
  await user.selectOptions(screen.getByLabelText('Which of the two times'), 'first');
  expect(given).toBe(at('2027-11-07T05:30:00Z'));
});

it('says that a time does not exist in the night the clocks go forward', () => {
  render(<Field start={null} />);
  type('2027-03-14T02:30');
  expect(given).toBe(at('2027-03-14T07:30:00Z'));
  expect(screen.getByRole('status')).toHaveTextContent(/this time does not exist\. 3:30\sAM EDT is used\./);
});

it('asks nothing beside those hours, in an empty field, or where the clocks never change', () => {
  expect(clockChangeAt('2027-11-07T00:59')).toBeNull();
  expect(clockChangeAt('2027-11-07T02:00')).toBeNull();
  expect(clockChangeAt('2027-03-14T01:59')).toBeNull();
  expect(clockChangeAt('2027-03-14T03:00')).toBeNull();
  expect(clockChangeAt('')).toBeNull();
  process.env.TZ = 'Asia/Kathmandu';
  expect(clockChangeAt('2027-11-07T01:30')).toBeNull();
  expect(toLocalInput(at('2027-01-13T20:15:00Z'))).toBe('2027-01-14T02:00');
  process.env.TZ = 'Europe/Berlin';
  expect(clockChangeAt('2027-10-31T02:30')).toEqual({ kind: 'twice', first: at('2027-10-31T00:30:00Z'), later: 3_600_000 });
  expect(clockChangeAt('2027-03-28T02:30:00')).toEqual({ kind: 'never' });
});

it('an emptied field gives nothing', () => {
  render(<Field start={at('2027-01-13T22:10:35Z')} />);
  type('');
  expect(given).toBeNull();
});
