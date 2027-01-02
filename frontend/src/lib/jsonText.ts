// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What is wrong with a JSON text that a person typed or pasted, with its line.
 *
 * `JSON.parse` says it in other words in every browser, in English, and Safari names no place. It also takes two
 * things without a word: of two entries with the same name only the last one stays, and a long number is rounded
 * (12345678901234567890 becomes 12345678901234567000).
 *
 * A message names the place and never the text there: that can be a password.
 */
import i18n from 'i18next';
import type { ClipboardEvent } from 'react';

type Why = 'empty' | 'cut' | 'quotes' | 'name' | 'colon' | 'comma' | 'extraComma' | 'value' | 'lineBreak' | 'backslash'
  | 'number' | 'huge' | 'comment' | 'hidden' | 'after' | 'twice' | 'deep' | 'notObject' | 'notList';
export type JsonKind = 'object' | 'list' | 'any';
export interface JsonFault { why: Why; line: number; column: number }

class Fault extends Error { constructor(readonly why: Why, readonly at: number) { super(why); } }
const CURLY = '“”„‟«»‘’‚‛`\'';
const NUMBER = /-?(?:0|[1-9]\d*)(\.\d+)?([eE][+-]?\d+)?/y;
const BOM = '\ufeff';

function scan(s: string): void {
  let i = 0;
  const blank = () => {
    while (i < s.length && ' \t\n\r'.includes(s[i])) i++;
    if (i < s.length && /[\s\u200b-\u200f\u2060\ufeff]/.test(s[i])) throw new Fault('hidden', i);
    if (s[i] === '/' && (s[i + 1] === '/' || s[i + 1] === '*')) throw new Fault('comment', i);
    if (s[i] === '#') throw new Fault('comment', i);
  };
  const ends = () => { if (i >= s.length) throw new Fault('cut', s.length); };
  const text = (): string => {
    const from = i++;
    for (;;) {
      if (i >= s.length) {
        // A quote that nobody closed: the line it stands on, when more lines follow.
        const line = s.indexOf('\n', from);
        throw line >= 0 ? new Fault('lineBreak', from) : new Fault('cut', s.length);
      }
      const c = s[i];
      if (c === '"') { i++; return JSON.parse(s.slice(from, i)) as string; }
      if (c === '\\') {
        if (i + 1 >= s.length) throw new Fault('cut', s.length);
        if (s[i + 1] === 'u' ? !/^[0-9a-fA-F]{4}$/.test(s.slice(i + 2, i + 6)) : !'"\\/bfnrt'.includes(s[i + 1])) throw new Fault('backslash', i);
        i += 2;
      } else if (c < ' ') {
        throw new Fault('lineBreak', c === '\n' || c === '\r' ? from : i);
      } else i++;
    }
  };
  const value = (depth: number): void => {
    blank(); ends();
    if (depth > 200) throw new Fault('deep', i);
    const c = s[i];
    if (c === '"') { text(); return; }
    if (c === '{' || c === '[') {
      const object = c === '{', close = object ? '}' : ']', names = new Set<string>();
      i++; blank(); ends();
      if (s[i] === close) { i++; return; }
      for (;;) {
        if (object) {
          if (s[i] !== '"') throw new Fault(CURLY.includes(s[i]) ? 'quotes' : 'name', i);
          const at = i, name = text();
          if (names.has(name)) throw new Fault('twice', at);
          names.add(name);
          blank(); ends();
          if (s[i] !== ':') throw new Fault('colon', i);
          i++;
        }
        value(depth + 1);
        blank(); ends();
        if (s[i] === close) { i++; return; }
        if (s[i] !== ',') throw new Fault(CURLY.includes(s[i]) ? 'quotes' : 'comma', i);
        const comma = i++;
        blank(); ends();
        if (s[i] === close) throw new Fault('extraComma', comma);
      }
    }
    for (const word of ['true', 'false', 'null']) if (s.startsWith(word, i) && !/[\w$]/.test(s[i + word.length] ?? '')) { i += word.length; return; }
    NUMBER.lastIndex = i;
    const n = NUMBER.exec(s);
    if (n && !/[\w.$:-]/.test(s[i + n[0].length] ?? '')) {
      if (!n[1] && !n[2] && !Number.isSafeInteger(Number(n[0]))) throw new Fault('number', i);
      // 1e400 is Infinity in the browser, and that goes out as null.
      if (!Number.isFinite(Number(n[0]))) throw new Fault('huge', i);
      i += n[0].length;
      return;
    }
    // The text ended inside a word such as `tru`.
    if (/^(t|tr|tru|f|fa|fal|fals|n|nu|nul|-)$/.test(s.slice(i))) throw new Fault('cut', s.length);
    throw new Fault(CURLY.includes(c) ? 'quotes' : 'value', i);
  };
  value(0);
  blank();
  if (i < s.length) throw new Fault('after', i);
}

/** Text as it comes out of an editor that puts a mark in front of UTF-8. */
const plain = (text: string) => (text.startsWith(BOM) ? text.slice(1) : text);

export function jsonFault(raw: string, kind: JsonKind = 'any'): JsonFault | null {
  const s = plain(raw), place = (at: number) => {
    const before = s.slice(0, at).split(/\r\n|\r|\n/);
    return { line: before.length, column: before[before.length - 1].length + 1 };
  };
  const first = s.search(/\S/);
  if (first < 0) return { why: 'empty', line: 1, column: 1 };
  try {
    scan(s);
  } catch (fault) {
    if (fault instanceof Fault) return { why: fault.why, ...place(fault.at) };
    throw fault;
  }
  if (kind === 'object' && s[first] !== '{') return { why: 'notObject', ...place(first) };
  if (kind === 'list' && s[first] !== '[') return { why: 'notList', ...place(first) };
  return null;
}

/** The sentence for the person: "Line 3, character 14: a comma is missing before this." Undefined when the text is right. */
export function jsonProblem(raw: string, kind: JsonKind = 'any'): string | undefined {
  const fault = jsonFault(raw, kind);
  if (!fault) return undefined;
  const why = i18n.t(`common:intake.json.${fault.why}`);
  return fault.why === 'empty' || fault.why === 'notObject' || fault.why === 'notList'
    ? why : i18n.t('common:intake.json.at', { line: fault.line, column: fault.column, why });
}

/** What the text says. Only after `jsonProblem` found nothing. */
export const readJson = <T = unknown>(raw: string): T => JSON.parse(plain(raw)) as T;

/** A box starts as {}. A whole text pasted there belongs in place of the brackets; behind them it was one mistake more. */
export function pasteOverEmpty(event: ClipboardEvent<HTMLTextAreaElement>): void {
  if (/^\s*[{[]/.test(event.clipboardData.getData('text')) && /^\s*(\{\s*\}|\[\s*\])\s*$/.test(event.currentTarget.value)) event.currentTarget.select();
}
