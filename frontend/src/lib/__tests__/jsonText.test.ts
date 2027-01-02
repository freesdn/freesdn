// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { describe, expect, it } from 'vitest';
import { jsonFault, jsonProblem, readJson } from '../jsonText';

describe('a JSON text that is not right names the place', () => {
  it.each([
    ['empty', ' \n ', 'empty', 1, 1],
    ['cut in a list', '{\n  "a": [1, 2', 'cut', 2, 13],
    ['cut in a word', '{"a": tru', 'cut', 1, 10],
    ['cut in a text', '{"a": "abc', 'cut', 1, 11],
    ['curly quotes of an editor', '{\n  “vlan”: 1\n}', 'quotes', 2, 3],
    ['single quotes', "{'vlan': 1}", 'quotes', 1, 2],
    ['a name without quotes', '{vlan: 1}', 'name', 1, 2],
    ['no colon', '{"a" 1}', 'colon', 1, 6],
    ['no comma', '{\n  "a": 1\n  "b": 2\n}', 'comma', 3, 3],
    ['a comma too many', '{\n  "a": 1,\n}', 'extraComma', 2, 9],
    ['a word of another language', '{"a": True}', 'value', 1, 7],
    ['a number with a comma', '{"a": 1,5}', 'name', 1, 9],
    ['an address without quotes', '{"a": 192.0.2.1}', 'value', 1, 7],
    ['a text over two lines', '{\n  "a": "one\n  two"\n}', 'lineBreak', 2, 8],
    ['one backslash', '{"path": "C:\\data"}', 'backslash', 1, 13],
    ['a comment', '{\n  // office\n  "a": 1\n}', 'comment', 2, 3],
    ['a blank of a web page', '{\n\u00a0 "a": 1}', 'hidden', 2, 1],
    ['a second object', '{"a": 1}\n{"b": 2}', 'after', 2, 1],
    ['the same name twice', '{\n  "a": 1,\n  "a": 2\n}', 'twice', 3, 3],
    ['the same name twice, one written in code', '{"a": 1, "\\u0061": 2}', 'twice', 1, 10],
    ['a number the browser would round', '{"id": 12345678901234567890}', 'number', 1, 8],
    ['a number that would go out as null', '{\n"a": -1e400}', 'huge', 2, 6],
    ['Windows line ends', '{\r\n  "a": 1\r\n  "b": 2\r\n}', 'comma', 3, 3],
    ['too deep', '['.repeat(300), 'deep', 1, 202],
  ])('%s', (_name, text, why, line, column) => {
    expect(jsonFault(text)).toEqual({ why, line, column });
  });

  it.each(['{"a": {"a": 1}}', '[{"a": 1}, {"a": 2}]', '{"e": -1.5e+3, "t": [true, false, null, "\\u4e2d \\\\ \\/"], "o": {}, "l": []}', '\ufeff{"配置": "Entrée"}', ' "text" ', '9007199254740991'])('takes %s as JSON.parse does', (text) => {
    expect(jsonFault(text)).toBeNull();
    expect(readJson(text)).toEqual(JSON.parse(text.replace('\ufeff', '')));
  });

  it('says what kind belongs here', () => {
    expect(jsonFault('[1]', 'object')?.why).toBe('notObject');
    expect(jsonFault('null', 'object')?.why).toBe('notObject');
    expect(jsonFault('{}', 'list')?.why).toBe('notList');
    expect(jsonFault('{}', 'object')).toBeNull();
    expect(jsonFault('[]', 'list')).toBeNull();
  });

  // A mutated valid text is refused here exactly when the browser refuses it, but for the two things it takes silently.
  it('agrees with the browser', () => {
    const good = '{"a": [1, -2.5, "x\\n", {"b": null}], "c": true, "d": {"e": "é"}}';
    for (let i = 0; i <= good.length; i++) for (const put of ['', ',', '"', '}', ']', ':', '1', ' ', '\\', '{', 'n']) for (const cut of [0, 1]) {
      const text = good.slice(0, i) + put + good.slice(i + cut);
      let parses = true;
      try { JSON.parse(text); } catch { parses = false; }
      const fault = jsonFault(text);
      if (fault?.why === 'twice') expect(parses, text).toBe(true); else expect(fault === null, text).toBe(parses);
    }
  });

  it('never repeats the text: it can be a password', () => {
    for (const text of ['{"password": S3cret-Text}', '{"password": "S3cret-Text', '{"S3cret-Text": 1, "S3cret-Text": 2}', 'S3cret-Text']) {
      expect(jsonProblem(text)).toMatch(/^Line 1, character \d+: /);
      expect(jsonProblem(text)).not.toContain('S3cret');
    }
  });
});
