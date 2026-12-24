// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The shape the server reads (backend app/services/automation.py, ConditionGroup and Condition). It refuses anything
 * else since 27.01.0-beta.3; an older one took a group without a condition for "every event". So it is refused here too.
 */
const OPERATORS = new Set([
  'eq', 'ne', 'gt', 'gte', 'lt', 'lte', 'contains', 'not_contains', 'matches', 'in', 'not_in', 'exists', 'not_exists',
]);

export const CONDITIONS_EXAMPLE = '{"logic": "and", "conditions": [{"field": "name", "operator": "eq", "value": "n8n_done"}]}';

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

export function isConditionGroup(value: unknown): value is Record<string, unknown> {
  if (!isObject(value) || !Array.isArray(value.conditions) || value.conditions.length === 0) return false;
  if ('logic' in value && value.logic !== 'and' && value.logic !== 'or') return false;
  return value.conditions.every((item) => {
    if (!isObject(item)) return false;
    // The server takes an item with either of these for a group of its own.
    if ('logic' in item || 'conditions' in item) return isConditionGroup(item);
    return typeof item.field === 'string' && item.field !== '' && OPERATORS.has(String(item.operator))
      && ('value' in item || item.operator === 'exists' || item.operator === 'not_exists');
  });
}
