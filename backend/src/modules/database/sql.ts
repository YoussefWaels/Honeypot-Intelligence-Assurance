/** A time column as ISO 8601 text in UTC. The database's microseconds would be lost in a JavaScript date. */
const iso = (expression: string, fraction: string): string =>
  `to_char((${expression}) AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS${fraction}"Z"')`;
export const seconds = (expression: string): string => iso(expression, '');
export const millis = (expression: string): string => iso(expression, '.MS');
export const micros = (expression: string): string => iso(expression, '.US');
