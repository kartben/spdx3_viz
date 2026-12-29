// @ts-check
/**
 * CSV output.
 *
 * @module lib/csv
 */

/**
 * One cell. An SBOM is untrusted input and a spreadsheet runs any cell that
 * looks like a formula, so those are marked as text. A leading @ alone is left
 * as it is: it starts every scoped npm package name.
 *
 * @param {any} value
 * @returns {string}
 */
function csvCell(value) {
  let s = String(value ?? '');
  if (/^([=+\-\t\r]|@[\w.]*\()/.test(s)) s = `'${s}`;
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

/**
 * @param {any[][]} rows
 * @returns {string}
 */
export function toCsv(rows) {
  return rows.map((row) => row.map(csvCell).join(',')).join('\r\n');
}
