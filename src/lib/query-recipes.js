// @ts-check
/**
 * Ready-made queries: the questions people most often open an SBOM with, and a
 * way to learn the syntax by example.
 *
 * @module lib/query-recipes
 */

/**
 * @typedef {Object} QueryRecipe
 * @property {string} group
 * @property {string} title
 * @property {string} query
 * @property {string[]} needs - kinds of element, any of which makes it relevant
 */

/** @type {QueryRecipe[]} */
export const QUERY_RECIPES = [
  {
    group: 'Gaps',
    title: 'Packages with no supplier',
    query: 'type:package missing:supplier',
    needs: ['package']
  },
  {
    group: 'Gaps',
    title: 'Packages with no version',
    query: 'type:package missing:version',
    needs: ['package']
  },
  {
    group: 'Gaps',
    title: 'Packages with no license',
    query: 'type:package missing:license',
    needs: ['package']
  },
  {
    group: 'Gaps',
    title: 'Packages no scanner can look up',
    query: 'type:package missing:purl missing:cpe',
    needs: ['package']
  },
  {
    group: 'Risk',
    title: 'Packages with open high or critical vulnerabilities',
    query: 'type:package severity>=high',
    needs: ['vulnerability']
  },
  {
    group: 'Risk',
    title: 'Packages still marked affected',
    query: 'type:package vex:affected',
    needs: ['vulnerability']
  },
  {
    group: 'Risk',
    title: 'Packages with a vulnerability known to be exploited',
    query: 'type:package is:exploited',
    needs: ['vulnerability']
  },
  {
    group: 'Licensing',
    title: 'Packages under a copyleft license',
    query: 'type:package license:GPL,LGPL,AGPL,MPL,EPL',
    needs: ['license']
  },
  {
    group: 'Structure',
    title: 'Packages and files nothing refers to',
    query: 'is:orphan',
    needs: ['package', 'file']
  },
  {
    group: 'Structure',
    title: 'Files over 1 MB',
    query: 'type:file size>1MB',
    needs: ['file']
  },
  {
    group: 'Safety',
    title: 'Requirements not shown to pass',
    query: 'type:requirement status:failed,inconclusive,unverified',
    needs: ['requirement']
  }
];

/** One line per piece of syntax, for the cheat sheet. */
export const QUERY_SYNTAX = [
  { code: 'zlib', says: 'Name, version, or identifier contains it' },
  { code: 'license:MIT,Apache-2.0', says: 'A field matches any of these' },
  { code: 'version>=3.0', says: 'Compares versions, sizes, scores, and severities' },
  { code: 'name:*.c', says: 'Wildcards, or name~/regex/ for a pattern' },
  { code: 'missing:supplier', says: 'No value; has:supplier is the opposite' },
  { code: 'uses:zlib', says: 'Relies on or includes it, directly or not' },
  {
    code: '->dependsOn(license:GPL)',
    says: 'One relationship to anything matching; add + to go deeper'
  },
  { code: 'a b, a OR b, -a, ( )', says: 'Both, either, not, and grouping' }
];
