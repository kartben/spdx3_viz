// @ts-check
/**
 * The vocabulary of the query language: which words can stand before a `:`, what
 * they read off an element, and how a value is compared to what they read.
 *
 * SPDX property names are precise but not what anyone types, so the common
 * questions get a short name of their own (`license`, `supplier`, `severity`).
 * Several of those are not properties at all: a license is a relationship, a
 * severity is a separate assessment element. Any other property present in the
 * document still works under its SPDX name.
 *
 * @module lib/query-fields
 */
import { CLASS_PARENT } from '../spdx/hierarchy.js';
import { isA } from '../spdx/model.js';
import { enumValue, fileExt, isMeaningfulValue } from './format.js';
import { getExternalIdentifiers } from './provenance.js';

/**
 * One searchable element.
 *
 * @typedef {Object} QueryEntry
 * @property {string} id
 * @property {any} el - raw element, or null for a license known only by its id
 * @property {string} nodeType - see lib/nodes.js
 * @property {string} name - display name
 */

/**
 * A vulnerability as seen from one element, with the VEX status it has there.
 *
 * @typedef {Object} VulnLink
 * @property {{name: string, severity?: string, cvss?: {score: number|null}|null, epss?: {probability: number}|null, kev?: boolean}} vuln
 * @property {string} status - affected, not_affected, fixed, under_investigation or unknown
 */

/**
 * Everything the evaluator needs to know about the loaded document.
 *
 * @typedef {Object} QueryContext
 * @property {QueryEntry[]} entries
 * @property {Map<string, QueryEntry>} byId
 * @property {(id: string) => any[]} relFrom
 * @property {(id: string) => any[]} relTo
 * @property {(id: string) => Array<{id: string}>} usesOf - what an element relies on or includes
 * @property {(id: string) => Array<{id: string}>} usersOf - the reverse of usesOf
 * @property {(id: string) => string[]} licensesOf - license labels, NOASSERTION included
 * @property {(el: any) => string[]} suppliersOf
 * @property {(id: string) => VulnLink[]} vulnsOf
 * @property {(el: any) => string} safetyStatusOf
 * @property {(id: string) => boolean} isRoot
 */

/**
 * @typedef {Object} QueryField
 * @property {string} key
 * @property {string} hint - one line for the completion list
 * @property {string} noun - how the field reads in a sentence ("has no <noun>")
 * @property {string} [phrase] - the same with a value after it, when `noun` does not fit
 * @property {'text'|'version'|'number'|'size'|'level'} kind - how `<` and `>` compare
 * @property {'contains'|'prefix'|'exact'} match - what `:` means without a wildcard
 * @property {(entry: QueryEntry, ctx: QueryContext) => any[]} values
 * @property {(value: any) => string[]} [parts] - what a value is made of, matched one by one
 * @property {boolean} [enumerable] - offer the values found in the document
 * @property {string[]} [levels] - closed, ordered vocabulary
 * @property {Set<string>} [appliesTo] - node types `missing:` is limited to
 * @property {boolean} [raw] - a plain SPDX property rather than a named field
 */

const PACKAGES = new Set(['package', 'ai', 'dataset']);
const ARTIFACTS = new Set(['package', 'ai', 'dataset', 'file']);

export const SEVERITY_LEVELS = ['none', 'low', 'medium', 'high', 'critical'];
export const VEX_LEVELS = ['affected', 'under_investigation', 'not_affected', 'fixed', 'unknown'];
export const SAFETY_LEVELS = ['failed', 'inconclusive', 'unverified', 'verified', 'passed'];

/** VEX statuses that settle a vulnerability: it does not count as open. */
const SETTLED = new Set(['fixed', 'not_affected']);

/** @param {any} v @returns {any[]} */
const list = (v) => (Array.isArray(v) ? v : v == null || v === '' ? [] : [v]);

/** @param {QueryEntry} e */
const identifiers = (e) => (e.el ? getExternalIdentifiers(e.el) : []);

/**
 * The vulnerabilities that still count against an element. A vulnerability's own
 * severity is a fact about it whatever its status, so it keeps every one.
 *
 * @param {QueryEntry} e
 * @param {QueryContext} ctx
 */
export function openVulns(e, ctx) {
  const links = ctx.vulnsOf(e.id);
  return e.nodeType === 'vulnerability' ? links : links.filter((l) => !SETTLED.has(l.status));
}

/**
 * The ids inside a license expression. `license:GPL` must find GPL-2.0-only
 * without also finding LGPL, so ids are matched from their start, one by one.
 *
 * @param {string} label
 * @returns {string[]}
 */
export function licenseTokens(label) {
  const out = [];
  for (const token of String(label).split(/[\s()]+/)) {
    if (!token || /^(and|or|with)$/i.test(token)) continue;
    out.push(token);
    const bare = token.replace(/^(DocumentRef-[^:]+:)?LicenseRef-/i, '');
    if (bare !== token) out.push(bare);
  }
  return out;
}

/** @type {Record<string, Omit<QueryField, 'key'>>} */
const FIELDS = {
  name: {
    hint: 'Element name or file path',
    noun: 'name',
    kind: 'text',
    match: 'contains',
    values: (e) => list(e.el?.name || e.name)
  },
  version: {
    hint: 'Package version, compared as a version',
    noun: 'version',
    kind: 'version',
    match: 'contains',
    appliesTo: PACKAGES,
    values: (e) => list(e.el?.software_packageVersion)
  },
  license: {
    hint: 'Declared or concluded license',
    noun: 'license',
    kind: 'text',
    match: 'prefix',
    enumerable: true,
    appliesTo: PACKAGES,
    values: (e, ctx) => (e.nodeType === 'license' ? [e.name] : ctx.licensesOf(e.id)),
    parts: licenseTokens
  },
  supplier: {
    hint: 'Supplier or originator',
    noun: 'supplier',
    kind: 'text',
    match: 'contains',
    enumerable: true,
    appliesTo: PACKAGES,
    values: (e, ctx) => (e.el ? ctx.suppliersOf(e.el) : [])
  },
  purpose: {
    hint: 'Primary or additional purpose',
    noun: 'purpose',
    kind: 'text',
    match: 'prefix',
    enumerable: true,
    appliesTo: ARTIFACTS,
    values: (e) =>
      [...list(e.el?.software_primaryPurpose), ...list(e.el?.software_additionalPurpose)].map(
        enumValue
      )
  },
  identifier: {
    hint: 'Any external identifier',
    noun: 'identifier',
    kind: 'text',
    match: 'contains',
    appliesTo: PACKAGES,
    values: (e) => identifiers(e).map((x) => x.identifier)
  },
  purl: {
    hint: 'Package URL',
    noun: 'package URL',
    kind: 'text',
    match: 'contains',
    appliesTo: PACKAGES,
    values: (e) =>
      identifiers(e)
        .filter((x) => x.type === 'packageUrl')
        .map((x) => x.identifier)
  },
  cpe: {
    hint: 'CPE identifier',
    noun: 'CPE',
    kind: 'text',
    match: 'contains',
    appliesTo: PACKAGES,
    values: (e) =>
      identifiers(e)
        .filter((x) => /^cpe/i.test(x.type || ''))
        .map((x) => x.identifier)
  },
  hash: {
    hint: 'Checksum value or algorithm',
    noun: 'hash',
    kind: 'text',
    match: 'prefix',
    appliesTo: ARTIFACTS,
    values: (e) =>
      list(e.el?.verifiedUsing)
        .filter((h) => isMeaningfulValue(h?.hashValue))
        .flatMap((h) => [h.hashValue, enumValue(h.algorithm || '')])
  },
  copyright: {
    hint: 'Copyright text',
    noun: 'copyright text',
    kind: 'text',
    match: 'contains',
    appliesTo: PACKAGES,
    values: (e) => list(e.el?.software_copyrightText)
  },
  ext: {
    hint: 'File extension',
    noun: 'extension',
    kind: 'text',
    match: 'exact',
    enumerable: true,
    appliesTo: new Set(['file', 'config']),
    values: (e) =>
      e.nodeType === 'file' || e.nodeType === 'config' ? list(fileExt(e.name).slice(1)) : []
  },
  size: {
    hint: 'Artifact size, e.g. size>1MB',
    noun: 'size',
    kind: 'size',
    match: 'exact',
    appliesTo: new Set(['file']),
    values: (e) => list(e.el?.software_artifactSize)
  },
  url: {
    hint: 'Download location or home page',
    noun: 'download or home page URL',
    kind: 'text',
    match: 'contains',
    appliesTo: PACKAGES,
    values: (e) => [
      ...list(e.el?.software_downloadLocation),
      ...list(e.el?.software_homePage),
      ...list(e.el?.software_sourceInfo)
    ]
  },
  description: {
    hint: 'Summary, description, or comment',
    noun: 'description',
    kind: 'text',
    match: 'contains',
    values: (e) => [
      ...list(e.el?.summary),
      ...list(e.el?.description),
      ...list(e.el?.comment),
      ...list(e.el?.requirementStatement)
    ]
  },
  cve: {
    hint: 'Linked vulnerability, whatever its VEX status',
    noun: 'known vulnerability',
    kind: 'text',
    match: 'contains',
    enumerable: true,
    appliesTo: PACKAGES,
    values: (e, ctx) => ctx.vulnsOf(e.id).map((l) => l.vuln.name)
  },
  vex: {
    hint: 'VEX status',
    noun: 'VEX status',
    kind: 'text',
    match: 'prefix',
    enumerable: true,
    levels: VEX_LEVELS,
    appliesTo: PACKAGES,
    values: (e, ctx) => ctx.vulnsOf(e.id).map((l) => l.status)
  },
  severity: {
    hint: 'Severity of open vulnerabilities',
    noun: 'rated open vulnerability',
    phrase: 'an open vulnerability with a severity',
    kind: 'level',
    match: 'exact',
    enumerable: true,
    levels: SEVERITY_LEVELS,
    appliesTo: PACKAGES,
    values: (e, ctx) => openVulns(e, ctx).flatMap((l) => list(l.vuln.severity))
  },
  cvss: {
    hint: 'CVSS score of open vulnerabilities',
    noun: 'CVSS score',
    phrase: 'an open vulnerability with a CVSS score',
    kind: 'number',
    match: 'exact',
    appliesTo: PACKAGES,
    values: (e, ctx) => openVulns(e, ctx).flatMap((l) => list(l.vuln.cvss?.score))
  },
  epss: {
    hint: 'Exploit probability, 0 to 1 or a percentage',
    noun: 'EPSS score',
    phrase: 'an open vulnerability with an EPSS score',
    kind: 'number',
    match: 'exact',
    appliesTo: PACKAGES,
    values: (e, ctx) => openVulns(e, ctx).flatMap((l) => list(l.vuln.epss?.probability))
  },
  status: {
    hint: 'Requirement verification status',
    noun: 'verification status',
    kind: 'text',
    match: 'prefix',
    enumerable: true,
    levels: SAFETY_LEVELS,
    appliesTo: new Set(['requirement']),
    values: (e, ctx) => (e.nodeType === 'requirement' ? list(ctx.safetyStatusOf(e.el)) : [])
  },
  id: {
    hint: 'SPDX id',
    noun: 'id',
    kind: 'text',
    match: 'contains',
    values: (e) => [e.id]
  }
};

/** @type {Record<string, QueryField>} */
export const QUERY_FIELDS = Object.freeze(
  Object.fromEntries(Object.entries(FIELDS).map(([key, f]) => [key, { key, ...f }]))
);

/** Other spellings people reach for. */
const FIELD_ALIASES = {
  licence: 'license',
  path: 'name',
  desc: 'description',
  summary: 'description',
  extension: 'ext',
  originator: 'supplier',
  vendor: 'supplier',
  vuln: 'cve',
  vulnerability: 'cve',
  checksum: 'hash',
  packageurl: 'purl',
  spdxid: 'id'
};

/** Words with their own grammar rather than a value read off an element. */
export const QUERY_KEYWORDS = Object.freeze({
  type: 'Kind of element',
  has: 'Has a value for a field',
  missing: 'Has no value for a field',
  uses: 'Relies on or includes a match, directly or not',
  usedby: 'Relied on or included by a match, directly or not',
  is: 'root, orphan, or exploited'
});

/** @type {Record<string, {hint: string, says: string}>} */
export const QUERY_FLAGS = Object.freeze({
  root: { hint: 'Declared as what the SBOM describes', says: 'is a root of the SBOM' },
  orphan: {
    hint: 'Package or file with no relationship',
    says: 'is a package or file with no relationship'
  },
  exploited: {
    hint: 'Has an open vulnerability known to be exploited',
    says: 'has an open vulnerability known to be exploited'
  }
});

/**
 * Kinds of element as the app names them. Each maps to a node type, or to an
 * SPDX class where one view mixes several (a requirement is not its test).
 *
 * @type {Record<string, {label: string, plural: string, nodeType?: string, cls?: string}>}
 */
export const QUERY_TYPES = Object.freeze({
  package: { label: 'package', plural: 'packages', nodeType: 'package' },
  file: { label: 'file', plural: 'files', nodeType: 'file' },
  license: { label: 'license', plural: 'licenses', nodeType: 'license' },
  vulnerability: { label: 'vulnerability', plural: 'vulnerabilities', nodeType: 'vulnerability' },
  build: { label: 'build', plural: 'builds', nodeType: 'build' },
  config: { label: 'build config', plural: 'build configs', nodeType: 'config' },
  tool: { label: 'tool', plural: 'tools', nodeType: 'tool' },
  agent: { label: 'agent', plural: 'agents', nodeType: 'agent' },
  snippet: { label: 'snippet', plural: 'snippets', nodeType: 'snippet' },
  hardware: { label: 'hardware element', plural: 'hardware', nodeType: 'hardware' },
  ai: { label: 'AI model', plural: 'AI models', nodeType: 'ai' },
  dataset: { label: 'dataset', plural: 'datasets', nodeType: 'dataset' },
  requirement: { label: 'requirement', plural: 'requirements', cls: 'Requirement' },
  verification: {
    label: 'verification',
    plural: 'verifications',
    cls: 'functionalsafety_RequirementVerification'
  },
  evaluation: {
    label: 'evaluation',
    plural: 'evaluations',
    cls: 'functionalsafety_EvaluationResult'
  },
  assumption: { label: 'assumption', plural: 'assumptions', cls: 'functionalsafety_Assumption' },
  supplychain: {
    label: 'supply chain element',
    plural: 'supply chain elements',
    nodeType: 'supplychain'
  }
});

/** SPDX class by lowercased name, with and without its profile prefix. */
const CLASS_BY_NAME = new Map();
for (const cls of Object.keys(CLASS_PARENT)) {
  const short = cls.replace(/^[a-z]+_/, '').toLowerCase();
  if (!CLASS_BY_NAME.has(short)) CLASS_BY_NAME.set(short, cls);
}
for (const cls of Object.keys(CLASS_PARENT)) CLASS_BY_NAME.set(cls.toLowerCase(), cls);

/**
 * Resolves a type word: an app-level kind first, then any SPDX class.
 *
 * @param {string} word
 * @returns {{key: string, label: string, plural: string, nodeType?: string, cls?: string}|null}
 */
export function resolveQueryType(word) {
  const key = word.toLowerCase();
  const singular = key.replace(/ies$/, 'y').replace(/s$/, '');
  for (const k of [key, singular]) {
    if (Object.hasOwn(QUERY_TYPES, k)) return { key: k, ...QUERY_TYPES[k] };
  }
  const cls = CLASS_BY_NAME.get(key);
  return cls ? { key: cls, label: cls, plural: `${cls} elements`, cls } : null;
}

/**
 * @param {{nodeType?: string, cls?: string}} type
 * @param {QueryEntry} entry
 */
export function entryIsType(type, entry) {
  if (type.nodeType) return entry.nodeType === type.nodeType;
  return !!entry.el && isA(entry.el.type, /** @type {any} */ (type.cls));
}

/**
 * The app-level kind an entry belongs to, for facets.
 *
 * @param {QueryEntry} entry
 * @returns {string}
 */
export function entryTypeKey(entry) {
  if (entry.nodeType !== 'requirement') return entry.nodeType;
  for (const key of ['verification', 'evaluation', 'assumption']) {
    if (entryIsType(QUERY_TYPES[key], entry)) return key;
  }
  return 'requirement';
}

/**
 * Every plain value inside a property, however nested: an external identifier
 * list reads as its identifier strings.
 *
 * @param {any} v
 * @param {number} [depth]
 * @returns {any[]}
 */
function leaves(v, depth = 0) {
  if (v == null || v === '') return [];
  if (Array.isArray(v)) return v.flatMap((x) => leaves(x, depth));
  if (typeof v === 'object') {
    return depth > 2 ? [] : Object.values(v).flatMap((x) => leaves(x, depth + 1));
  }
  return [typeof v === 'string' ? enumValue(v) : v];
}

/**
 * Resolves a field word to its definition: a named field, an alias, or an SPDX
 * property the loaded document uses.
 *
 * @param {string} word
 * @param {{property?: (word: string) => {name: string, nodeTypes: Set<string>}|null}} [schema]
 * @returns {QueryField|null}
 */
export function resolveQueryField(word, schema) {
  const key = word.toLowerCase();
  if (Object.hasOwn(QUERY_FIELDS, key)) return QUERY_FIELDS[key];
  if (Object.hasOwn(FIELD_ALIASES, key)) return QUERY_FIELDS[FIELD_ALIASES[key]];
  const prop = schema?.property?.(key);
  if (!prop) return null;
  return {
    key: prop.name,
    hint: 'SPDX property',
    noun: prop.name,
    kind: 'text',
    match: 'contains',
    enumerable: true,
    raw: true,
    appliesTo: prop.nodeTypes,
    values: (e) => leaves(e.el?.[prop.name])
  };
}

/** Words a mistyped field could have meant. */
export const QUERY_FIELD_WORDS = [...Object.keys(QUERY_KEYWORDS), ...Object.keys(QUERY_FIELDS)];

/**
 * The closest candidate to a mistyped word, or '' when nothing is close enough
 * to be worth suggesting.
 *
 * @param {string} word
 * @param {Iterable<string>} candidates
 * @returns {string}
 */
export function closestWord(word, candidates) {
  const w = word.toLowerCase();
  const limit = w.length <= 4 ? 1 : 2;
  let best = '';
  let bestDistance = limit + 1;
  for (const candidate of candidates) {
    if (Math.abs(candidate.length - w.length) > limit) continue;
    const d = editDistance(w, candidate.toLowerCase());
    if (d < bestDistance) {
      bestDistance = d;
      best = candidate;
    }
  }
  return best;
}

/** Edit distance where swapping two neighbours ("lciense") is one mistake. */
function editDistance(a, b) {
  const rows = [Array.from({ length: b.length + 1 }, (_, j) => j)];
  for (let i = 1; i <= a.length; i++) {
    rows[i] = [i];
    for (let j = 1; j <= b.length; j++) {
      const same = a[i - 1] === b[j - 1];
      rows[i][j] = Math.min(
        rows[i - 1][j] + 1,
        rows[i][j - 1] + 1,
        rows[i - 1][j - 1] + (same ? 0 : 1)
      );
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        rows[i][j] = Math.min(rows[i][j], rows[i - 2][j - 2] + 1);
      }
    }
  }
  return rows[a.length][b.length];
}
