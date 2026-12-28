// @ts-check
/**
 * Runs a parsed query against the loaded document.
 *
 * Conditions on one element are plain predicates. Conditions that cross
 * relationships are not evaluated per element, since "uses mbedtls" would then
 * walk the graph once for every element in the SBOM. The far end is evaluated
 * first, then a single walk back from everything it matched collects the answer,
 * so a transitive question costs one pass over the edges however large the
 * document is.
 *
 * @module lib/query-eval
 */
import { isMeaningfulValue } from './format.js';
import { getExternalIdentifiers } from './provenance.js';
import { entryIsType, openVulns } from './query-fields.js';
import { parseQuantity, USES } from './query.js';

/** @typedef {import('./query.js').QueryNode} QueryNode */
/** @typedef {import('./query-fields.js').QueryField} QueryField */
/** @typedef {import('./query-fields.js').QueryEntry} QueryEntry */
/** @typedef {import('./query-fields.js').QueryContext} QueryContext */
/** @typedef {(entry: QueryEntry) => boolean} Predicate */

/**
 * Matches a whole string against a pattern where `*` is any run and `?` any
 * character. Written out rather than turned into a RegExp, whose backtracking
 * makes a pattern with many stars very slow.
 *
 * @param {string} pattern
 * @param {string} text
 * @returns {boolean}
 */
export function wildcardMatch(pattern, text) {
  let p = 0;
  let t = 0;
  let star = -1;
  let mark = 0;
  while (t < text.length) {
    if (pattern[p] === '*') {
      star = p++;
      mark = t;
    } else if (p < pattern.length && (pattern[p] === '?' || pattern[p] === text[t])) {
      p++;
      t++;
    } else if (star >= 0) {
      p = star + 1;
      t = ++mark;
    } else {
      return false;
    }
  }
  while (pattern[p] === '*') p++;
  return p === pattern.length;
}

const PRERELEASE = /^(alpha|beta|rc|pre|dev|snapshot)/;

/**
 * Whether the part at `i` starts a prerelease. A lone letter only does with a
 * number after it: Python's 1.0a1 precedes 1.0, but OpenSSL's 1.1.1a follows
 * 1.1.1.
 *
 * @param {Array<number|string>} parts
 * @param {number} i
 */
function startsPrerelease(parts, i) {
  const part = String(parts[i]);
  return PRERELEASE.test(part) || (/^[abc]$/.test(part) && typeof parts[i + 1] === 'number');
}

/**
 * Orders two versions: numbers count as numbers (3.10 is after 3.9), and a
 * prerelease comes before its release. Null when either is not a version at all,
 * as with a commit id, which has no order to speak of.
 *
 * The comparison in lib/nvd.js always picks a side, which matching against an
 * advisory's range needs; a filter should leave out what it cannot place.
 *
 * @param {string} a
 * @param {string} b
 * @returns {number|null}
 */
export function orderVersions(a, b) {
  const left = versionParts(a);
  const right = versionParts(b);
  if (!left || !right) return null;
  for (let i = 0; i < Math.max(left.length, right.length); i++) {
    const x = left[i];
    const y = right[i];
    if (x === undefined || y === undefined) {
      // 1.0 is 1.0.0, comes after 1.0-rc1, and before 1.0-1.
      const extra = x ?? y;
      const longer = x === undefined ? -1 : 1;
      if (extra === 0) continue;
      return startsPrerelease(x === undefined ? right : left, i) ? -longer : longer;
    }
    if (x === y) continue;
    if (typeof x === 'number' && typeof y === 'number') return x - y;
    if (typeof x === 'string' && typeof y === 'string') return x < y ? -1 : 1;
    // A number against a word: 1.0.1 is after 1.0.rc1.
    return typeof x === 'number' ? 1 : -1;
  }
  return 0;
}

/** @param {string} version @returns {Array<number|string>|null} */
function versionParts(version) {
  const v = String(version)
    .trim()
    .toLowerCase()
    .replace(/^(v|\d+:)(?=\d)/, ''); // a leading v, or a Debian epoch
  if (!/^\d/.test(v)) return null;
  if (/^[0-9a-f]{12,}$/.test(v) && /[a-f]/.test(v)) return null; // a commit id
  // Build metadata after + does not order versions.
  const parts = v.split('+')[0].match(/\d+|[a-z]+/g) || [];
  return parts.map((p) => (/^\d/.test(p) ? Number(p) : p));
}

/** @param {number|null} order @param {string} op */
function ordered(order, op) {
  if (order == null || Number.isNaN(order)) return false;
  if (op === '>') return order > 0;
  if (op === '>=') return order >= 0;
  if (op === '<') return order < 0;
  return order <= 0;
}

/**
 * Compares one value the way its field sorts. A plain SPDX property has no
 * declared kind, so it goes by what the two sides look like.
 *
 * @param {QueryField} field
 * @param {string} op
 * @param {string} wanted
 * @returns {(value: any) => boolean}
 */
function comparator(field, op, wanted) {
  if (field.levels && field.kind === 'level') {
    const levels = field.levels;
    const rank = levels.indexOf(wanted.toLowerCase());
    return (v) => {
      const at = levels.indexOf(String(v).toLowerCase());
      return at >= 0 && ordered(at - rank, op);
    };
  }
  const quantity = parseQuantity(wanted);
  if (field.kind === 'number' || field.kind === 'size') {
    return (v) => ordered(Number(v) - Number(quantity), op);
  }
  if (field.kind === 'version') return (v) => ordered(orderVersions(v, wanted), op);
  const date = /^\d{4}-\d{2}/.test(wanted);
  return (v) => {
    if (date) return ordered(String(v) < wanted ? -1 : String(v).startsWith(wanted) ? 0 : 1, op);
    if (quantity != null && Number.isFinite(Number(v))) return ordered(Number(v) - quantity, op);
    return ordered(orderVersions(String(v), wanted), op);
  };
}

/**
 * Tests one value, or any of the parts it is made of, against one wanted value.
 *
 * @param {QueryField} field
 * @param {string} op
 * @param {string} wanted
 * @returns {(value: any) => boolean}
 */
function valueTest(field, op, wanted) {
  const test = plainTest(field, op, wanted);
  const { parts } = field;
  return parts ? (v) => test(v) || parts(v).some(test) : test;
}

/**
 * @param {QueryField} field
 * @param {string} op
 * @param {string} wanted
 * @returns {(value: any) => boolean}
 */
function plainTest(field, op, wanted) {
  if (op === '~') {
    const re = new RegExp(wanted, 'i');
    return (v) => re.test(String(v));
  }
  if (/[<>]/.test(op)) return comparator(field, op, wanted);
  if (field.kind === 'number' || field.kind === 'size') {
    const n = parseQuantity(wanted);
    return (v) => Number(v) === n;
  }
  let w = wanted.toLowerCase();
  if (field.levels) w = w.replace(/[\s-]/g, '_');
  if (field.key === 'ext') w = w.replace(/^\*?\./, '');
  const lower = (/** @type {any} */ v) => String(v).toLowerCase();
  if (op === ':' && /[*?]/.test(w)) return (v) => wildcardMatch(w, lower(v));
  if (op !== ':' || field.match === 'exact') return (v) => lower(v) === w;
  // Several words can only be a phrase inside a longer text.
  if (field.match === 'prefix' && !/\s/.test(w)) return (v) => lower(v).startsWith(w);
  return (v) => lower(v).includes(w);
}

/** @param {QueryField} field @param {QueryEntry} entry @param {QueryContext} ctx */
function isPresent(field, entry, ctx) {
  return field
    .values(entry, ctx)
    .some((v) => isMeaningfulValue(v) && !String(v).includes('NoAssertion'));
}

/** What a bare word is looked up in: name, version, and identifiers. */
const haystacks = new WeakMap();

/** @param {QueryEntry} entry */
function haystack(entry) {
  let hay = haystacks.get(entry);
  if (hay === undefined) {
    const parts = [entry.name];
    if (entry.el) {
      parts.push(entry.el.name || '', entry.el.software_packageVersion || '');
      for (const x of getExternalIdentifiers(entry.el)) parts.push(x.identifier);
    }
    hay = parts.join('\n').toLowerCase();
    haystacks.set(entry, hay);
  }
  return hay;
}

/**
 * Compiles a node into a predicate over entries.
 *
 * @param {QueryNode} node
 * @param {QueryContext} ctx
 * @returns {Predicate}
 */
function compile(node, ctx) {
  switch (node.kind) {
    case 'and': {
      const tests = node.children.map((c) => compile(c, ctx));
      return (e) => tests.every((t) => t(e));
    }
    case 'or': {
      const tests = node.children.map((c) => compile(c, ctx));
      return (e) => tests.some((t) => t(e));
    }
    case 'not': {
      const test = compile(node.child, ctx);
      return (e) => !test(e);
    }
    case 'word': {
      const w = node.value.toLowerCase();
      if (/[*?]/.test(w)) return (e) => wildcardMatch(w, e.name.toLowerCase());
      return (e) => haystack(e).includes(w);
    }
    case 'type':
      return (e) => node.types.some((t) => entryIsType(t, e));
    case 'has': {
      const { field, missing } = node;
      if (!missing) return (e) => isPresent(field, e, ctx);
      // An agent has no license either, but nobody means that by "missing".
      return (e) =>
        (!field.appliesTo || field.appliesTo.has(e.nodeType)) && !isPresent(field, e, ctx);
    }
    case 'is':
      if (node.flag === 'root') return (e) => ctx.isRoot(e.id);
      if (node.flag === 'exploited') {
        return (e) => openVulns(e, ctx).some((l) => !!l.vuln.kev);
      }
      return (e) =>
        ['package', 'ai', 'dataset', 'file'].includes(e.nodeType) &&
        !ctx.relFrom(e.id).length &&
        !ctx.relTo(e.id).length;
    case 'field': {
      const { field, op } = node;
      if (op === '!=') {
        const tests = node.values.map((v) => valueTest(field, '=', v));
        return (e) =>
          isPresent(field, e, ctx) &&
          !field.values(e, ctx).some((v) => tests.some((test) => test(v)));
      }
      const tests = node.values.map((v) => valueTest(field, op, v));
      return (e) => field.values(e, ctx).some((v) => tests.some((test) => test(v)));
    }
    case 'rel':
      return compileRelation(node, ctx);
  }
}

/**
 * The ids one step away from `id` along a relationship.
 *
 * @param {QueryContext} ctx
 * @param {string} rel - a relationship type, '' for any, or USES
 * @param {'out'|'in'} dir
 * @returns {(id: string) => string[]}
 */
function neighbours(ctx, rel, dir) {
  if (rel === USES) {
    const edges = dir === 'out' ? ctx.usesOf : ctx.usersOf;
    return (id) => edges(id).map((x) => x.id);
  }
  return (id) => {
    const out = [];
    for (const r of dir === 'out' ? ctx.relFrom(id) : ctx.relTo(id)) {
      if (rel && r.relationshipType !== rel) continue;
      if (dir === 'in') out.push(r.from);
      // One by one: a root can list more elements than a call takes arguments.
      else for (const to of Array.isArray(r.to) ? r.to : [r.to]) out.push(to);
    }
    return out;
  };
}

/**
 * @param {Extract<QueryNode, {kind: 'rel'}>} node
 * @param {QueryContext} ctx
 * @returns {Predicate}
 */
function compileRelation(node, ctx) {
  if (!node.target) {
    const step = neighbours(ctx, node.rel, node.dir);
    return (e) => step(e.id).length > 0;
  }
  const target = node.target;
  /** @type {Set<string>|null} */
  let found = null;
  const collect = () => {
    const matches = compile(target, ctx);
    const back = neighbours(ctx, node.rel, node.dir === 'out' ? 'in' : 'out');
    const seen = new Set();
    let frontier = ctx.entries.filter(matches).map((e) => e.id);
    do {
      const next = [];
      for (const id of frontier) {
        for (const n of back(id)) {
          if (!n || seen.has(n)) continue;
          seen.add(n);
          next.push(n);
        }
      }
      frontier = next;
    } while (node.deep && frontier.length);
    return seen;
  };
  return (e) => (found ??= collect()).has(e.id);
}

/**
 * Every entry the query matches, in the order the document lists them.
 *
 * @param {QueryNode} ast
 * @param {QueryContext} ctx
 * @returns {QueryEntry[]}
 */
export function runQuery(ast, ctx) {
  return ctx.entries.filter(compile(ast, ctx));
}

/**
 * What a field reads on an entry, as shown to people: meaningful values only,
 * once each, the most pressing first when the field ranks them.
 *
 * @param {QueryField} field
 * @param {QueryEntry} entry
 * @param {QueryContext} ctx
 * @returns {string[]}
 */
export function fieldLabels(field, entry, ctx) {
  const labels = [...new Set(field.values(entry, ctx).filter(isMeaningfulValue).map(String))];
  const { levels } = field;
  if (levels) {
    const rank = (/** @type {string} */ v) => levels.indexOf(v) * (field.kind === 'level' ? -1 : 1);
    labels.sort((a, b) => rank(a) - rank(b));
  }
  return labels;
}

/**
 * @typedef {Object} QueryEvidence
 * @property {QueryField} field
 * @property {Array<(value: any) => boolean>} tests - what the query wanted of it
 */

/**
 * What a query asks about on the element itself, once per field, to show next
 * to each result why it is there. Leaves out what the query only rules out, and
 * what it asks of something on the far end of a relationship.
 *
 * @param {QueryNode|null} ast
 * @returns {QueryEvidence[]}
 */
export function queryEvidence(ast) {
  /** @type {Map<string, QueryEvidence>} */
  const found = new Map();
  const visit = (/** @type {QueryNode|null} */ node) => {
    if (!node) return;
    if (node.kind === 'and' || node.kind === 'or') node.children.forEach(visit);
    if (node.kind !== 'field' && (node.kind !== 'has' || node.missing)) return;
    const { field } = node;
    if (!found.has(field.key)) found.set(field.key, { field, tests: [] });
    if (node.kind === 'field' && node.op !== '!=') {
      const { op } = node;
      found.get(field.key)?.tests.push(...node.values.map((v) => valueTest(field, op, v)));
    }
  };
  visit(ast);
  return [...found.values()];
}

/**
 * The values of one piece of evidence on an entry, those that made it match
 * first: a package may carry twenty CVEs and be here for the last of them.
 *
 * @param {QueryEvidence} evidence
 * @param {QueryEntry} entry
 * @param {QueryContext} ctx
 * @returns {string[]}
 */
export function evidenceLabels({ field, tests }, entry, ctx) {
  const labels = fieldLabels(field, entry, ctx);
  const wanted = labels.filter((v) => tests.some((test) => test(v)));
  return [...wanted, ...labels.filter((v) => !wanted.includes(v))];
}
