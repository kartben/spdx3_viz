// @ts-check
/**
 * The query language, from text to syntax tree. One syntax serves the Query
 * view, the command palette, the list filters, and the graph search:
 *
 *   license:GPL                 a field contains (or, for a license, starts) so
 *   version>=3.0  size>1MB      comparisons know versions, sizes, severities
 *   name:*.c  name~/^lib.+z$/   wildcards and regular expressions
 *   license:MIT,Apache-2.0      any of
 *   missing:supplier  has:cpe   presence
 *   uses:mbedtls                relies on or includes it, directly or not
 *   ->dependsOn(name:zlib)      one relationship, with any query on the far end
 *   ->dependsOn+(name:zlib)     the same relationship, any number of hops
 *   a b   a OR b   -a   ( )     and, or, not, grouping
 *
 * @module lib/query
 */
import {
  closestWord,
  QUERY_FIELD_WORDS,
  QUERY_FLAGS,
  QUERY_KEYWORDS,
  QUERY_TYPES,
  resolveQueryField,
  resolveQueryType
} from './query-fields.js';
import { RELATIONSHIP_TYPES } from '../config.js';

/** @typedef {import('./query-fields.js').QueryField} QueryField */

/**
 * What the parser and the completions know about the loaded document. All of it
 * is optional: without a schema, only the built-in vocabulary resolves.
 *
 * @typedef {Object} QuerySchema
 * @property {(word: string) => {name: string, nodeTypes: Set<string>}|null} [property]
 * @property {() => Array<{value: string, count: number}>} [relTypes]
 * @property {(field: QueryField) => Array<{value: string, count: number}>} [values]
 * @property {() => Array<{value: string, count: number}>} [types]
 */

/**
 * @typedef {{kind: 'and'|'or', children: QueryNode[]}
 *   | {kind: 'not', child: QueryNode}
 *   | {kind: 'word', value: string}
 *   | {kind: 'type', types: Array<{key: string, label: string, plural: string, nodeType?: string, cls?: string}>}
 *   | {kind: 'field', field: QueryField, op: string, values: string[]}
 *   | {kind: 'has', field: QueryField, missing: boolean}
 *   | {kind: 'is', flag: string}
 *   | {kind: 'rel', dir: 'out'|'in', rel: string, deep: boolean, target: QueryNode|null}} QueryNode
 */

/** The `rel` of a `uses:` / `usedby:` node: every edge the Impact view follows. */
export const USES = 'uses';

/**
 * @typedef {Object} QueryError
 * @property {string} message
 * @property {number} start
 * @property {number} end
 * @property {boolean} incomplete - the text just stops early, as it does mid-typing
 * @property {string} [fix] - what to put between start and end instead
 */

class ParseError extends Error {
  /**
   * @param {string} message
   * @param {number} start
   * @param {number} end
   * @param {{incomplete?: boolean, fix?: string}} [opts]
   */
  constructor(message, start, end, opts = {}) {
    super(message);
    this.start = start;
    this.end = end;
    this.incomplete = !!opts.incomplete;
    this.fix = opts.fix;
  }
}

const TERM_RE = /([A-Za-z_][\w.]*)(:|!=|>=|<=|=|~|>|<)/y;
const BOOL_RE = /(AND|OR|NOT)(?=[\s()]|$)/y;
const ARROW_RE = /(->|<-)([A-Za-z]*)(\+?)/y;

// Identifier schemes that look like `field:value`. Pasting a purl or a URL into
// a search box has to keep finding it.
const SCHEMES = new Set(['pkg', 'http', 'https', 'git', 'urn', 'swh', 'spdxref', 'documentref']);

/** @param {string} name @param {string} op @param {string} rest */
function isScheme(name, op, rest) {
  return op === ':' && (SCHEMES.has(name.toLowerCase()) || rest.startsWith('//'));
}

/** @param {RegExp} re @param {string} text @param {number} pos */
function matchAt(re, text, pos) {
  re.lastIndex = pos;
  return re.exec(text);
}

const KNOWN_REL_TYPES = Object.values(RELATIONSHIP_TYPES);

class Parser {
  /** @param {string} text @param {QuerySchema} schema */
  constructor(text, schema) {
    this.text = text;
    this.schema = schema;
    this.pos = 0;
  }

  skipSpace() {
    while (/\s/.test(this.text[this.pos] || '')) this.pos++;
  }

  atEnd() {
    this.skipSpace();
    return this.pos >= this.text.length;
  }

  /** Consumes AND / OR / NOT when it is the next word. @param {string} word */
  keyword(word) {
    this.skipSpace();
    const m = matchAt(BOOL_RE, this.text, this.pos);
    if (m?.[1] !== word) return false;
    this.pos += word.length;
    return true;
  }

  /** @returns {QueryNode} */
  parse() {
    const node = this.or();
    if (!this.atEnd()) {
      throw new ParseError('This ) closes nothing', this.pos, this.pos + 1, { fix: '' });
    }
    return node;
  }

  /** @returns {QueryNode} */
  or() {
    const children = [this.and()];
    while (this.keyword('OR')) children.push(this.and());
    return children.length === 1 ? children[0] : { kind: 'or', children };
  }

  /** @returns {QueryNode} */
  and() {
    const children = [this.unary()];
    for (;;) {
      if (this.keyword('AND')) {
        children.push(this.unary());
        continue;
      }
      if (this.atEnd() || this.text[this.pos] === ')') break;
      if (matchAt(BOOL_RE, this.text, this.pos)?.[1] === 'OR') break;
      children.push(this.unary());
    }
    return children.length === 1 ? children[0] : { kind: 'and', children };
  }

  /** @returns {QueryNode} */
  unary() {
    if (this.keyword('NOT')) return { kind: 'not', child: this.unary() };
    this.skipSpace();
    const { text, pos } = this;
    if (text[pos] === '-' && !text.startsWith('->', pos) && /[^\s)]/.test(text[pos + 1] || '')) {
      this.pos++;
      return { kind: 'not', child: this.unary() };
    }
    return this.primary();
  }

  /** @returns {QueryNode} */
  primary() {
    if (this.atEnd()) {
      const end = this.text.length;
      throw new ParseError('The query stops here: add a term', end, end, { incomplete: true });
    }
    const { text, pos } = this;
    if (text[pos] === '(') return this.group();
    if (text[pos] === ')') throw new ParseError('Expected a term before this )', pos, pos + 1);
    const bool = matchAt(BOOL_RE, text, pos);
    if (bool) {
      throw new ParseError(`${bool[1]} needs a term on both sides`, pos, pos + bool[1].length);
    }
    const arrow = matchAt(ARROW_RE, text, pos);
    if (arrow) return this.relation(arrow);
    const term = matchAt(TERM_RE, text, pos);
    if (term && !isScheme(term[1], term[2], text.slice(pos + term[0].length))) {
      return this.term(term);
    }
    return { kind: 'word', value: this.value(/[\s()]/) };
  }

  /** A parenthesized query. @returns {QueryNode} */
  group() {
    const open = this.pos++;
    const node = this.or();
    this.skipSpace();
    if (this.text[this.pos] !== ')') {
      throw new ParseError('Missing the closing )', open, open + 1, { incomplete: true });
    }
    this.pos++;
    return node;
  }

  /**
   * One value, up to a character matching `stop`. Quotes protect spaces, commas,
   * and parentheses.
   *
   * @param {RegExp} stop
   */
  value(stop) {
    const { text } = this;
    let out = '';
    while (this.pos < text.length && !stop.test(text[this.pos])) {
      if (text[this.pos] === '"') {
        const open = this.pos;
        const close = text.indexOf('"', open + 1);
        if (close < 0) {
          throw new ParseError('Missing the closing quote', open, text.length, {
            incomplete: true
          });
        }
        out += text.slice(open + 1, close);
        this.pos = close + 1;
      } else {
        out += text[this.pos++];
      }
    }
    return out;
  }

  /** Comma-separated values. @param {string} label */
  values(label) {
    const out = [];
    for (;;) {
      this.skipSpace();
      const start = this.pos;
      const v = this.value(/[\s(),]/);
      if (!v) {
        throw new ParseError(`${label} needs a value`, start, start, {
          incomplete: start >= this.text.length
        });
      }
      out.push(v);
      if (this.text[this.pos] !== ',') return out;
      this.pos++;
    }
  }

  /** A regular expression, bare or between slashes. */
  regex() {
    const { text } = this;
    const start = this.pos;
    let source;
    if (text[start] === '/') {
      let end = start + 1;
      while (end < text.length && text[end] !== '/') end += text[end] === '\\' ? 2 : 1;
      if (end >= text.length) {
        throw new ParseError('Missing the closing /', start, text.length, { incomplete: true });
      }
      source = text.slice(start + 1, end);
      this.pos = end + 1;
      while (/[a-z]/i.test(text[this.pos] || '')) this.pos++;
    } else {
      source = this.value(/\s/);
    }
    if (!source) {
      throw new ParseError('~ needs a pattern', start, this.pos, { incomplete: true });
    }
    // A repeat inside a repeat can take exponential time. A query can arrive in
    // a shared link, so refuse the shape rather than let it hang the page.
    if (/\((?:[^()\\]|\\.)*[+*}](?:[^()\\]|\\.)*\)[+*{]/.test(source)) {
      throw new ParseError('A repeat inside a repeat could hang the page', start, this.pos);
    }
    try {
      new RegExp(source, 'i');
    } catch {
      throw new ParseError('Not a valid regular expression', start, this.pos);
    }
    return source;
  }

  /** `field<op>value` and the keyword terms. @param {RegExpExecArray} m @returns {QueryNode} */
  term(m) {
    const start = this.pos;
    const [, name, op] = m;
    const nameEnd = start + name.length;
    const word = name.toLowerCase();
    this.pos += m[0].length;

    if (Object.hasOwn(QUERY_KEYWORDS, word)) {
      const negated = word === 'type' && op === '!=';
      if (op !== ':' && op !== '=' && !negated) {
        throw new ParseError(`${word} takes a colon`, nameEnd, nameEnd + op.length, { fix: ':' });
      }
      const node = this.keywordTerm(word);
      return negated ? { kind: 'not', child: node } : node;
    }

    const field = this.field(name, start);
    if (op === '~') return { kind: 'field', field, op, values: [this.regex()] };
    // `version:>=3` is as natural as `version>=3`.
    let cmp = op;
    if (op === ':') {
      const inner = matchAt(/(>=|<=|>|<)/y, this.text, this.pos);
      if (inner) {
        cmp = inner[1];
        this.pos += cmp.length;
      }
    }
    this.skipSpace();
    const valueStart = this.pos;
    const values = this.values(`${word}${cmp}`);
    this.checkValues(field, cmp, values, valueStart);
    return { kind: 'field', field, op: cmp, values };
  }

  /** @param {string} name @param {number} start @returns {QueryField} */
  field(name, start) {
    const field = resolveQueryField(name, this.schema);
    if (field) return field;
    const fix = closestWord(name, QUERY_FIELD_WORDS);
    const hint = fix ? '' : '. Quote it to search for the text itself';
    throw new ParseError(`No field called ${name}${hint}`, start, start + name.length, {
      fix: fix || undefined
    });
  }

  /**
   * Catches values a field can never hold, which would otherwise read as a
   * truthful "0 results".
   *
   * @param {QueryField} field
   * @param {string} op
   * @param {string[]} values
   * @param {number} start
   */
  checkValues(field, op, values, start) {
    const end = this.pos;
    if (/[<>]/.test(op) && values.length > 1) {
      throw new ParseError(`${op} compares to a single value`, start, end);
    }
    for (const v of values) {
      if (field.levels) {
        const key = v.toLowerCase().replace(/[\s-]/g, '_');
        const known = field.levels.some((l) =>
          field.match === 'prefix' && op === ':' ? l.startsWith(key) : l === key
        );
        if (known || /[*?]/.test(v)) continue;
        const fix = closestWord(key, field.levels);
        throw new ParseError(`${field.key} is one of ${field.levels.join(', ')}`, start, end, {
          incomplete: end >= this.text.length && field.levels.some((l) => l.startsWith(key)),
          fix: fix && values.length === 1 ? fix : undefined
        });
      }
      if ((field.kind === 'number' || field.kind === 'size') && parseQuantity(v) == null) {
        const example = field.kind === 'size' ? '1MB' : '7.5';
        throw new ParseError(`${field.key} takes a number, like ${example}`, start, end);
      }
    }
  }

  /** @param {string} word @returns {QueryNode} */
  keywordTerm(word) {
    this.skipSpace();
    const start = this.pos;
    if (word === 'uses' || word === 'usedby') {
      const dir = word === 'uses' ? 'out' : 'in';
      return { kind: 'rel', dir, rel: USES, deep: true, target: this.target(`${word}:`) };
    }
    const values = this.values(`${word}:`);
    const nodes = values.map((v) => this.keywordValue(word, v, start, values.length === 1));
    if (word === 'type') {
      return { kind: 'type', types: nodes.flatMap((n) => (n.kind === 'type' ? n.types : [])) };
    }
    return nodes.length === 1 ? nodes[0] : { kind: 'or', children: nodes };
  }

  /**
   * @param {string} word
   * @param {string} value
   * @param {number} start
   * @param {boolean} fixable
   * @returns {QueryNode}
   */
  keywordValue(word, value, start, fixable) {
    /** @param {string} what @param {string[]} candidates */
    const unknown = (what, candidates) => {
      const fix = closestWord(value, candidates);
      const typing =
        this.pos >= this.text.length &&
        candidates.some((c) => c.toLowerCase().startsWith(value.toLowerCase()));
      return new ParseError(`No ${what} called ${value}`, start, this.pos, {
        incomplete: typing,
        fix: fixable && fix ? fix : undefined
      });
    };
    if (word === 'type') {
      const type = resolveQueryType(value);
      if (!type) throw unknown('kind of element', Object.keys(QUERY_TYPES));
      return { kind: 'type', types: [type] };
    }
    if (word === 'is') {
      const flag = value.toLowerCase();
      if (!Object.hasOwn(QUERY_FLAGS, flag)) throw unknown('flag', Object.keys(QUERY_FLAGS));
      return { kind: 'is', flag };
    }
    const field = resolveQueryField(value, this.schema);
    if (!field) throw unknown('field', QUERY_FIELD_WORDS.slice(Object.keys(QUERY_KEYWORDS).length));
    return { kind: 'has', field, missing: word === 'missing' };
  }

  /** What a relationship points at: `(query)`, or bare values. @param {string} label */
  target(label) {
    if (this.text[this.pos] === '(') return this.group();
    /** @type {QueryNode[]} */
    const words = this.values(label).map((value) => ({ kind: 'word', value }));
    return words.length === 1
      ? words[0]
      : /** @type {QueryNode} */ ({ kind: 'or', children: words });
  }

  /** @param {RegExpExecArray} m @returns {QueryNode} */
  relation(m) {
    const start = this.pos;
    const dir = m[1] === '->' ? 'out' : 'in';
    this.pos += m[0].length;
    const rel = m[2] ? this.relType(m[2], start + 2) : '';
    let target = null;
    if (this.text[this.pos] === ':') {
      this.pos++;
      this.skipSpace();
      target = this.target(`${m[1]}${rel}:`);
    } else if (this.text[this.pos] === '(') {
      target = this.group();
    }
    return { kind: 'rel', dir, rel, deep: !!m[3], target };
  }

  /** @param {string} word @param {number} start */
  relType(word, start) {
    const known = [...(this.schema.relTypes?.() || []).map((r) => r.value), ...KNOWN_REL_TYPES];
    const exact = known.find((k) => k.toLowerCase() === word.toLowerCase());
    if (exact) return exact;
    const fix = closestWord(word, known);
    const end = start + word.length;
    const typing = this.pos >= this.text.length;
    throw new ParseError(`No relationship called ${word}`, start, end, {
      incomplete: typing && known.some((k) => k.toLowerCase().startsWith(word.toLowerCase())),
      fix: fix || undefined
    });
  }
}

/**
 * Parses query text. Exactly one of `ast` and `error` is set, or neither when
 * the text is blank.
 *
 * @param {string} text
 * @param {QuerySchema} [schema]
 * @returns {{ast: QueryNode|null, error: QueryError|null}}
 */
export function parseQuery(text, schema = {}) {
  const source = String(text || '');
  if (!source.trim()) return { ast: null, error: null };
  try {
    return { ast: new Parser(source, schema).parse(), error: null };
  } catch (err) {
    if (!(err instanceof ParseError)) throw err;
    const { message, start, end, incomplete, fix } = err;
    return { ast: null, error: { message, start, end, incomplete, fix } };
  }
}

/**
 * Whether text typed in an ordinary search box is meant as a query. It takes a
 * field or a relationship to say so: `AND` and `OR` alone are not enough, since
 * license expressions are full of them.
 *
 * @param {string} text
 * @param {QuerySchema} [schema]
 * @returns {boolean}
 */
export function isStructuredQuery(text, schema = {}) {
  const bare = String(text || '').replace(/"[^"]*("|$)/g, (q) => ' '.repeat(q.length));
  if (/(^|[\s(-])(->|<-)[A-Za-z(+:]/.test(bare)) return true;
  for (const m of bare.matchAll(/(^|[\s(-])([A-Za-z_][\w.]*)(:|!=|>=|<=|=|~|>|<)/g)) {
    const [whole, , name, op] = m;
    if (isScheme(name, op, bare.slice(m.index + whole.length))) continue;
    if (Object.hasOwn(QUERY_KEYWORDS, name.toLowerCase())) return true;
    if (resolveQueryField(name, schema)) return true;
    // A near miss on a longer word is a typo worth reporting, not a plain search
    // that would silently find nothing.
    if (op === ':' && name.length > 4 && closestWord(name, QUERY_FIELD_WORDS)) return true;
  }
  return false;
}

const UNITS = {
  '': 1,
  b: 1,
  kb: 1e3,
  mb: 1e6,
  gb: 1e9,
  tb: 1e12,
  kib: 1024,
  mib: 1024 ** 2,
  gib: 1024 ** 3
};

/**
 * Reads a number with an optional size unit or percent sign.
 *
 * @param {any} value
 * @returns {number|null}
 */
export function parseQuantity(value) {
  const m = /^\s*(\d+(?:\.\d+)?|\.\d+)\s*(%|[a-z]*)\s*$/i.exec(String(value));
  if (!m) return null;
  if (m[2] === '%') return Number(m[1]) / 100;
  let unit = m[2].toLowerCase();
  if (/^[kmgt]$/.test(unit)) unit += 'b';
  return Object.hasOwn(UNITS, unit) ? Number(m[1]) * UNITS[unit] : null;
}

/**
 * Quotes a value when it would not read back as one word.
 *
 * @param {string} value
 * @returns {string}
 */
export function quoteQueryValue(value) {
  const s = String(value).replace(/"/g, '');
  return !s || /[\s(),]/.test(s) ? `"${s}"` : s;
}

/**
 * Narrows a query with one more term.
 *
 * @param {string} text
 * @param {string} term
 * @param {QuerySchema} [schema]
 * @returns {string}
 */
export function narrowQuery(text, term, schema) {
  const source = String(text || '').trim();
  if (!source) return term;
  return parseQuery(source, schema).ast?.kind === 'or'
    ? `(${source}) ${term}`
    : `${source} ${term}`;
}

/** @param {string[]} items @param {string} word */
function sentenceList(items, word) {
  if (items.length < 2) return items.join('');
  return `${items.slice(0, -1).join(', ')} ${word} ${items[items.length - 1]}`;
}

/** @param {string[]} values */
const quoted = (values) =>
  sentenceList(
    values.map((v) => `“${v}”`),
    'or'
  );

/** @param {string} noun */
const withArticle = (noun) => `${/^[aeiou]/i.test(noun) ? 'an' : 'a'} ${noun}`;

const COMPARISONS = {
  ':': 'matching',
  '~': 'matching the pattern',
  '>': 'above',
  '>=': 'of at least',
  '<': 'below',
  '<=': 'of at most',
  '=': 'equal to',
  '!=': 'other than'
};

/** @param {QueryNode} node @returns {string} */
function describeNode(node) {
  switch (node.kind) {
    case 'and':
    case 'or':
      return sentenceList(
        node.children.map((c) =>
          c.kind === 'and' || c.kind === 'or' ? `(${describeNode(c)})` : describeNode(c)
        ),
        node.kind
      );
    case 'not':
      return `is not one that ${describeNode(node.child)}`;
    case 'word':
      return `mentions “${node.value}”`;
    case 'type':
      return `is ${sentenceList(
        node.types.map((t) => withArticle(t.label)),
        'or'
      )}`;
    case 'has':
      return `has ${node.missing ? `no ${node.field.noun}` : withArticle(node.field.noun)}`;
    case 'is':
      return QUERY_FLAGS[node.flag].says;
    case 'field': {
      const what = node.field.phrase || withArticle(node.field.noun);
      return `has ${what} ${COMPARISONS[node.op]} ${quoted(node.values)}`;
    }
    case 'rel': {
      const { dir, rel, deep, target } = node;
      let what = 'something';
      if (target?.kind === 'word') what = `“${target.value}”`;
      else if (target) {
        const compound = target.kind === 'and' || target.kind === 'or';
        const condition = describeNode(target);
        what = `something that ${compound ? `(${condition})` : condition}`;
      }
      if (rel === USES) return `${dir === 'out' ? 'uses' : 'is used by'} ${what}, directly or not`;
      const hops = deep ? ', over any number of hops' : '';
      const link = rel || 'any relationship';
      return dir === 'out'
        ? `points through ${link} to ${what}${hops}`
        : `is pointed at through ${link} by ${what}${hops}`;
    }
  }
}

/**
 * Says in a sentence what a query was understood to mean.
 *
 * @param {QueryNode|null} ast
 * @returns {string}
 */
export function describeQuery(ast) {
  if (!ast) return '';
  // Leading with the kind reads best: "Each package that..." over "is a package".
  const parts = ast.kind === 'and' ? ast.children : [ast];
  const type = parts.find((p) => p.kind === 'type');
  const rest = parts.filter((p) => p !== type);
  const types = type?.kind === 'type' ? type.types : [{ label: 'element', plural: 'elements' }];
  if (!rest.length) {
    return `All ${sentenceList(
      types.map((t) => t.plural),
      'and'
    )}`;
  }
  const subject = sentenceList(
    types.map((t) => t.label),
    'or'
  );
  const what = describeNode(rest.length === 1 ? rest[0] : { kind: 'and', children: rest });
  return `Each ${subject} that ${what}`;
}

const COMPLETION_CAP = 8;

/**
 * @typedef {Object} QueryCompletion
 * @property {string} insert - replaces the text between `from` and `to`
 * @property {string} label
 * @property {string} hint
 * @property {number|null} count - elements carrying the value, when known
 */

/**
 * Suggestions for the word under the caret.
 *
 * @param {string} text
 * @param {number} caret
 * @param {QuerySchema} [schema]
 * @returns {{from: number, to: number, items: QueryCompletion[]}}
 */
export function completeQuery(text, caret, schema = {}) {
  const before = text.slice(0, caret);
  const none = { from: caret, to: caret, items: [] };
  // The value being typed: after the operator, or after the last comma.
  const inValue =
    /(?:^|[\s(-])([A-Za-z_][\w.]*)(:|!=|=|>=|<=|>|<)(?:(?:[^\s(),"]|"[^"]*"|,)*,)?("[^"]*|[^\s"(),]*)$/.exec(
      before
    );
  if (inValue && !isScheme(inValue[1], inValue[2], '')) {
    const [, name, , typed] = inValue;
    const items = completeValue(name, typed.replace('"', ''), schema);
    return { from: caret - typed.length, to: caret, items };
  }
  if ((before.match(/"/g) || []).length % 2) return none; // inside a quoted text

  const arrow = /(?:^|[\s(-])(->|<-)([A-Za-z]*)$/.exec(before);
  if (arrow) {
    const typed = arrow[2].toLowerCase();
    const items = (schema.relTypes?.() || [])
      .filter((r) => r.value.toLowerCase().startsWith(typed) && r.value !== arrow[2])
      .slice(0, COMPLETION_CAP)
      .map((r) => ({ insert: r.value, label: arrow[1] + r.value, hint: '', count: r.count }));
    return { from: caret - arrow[2].length, to: caret, items };
  }

  const word = /(?:^|[\s(-])([A-Za-z_][\w.]*)$/.exec(before);
  if (!word) return none;
  const typed = word[1].toLowerCase();
  const items = [];
  for (const key of ['type', 'has', 'missing', 'uses', 'usedby', 'is']) {
    if (key.startsWith(typed)) {
      items.push({ insert: `${key}:`, label: `${key}:`, hint: QUERY_KEYWORDS[key], count: null });
    }
  }
  for (const key of QUERY_FIELD_WORDS) {
    const field = resolveQueryField(key);
    if (!field || field.key !== key || !key.startsWith(typed)) continue;
    items.push({ insert: `${key}:`, label: `${key}:`, hint: field.hint, count: null });
  }
  return { from: caret - word[1].length, to: caret, items: items.slice(0, COMPLETION_CAP) };
}

/**
 * @param {string} name
 * @param {string} typed
 * @param {QuerySchema} schema
 * @returns {QueryCompletion[]}
 */
function completeValue(name, typed, schema) {
  const word = name.toLowerCase();
  /** @type {Array<{value: string, hint?: string, count: number|null}>} */
  let options = [];
  if (word === 'type') {
    options = (schema.types?.() || []).map((t) => ({
      ...t,
      hint: QUERY_TYPES[t.value]?.plural || ''
    }));
  } else if (word === 'has' || word === 'missing') {
    options = QUERY_FIELD_WORDS.filter((w) => resolveQueryField(w)?.key === w).map((w) => ({
      value: w,
      hint: resolveQueryField(w)?.hint,
      count: null
    }));
  } else if (word === 'is') {
    options = Object.entries(QUERY_FLAGS).map(([value, f]) => ({
      value,
      hint: f.hint,
      count: null
    }));
  } else {
    const field = resolveQueryField(name, schema);
    if (field?.enumerable) options = schema.values?.(field) || [];
  }
  const q = typed.toLowerCase();
  const starts = options.filter((o) => o.value.toLowerCase().startsWith(q));
  const contains = options.filter((o) => {
    const at = o.value.toLowerCase().indexOf(q);
    return at > 0;
  });
  return [...starts, ...contains]
    .filter((o) => o.value !== typed)
    .slice(0, COMPLETION_CAP)
    .map((o) => ({
      insert: quoteQueryValue(o.value),
      label: o.value,
      hint: o.hint || '',
      count: o.count ?? null
    }));
}
