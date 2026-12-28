import assert from 'node:assert/strict';
import test from 'node:test';

import { buildImpactAdjacency } from '../src/lib/impact.js';
import { getNodeType } from '../src/lib/nodes.js';
import {
  evidenceLabels,
  orderVersions,
  queryEvidence,
  runQuery,
  wildcardMatch
} from '../src/lib/query-eval.js';
import {
  completeQuery,
  describeQuery,
  isStructuredQuery,
  narrowQuery,
  parseQuantity,
  parseQuery
} from '../src/lib/query.js';

const pkg = (id, name, props = {}) => ({
  spdxId: id,
  type: 'software_Package',
  name,
  ...props
});

const ELEMENTS = [
  pkg('p:app', 'app', { software_packageVersion: '1.0.0', suppliedBy: 'a:acme' }),
  pkg('p:tls', 'mbedtls', {
    software_packageVersion: '3.10.0',
    software_packageUrl: 'pkg:github/Mbed-TLS/mbedtls@3.10.0',
    software_primaryPurpose: 'library'
  }),
  pkg('p:tf', 'trusted-firmware', { software_packageVersion: '3.9.1' }),
  pkg('p:lone', 'lonely', { software_copyrightText: 'NOASSERTION' }),
  { spdxId: 'f:main', type: 'software_File', name: 'src/main.c', software_artifactSize: 2_500_000 },
  { spdxId: 'f:hdr', type: 'software_File', name: 'src/main.cpp', software_artifactSize: 10 },
  { spdxId: 'a:acme', type: 'Organization', name: 'Acme' },
  { spdxId: 'v:1', type: 'security_Vulnerability', name: 'CVE-2026-0001' },
  { spdxId: 'v:2', type: 'security_Vulnerability', name: 'CVE-2026-0002' }
];
const RELS = [
  ['p:app', 'contains', ['f:main', 'f:hdr']],
  ['p:app', 'dependsOn', ['p:tf']],
  ['p:tf', 'hasStaticLink', ['p:tls']],
  ['p:tls', 'dependsOn', ['p:tf']] // a cycle, which must not hang the walk
].map(([from, relationshipType, to]) => ({ from, relationshipType, to }));
const LICENSES = {
  'p:app': ['LGPL-2.1-only'],
  'p:tls': ['Apache-2.0 OR GPL-2.0-or-later'],
  'p:tf': ['NOASSERTION'],
  'f:main': ['LicenseRef-scancode-foo']
};
const V1 = {
  name: 'CVE-2026-0001',
  severity: 'critical',
  cvss: { score: 9.8 },
  epss: { probability: 0.6 },
  kev: true
};
const V2 = { name: 'CVE-2026-0002', severity: 'high', cvss: { score: 7.5 }, epss: null, kev: true };
const VULNS = {
  'p:tls': [{ vuln: V1, status: 'affected' }],
  'p:tf': [{ vuln: V2, status: 'not_affected' }],
  'v:1': [{ vuln: V1, status: 'affected' }],
  'v:2': [{ vuln: V2, status: 'not_affected' }]
};

function makeContext() {
  const entries = ELEMENTS.map((el) => ({
    id: el.spdxId,
    el,
    nodeType: getNodeType(el),
    name: el.name
  }));
  const { childIndex, parentIndex } = buildImpactAdjacency(RELS);
  return {
    entries,
    byId: new Map(entries.map((e) => [e.id, e])),
    relFrom: (id) => RELS.filter((r) => r.from === id),
    relTo: (id) => RELS.filter((r) => r.to.includes(id)),
    usesOf: (id) => childIndex.get(id) || [],
    usersOf: (id) => parentIndex.get(id) || [],
    licensesOf: (id) => LICENSES[id] || [],
    suppliersOf: (el) => (el.suppliedBy ? ['Acme'] : []),
    vulnsOf: (id) => VULNS[id] || [],
    safetyStatusOf: () => '',
    isRoot: (id) => id === 'p:app'
  };
}

const SCHEMA = {
  property: (word) =>
    word === 'software_artifactsize'
      ? { name: 'software_artifactSize', nodeTypes: new Set(['file']) }
      : null,
  relTypes: () => [
    { value: 'dependsOn', count: 2 },
    { value: 'contains', count: 1 }
  ],
  types: () => [
    { value: 'package', count: 4 },
    { value: 'file', count: 2 }
  ],
  values: (field) => (field.key === 'license' ? [{ value: 'MIT OR Apache-2.0', count: 3 }] : [])
};

const ctx = makeContext();
function ids(text) {
  const { ast, error } = parseQuery(text, SCHEMA);
  assert.equal(error, null, `${text}: ${error?.message}`);
  return runQuery(ast, ctx).map((e) => e.id);
}
const errorOf = (text) => parseQuery(text, SCHEMA).error;

test('bare words, fields, and lists of values', () => {
  assert.deepEqual(ids('mbed'), ['p:tls']);
  assert.deepEqual(ids('"trusted-firmware"'), ['p:tf']);
  assert.deepEqual(ids('name:lonely,app'), ['p:app', 'p:lone']);
  assert.deepEqual(ids('name=app'), ['p:app']);
  assert.deepEqual(ids('license: LGPL'), ['p:app'], 'a space after the colon is fine');
  assert.deepEqual(ids('supplier:acme'), ['p:app']);
  assert.deepEqual(ids('pkg:github/Mbed-TLS/mbedtls'), ['p:tls'], 'a pasted purl is a word');
});

test('versions compare as versions, not as decimals', () => {
  assert.deepEqual(ids('version>3.9.1'), ['p:tls']);
  assert.deepEqual(ids('version:>=3.9.1'), ['p:tls', 'p:tf']);
  assert.ok(orderVersions('3.10', '3.9') > 0);
  assert.ok(orderVersions('1.0-rc1', '1.0') < 0);
  assert.ok(orderVersions('1.0a1', '1.0') < 0);
  assert.ok(orderVersions('1.1.1a', '1.1.1') > 0, 'an OpenSSL patch letter is not a prerelease');
  assert.ok(orderVersions('1:2.3-1', '2.3') > 0, 'a Debian epoch is not the major version');
  assert.equal(orderVersions('v1.0', '1.0.0'), 0);
  assert.equal(orderVersions('52bbe38ab5b999147169d83eb50a6a0a6d02b84e', '1.0'), null);
});

test('a license matches from the start of each id', () => {
  assert.deepEqual(ids('license:GPL'), ['p:tls'], 'GPL is not LGPL');
  assert.deepEqual(ids('license:foo'), [], 'LicenseRef-scancode-foo does not start with foo');
  assert.deepEqual(ids('license:scancode-foo'), ['f:main']);
  assert.deepEqual(ids('license!=LGPL-2.1-only'), ['p:tls', 'f:main']);
});

test('missing is limited to the kinds a field makes sense for', () => {
  assert.deepEqual(ids('missing:license'), ['p:tf', 'p:lone'], 'NOASSERTION is not a license');
  assert.deepEqual(ids('missing:copyright name:lonely'), ['p:lone']);
  assert.deepEqual(ids('has:purl'), ['p:tls']);
  assert.deepEqual(ids('missing:software_artifactSize'), []);
});

test('sizes, extensions, wildcards, and patterns', () => {
  assert.deepEqual(ids('size>1MB'), ['f:main']);
  assert.deepEqual(ids('software_artifactSize<1000'), ['f:hdr']);
  assert.deepEqual(ids('ext:c'), ['f:main'], 'c is not cpp');
  assert.deepEqual(ids('name:src/*.c'), ['f:main']);
  assert.deepEqual(ids('name~/^(app|lonely)$/'), ['p:app', 'p:lone']);
  assert.equal(parseQuantity('1.5k'), 1500);
  assert.equal(parseQuantity('50%'), 0.5);
  assert.equal(parseQuantity('big'), null);
  assert.ok(wildcardMatch('*a*b', 'xxaxxb'));
  assert.ok(!wildcardMatch('a?', 'a'));
});

test('a pattern with many wildcards stays fast', () => {
  const started = performance.now();
  assert.equal(wildcardMatch('*a'.repeat(40) + 'b', 'a'.repeat(5000)), false);
  assert.ok(performance.now() - started < 1000);
});

test('risk fields read open vulnerabilities only', () => {
  assert.deepEqual(ids('type:package severity>=high'), ['p:tls'], 'not_affected is not open');
  assert.deepEqual(ids('type:package cve:CVE-2026'), ['p:tls', 'p:tf']);
  assert.deepEqual(ids('vex:affected type:package'), ['p:tls'], 'affected is not not_affected');
  assert.deepEqual(ids('type:package is:exploited'), ['p:tls']);
  assert.deepEqual(ids('type:vulnerability severity>=high'), ['v:1', 'v:2']);
  assert.deepEqual(ids('type:package epss>50%'), ['p:tls']);
});

test('relationships take a whole query on the far end', () => {
  assert.deepEqual(ids('->dependsOn(name:trusted*)'), ['p:app', 'p:tls']);
  assert.deepEqual(ids('->DEPENDSON'), ['p:app', 'p:tls'], 'case does not matter');
  assert.deepEqual(ids('<-contains(type:package missing:cpe)'), ['f:main', 'f:hdr']);
  assert.deepEqual(ids('-->contains type:package'), ['p:tls', 'p:tf', 'p:lone']);
});

test('uses and usedby follow every dependency edge, through cycles', () => {
  assert.deepEqual(ids('uses:mbedtls'), ['p:app', 'p:tls', 'p:tf']);
  assert.deepEqual(ids('usedby:app'), ['p:tls', 'p:tf', 'f:main', 'f:hdr']);
  assert.deepEqual(ids('uses:(severity:critical) is:root'), ['p:app']);
  assert.deepEqual(ids('->dependsOn(name:mbedtls)'), [], 'one hop is one hop');
  assert.deepEqual(ids('->+(name:mbedtls) name:app'), ['p:app']);
});

test('a relationship may list more elements than a call takes arguments', () => {
  const many = Array.from({ length: 300_000 }, (_, i) => `x${i}`);
  const rel = { from: 'p:app', relationshipType: 'contains', to: many };
  const entries = [...ctx.entries, { id: 'x7', el: null, nodeType: 'file', name: 'x7' }];
  const wide = { ...ctx, entries, relFrom: (id) => (id === 'p:app' ? [rel] : []) };
  const { ast } = parseQuery('<-contains(name=app)', SCHEMA);
  assert.deepEqual(
    runQuery(ast, wide).map((e) => e.id),
    ['x7']
  );
});

test('is:orphan and is:root', () => {
  assert.deepEqual(ids('is:orphan'), ['p:lone']);
  assert.deepEqual(ids('is:root'), ['p:app']);
});

test('and binds tighter than or, and negation applies to one term', () => {
  assert.deepEqual(ids('name:app version:1 OR name:lonely'), ['p:app', 'p:lone']);
  assert.deepEqual(ids('type:package -has:version'), ['p:lone']);
  assert.deepEqual(ids('type:package NOT (name:app OR name:lonely)'), ['p:tls', 'p:tf']);
});

test('errors point at the problem and offer a fix', () => {
  const typo = errorOf('type:package lciense:MIT');
  assert.equal(typo.fix, 'license');
  assert.deepEqual([typo.start, typo.end], [13, 20]);
  assert.equal(errorOf('type:pakage').fix, 'package');
  assert.equal(errorOf('severity>=hihg').fix, 'high');
  assert.equal(errorOf('->dependOn(name:x)').fix, 'dependsOn');
  assert.match(errorOf('size>big').message, /takes a number/);
  assert.match(errorOf('name:a)').message, /closes nothing/);
  assert.match(errorOf('name~[').message, /regular expression/);
  assert.match(errorOf('name~/(a+)+$/').message, /hang/);
  assert.match(errorOf('OR name:a').message, /both sides/);
});

test('text that merely stops early is flagged as incomplete', () => {
  for (const text of ['license:', 'name:a,', '(name:a', 'name:"a', 'name:a OR', 'type:pack']) {
    assert.equal(errorOf(text)?.incomplete, true, text);
  }
  assert.equal(errorOf('type:nonsense').incomplete, false);
});

test('ordinary searches are not mistaken for queries', () => {
  for (const text of [
    'openssl',
    'MIT OR Apache-2.0',
    'pkg:npm/lodash@4.17.21',
    'https://example.com/a',
    'C:\\src',
    'foo -> bar',
    '->',
    'naem:x', // too short a word to tell a typo from a prefix like urn:
    '"license:MIT"',
    ''
  ]) {
    assert.equal(isStructuredQuery(text, SCHEMA), false, text);
  }
  for (const text of [
    'license:MIT',
    'zlib missing:cpe',
    '->dependsOn',
    'version>=3',
    'licens:MIT'
  ]) {
    assert.equal(isStructuredQuery(text, SCHEMA), true, text);
  }
});

test('describeQuery reads as a sentence', () => {
  const say = (text) => describeQuery(parseQuery(text, SCHEMA).ast);
  assert.equal(say('type:package missing:license'), 'Each package that has no license');
  assert.equal(say('type:package,file'), 'All packages and files');
  assert.equal(
    say('type:package severity>=high uses:mbedtls'),
    'Each package that has an open vulnerability with a severity of at least “high” and uses “mbedtls”, directly or not'
  );
  assert.equal(
    say('type:package usedby:(is:root OR name:app)'),
    'Each package that is used by something that (is a root of the SBOM or has a name matching “app”), directly or not'
  );
  assert.equal(say('-has:version'), 'Each element that is not one that has a version');
});

test('completions follow the caret', () => {
  const at = (text) => completeQuery(text, text.length, SCHEMA);
  assert.ok(at('lic').items.some((i) => i.insert === 'license:'));
  assert.deepEqual(
    at('type:').items.map((i) => i.insert),
    ['package', 'file']
  );
  const license = at('type:package license:mi');
  assert.equal(license.from, 21);
  assert.equal(license.items[0].insert, '"MIT OR Apache-2.0"');
  assert.equal(at('license:"MIT O').from, 8, 'an open quote is replaced too');
  assert.equal(at('type:package,fi').items[0].insert, 'file');
  assert.equal(at('->dep').items[0].insert, 'dependsOn');
  assert.equal(at('missing:sup').items[0].insert, 'supplier');
  assert.deepEqual(at('"some text').items, []);
  assert.deepEqual(at('type:package ').items, []);
});

test('narrowing a query keeps what it meant', () => {
  assert.equal(narrowQuery('', 'type:file'), 'type:file');
  assert.equal(narrowQuery('a b', 'type:file'), 'a b type:file');
  assert.equal(narrowQuery('a OR b', 'type:file'), '(a OR b) type:file');
});

test('evidence leads with what made the element match', () => {
  const shown = (text, id) =>
    queryEvidence(parseQuery(text, SCHEMA).ast).map((x) => [
      x.field.key,
      evidenceLabels(x, ctx.byId.get(id), ctx)
    ]);
  const both = { ...ctx, vulnsOf: () => [...VULNS['p:tls'], { vuln: V2, status: 'affected' }] };
  const [cve] = queryEvidence(parseQuery('cve:0002').ast);
  assert.deepEqual(evidenceLabels(cve, ctx.byId.get('p:tls'), both), [
    'CVE-2026-0002',
    'CVE-2026-0001'
  ]);
  const [severity] = queryEvidence(parseQuery('has:severity').ast);
  assert.deepEqual(evidenceLabels(severity, ctx.byId.get('p:tls'), both), ['critical', 'high']);
  assert.deepEqual(shown('license:GPL has:version missing:cpe -supplier:x uses:(cve:1)', 'p:tls'), [
    ['license', ['Apache-2.0 OR GPL-2.0-or-later']],
    ['version', ['3.10.0']]
  ]);
});
