'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const spl = require('../js/spl.js');

// Line breaks and indentation in the hand-written base query are free-form and
// not significant to SPL, so compare with every whitespace run collapsed and
// spaces after commas dropped.
const norm = (s) => s.replace(/\s+/g, ' ').replace(/, /g, ',').trim();

test('default source block matches the base query exactly, including tabs', () => {
  const base = fs.readFileSync(path.join(__dirname, 'base.spl'), 'utf8').replace(/\r/g, '');
  const head = base.slice(0, base.indexOf('\n)\n') + 3);
  assert.ok(spl.generate(spl.DEFAULT_CONFIG).startsWith(head));
});

test('default config reproduces the base query', () => {
  const base = fs.readFileSync(path.join(__dirname, 'base.spl'), 'utf8');
  assert.strictEqual(norm(spl.generate(spl.DEFAULT_CONFIG)), norm(base));
});

test('Layer=case() follows layer number order, LayerName=case() keeps list order', () => {
  const out = spl.generate(spl.DEFAULT_CONFIG);
  // one condition per line, then events with no layer are dropped
  assert.ok(out.includes('| eval LayerName=case(match(_raw,"\\[SPLMessage\\]|\\[MightyMessage\\]"),"eComm",\n    match(_raw,"\\[SPLHostMessage\\]|\\[MightyHostMessage\\]"),"Enterprise",\n'));
  assert.ok(out.includes('"Host",\n    match(_raw,"(?i)WSAppLog|Apsect|Aspect|IDMAppLog|FRAppLog"),"MS")\n| where isnotnull(LayerName)\n'));
  assert.ok(out.includes('| eval Layer=case(LayerName="eComm",1,\n    LayerName="Enterprise",2,\n    LayerName="MS",2,\n    LayerName="Host",3)\n'));
});

test('search terms are quoted, escaped and OR-joined; empty list drops the line', () => {
  const cfg = spl.clone(spl.DEFAULT_CONFIG);
  cfg.terms = ['abc', 'a"b'];
  // right after the source block, without a leading |
  assert.match(spl.generate(cfg), /^\)\n\("abc" OR "a\\"b"\)\n\| eval/m);
  cfg.terms = ['abc'];
  assert.match(spl.generate(cfg), /^\)\n"abc"\n\| eval/m, 'one term: no parentheses');
  cfg.terms = [];
  assert.match(spl.generate(cfg), /^\)\n\| eval/m);
});

test('parseTerms splits on newlines and commas', () => {
  assert.deepStrictEqual(spl.parseTerms(' a\r\nb, c,,\n'), ['a', 'b', 'c']);
});

test('adding a source and removing a param', () => {
  const cfg = spl.clone(spl.DEFAULT_CONFIG);
  cfg.sources.push({ enabled: true, source: '/var/log/pods/spl-opi-*.log', filter: '"OPIAppLog"' });
  cfg.params = cfg.params.slice(0, 1);
  const out = spl.generate(cfg);
  assert.match(out, /\n\tOR\n\t\(\n\t\tsource="\/var\/log\/pods\/spl-opi-\*\.log"\n\t\t"OPIAppLog"\n\t\)\n\)\n/);
  assert.match(out, /\| eval Params=mvappend\(\n    if\(isnotnull\(transactionRef\).*"TxnRefNo="\.transactionRef, null\(\)\)\n\)$/m);
  assert.doesNotMatch(out, /transactionCode/);
});

test('disabled sources are left out', () => {
  const cfg = spl.clone(spl.DEFAULT_CONFIG);
  cfg.sources[2].enabled = false;
  cfg.sources[3].enabled = false;
  assert.doesNotMatch(spl.generate(cfg), /spl-ms/);
});

test('default config has no warnings', () => {
  assert.deepStrictEqual(spl.validate(spl.DEFAULT_CONFIG), []);
});

test('ungrouped sources and a Layer<=2 first rule are flagged', () => {
  const cfg = spl.clone(spl.DEFAULT_CONFIG);
  cfg.groupSources = false;
  cfg.dirWordRex = String.raw`(?i)\b(?<DirWord>Request|Response)\b`;
  cfg.directionFirst = 'Layer<=2,DirWord';
  const w = spl.validate(cfg);
  assert.strictEqual(w.length, 2);
  assert.ok(w.some((m) => /not grouped/.test(m)));
  assert.ok(w.some((m) => /Layer<=2\) also matches eComm, Enterprise, MS/.test(m)));
});

test('ungrouped sources share only the outer parentheses', () => {
  const cfg = spl.clone(spl.DEFAULT_CONFIG);
  cfg.groupSources = false;
  assert.ok(spl.generate(cfg).startsWith('(\n\tsource="/var/log/pods/spl-banking-*log"\n\t("[SPLMessage]" OR "[MightyMessage]")\n\t("- Request -" OR "- Response -")\n\tOR\n\tsource="/var/log/pods/spl-banking-*log"\n\t("[SPLHostMessage]" OR "[MightyHostMessage]")\n\t("[Request]" OR "[Response]")\n\tOR\n'));
});

test('DirWord and rex lines without a named group are flagged', () => {
  const cfg = spl.clone(spl.DEFAULT_CONFIG);
  cfg.dirWordRex = String.raw`(?i)\b(?:DirWord=Request|Response)\b`;
  cfg.directionFirst = 'LayerName="eComm",case(lower(DirWord)="request","Request",lower(DirWord)="response","Response")';
  const w = spl.validate(cfg);
  assert.ok(w.some((m) => /no \(\?<DirWord>/.test(m)));
  assert.ok(w.some((m) => /reject.*\(\?:DirWord=Request/.test(m)));
});

test('Params rules extract from the JSON key formats seen in the logs', () => {
  const toJs = (rex) => new RegExp(rex.replace(/\\"/g, '"').replace(/^\(\?i\)/, ''), 'i');
  const [ref, code] = spl.DEFAULT_CONFIG.params.map((p) => toJs(p.rex));
  assert.strictEqual('"transactionReferenceNumber":"9990000000000201"'.match(ref).groups.transactionRef, '9990000000000201');
  assert.strictEqual('{"transactionRef": "ABC123",'.match(ref).groups.transactionRef, 'ABC123');
  assert.strictEqual('{ "transactionCode": "AES01"'.match(code).groups.transactionCode, 'AES01');
  assert.strictEqual(':{"transactionCode":"SEC02"'.match(code).groups.transactionCode, 'SEC02');
});

test('DirectionSymbol is set before ServiceInfo uses it', () => {
  const out = spl.generate(spl.DEFAULT_CONFIG);
  assert.ok(out.indexOf('| eval DirectionSymbol=') < out.indexOf('| eval ServiceInfo='));
});

test('endpoint rules: the API of their layer; several rules for a layer are coalesced', () => {
  const cfg = spl.clone(spl.DEFAULT_CONFIG);
  cfg.endpointRules = [{ field: 'EpA', layer: 'Enterprise', rex: '(?<EpA>\\S+)' }, { field: 'EpX', layer: 'Enterprise', rex: '(?<EpX>\\S+)' }, { field: 'EpY', layer: '', rex: '(?<EpY>\\S+)' }];
  const out = spl.generate(cfg);
  // two rules for Enterprise: EnterpriseEndpoint=coalesce(...) after the rex lines, then used by API=case()
  assert.ok(out.includes('\n| eval EnterpriseEndpoint=coalesce(EpA,EpX)\n'));
  assert.ok(out.includes('\n| eval API=case(LayerName="Enterprise",coalesce(EnterpriseEndpoint,"N/A"),\n'
    + '    LayerName="MS",coalesce(URL,LastMsURL,DGEEndpoint,LastDGEEndpoint,"N/A"),\n'
    + '    LayerName="Host",coalesce(DGEEndpoint,"N/A"))\n'));
  assert.doesNotMatch(out, /eCommEndpoint|eval Endpoint=/);
  assert.ok(spl.validate(cfg).some((w) => /"EpY" has no layer/.test(w)));
  // one rule for a layer: used directly
  cfg.endpointRules = [cfg.endpointRules[0]];
  assert.ok(spl.generate(cfg).includes('| eval API=case(LayerName="Enterprise",coalesce(EpA,"N/A"),'));
});

test('empty DirWord rex and first rule drop out of the query', () => {
  const cfg = spl.clone(spl.DEFAULT_CONFIG);
  cfg.dirWordRex = '';
  cfg.directionFirst = '';
  const out = spl.generate(cfg);
  assert.doesNotMatch(out, /DirWord/);
  assert.match(out, /\| eval Direction=case\(LayerName="eComm" AND/);
});

test('groupSources wraps each source in its own parentheses inside the outer ones', () => {
  const cfg = spl.clone(spl.DEFAULT_CONFIG);
  cfg.groupSources = true;
  const out = spl.generate(cfg);
  assert.ok(out.startsWith('(\n\t(\n\t\tsource="/var/log/pods/spl-banking-*log"\n\t\t("[SPLMessage]" OR "[MightyMessage]")\n\t\t("- Request -" OR "- Response -")\n\t)\n\tOR\n\t(\n\t\tsource="/var/log/pods/spl-banking-*log"\n\t\t("[SPLHostMessage]" OR "[MightyHostMessage]")\n\t\t("[Request]" OR "[Response]")\n\t)\n\tOR\n'));
  assert.match(out, /Response Message"\)\n\t\)\n\)\n\("2576dfc8/);
});

test('a filter with a top-level OR is wrapped in parentheses', () => {
  const cfg = spl.clone(spl.DEFAULT_CONFIG);
  const filter = (f) => { cfg.sources[1].filter = f; return spl.generate(cfg).split('\n')[9].trim(); }; // 2nd source's key filter line
  assert.strictEqual(filter('("A" "x") OR ("B")'), '(("A" "x") OR ("B"))');
  assert.strictEqual(filter('"A" OR "B"'), '("A" OR "B")');
  assert.strictEqual(filter('("A" OR "B")'), '("A" OR "B")', 'already wrapped');
  assert.strictEqual(filter('"A" "B"'), '"A" "B"', 'no top-level OR');
  assert.strictEqual(filter('"x OR y" "B"'), '"x OR y" "B"', 'OR inside quotes');
});

test('validate flags an unnamed rex group and unknown layers', () => {
  const cfg = spl.clone(spl.DEFAULT_CONFIG);
  cfg.sessionRules.push({ field: 'sidOpi', rex: 'sidOpi:([0-9a-f-]{36})' });
  cfg.directions.push({ layer: 'OPI', pattern: 'x', direction: 'Request' });
  const w = spl.validate(cfg);
  assert.ok(w.some((m) => m.includes('sidOpi')));
  assert.ok(w.some((m) => m.includes('"OPI"')));
});

test('session rules: five forms, sessionId is the first one found, else NA', () => {
  const uuid = 'dddddddd-0000-4000-8000-000000000004';
  // SPL rex strings use \" for a literal quote; a leading (?i) becomes the JS i flag.
  const toJs = (rex) => {
    const src = rex.replace(/\\"/g, '"');
    return src.startsWith('(?i)') ? new RegExp(src.slice(4), 'i') : new RegExp(src);
  };
  assert.deepStrictEqual(spl.DEFAULT_CONFIG.sessionRules.map((r) => r.field), ['sidSessionId', 'sidSessionIdentity', 'sidEcomm', 'sidEnterprise', 'sidWls']);
  const [sessionId, sessionIdentity, ecomm, ent, wls] = spl.DEFAULT_CONFIG.sessionRules.map((r) => toJs(r.rex));
  assert.strictEqual(`{"meta":{"sessionId":"${uuid}"}}`.match(sessionId).groups.sidSessionId, uuid);
  // any value up to the closing quote, not only a UUID; an empty value is not a session
  assert.strictEqual('{"meta":{"sessionId": "ABC-123_x"}}'.match(sessionId).groups.sidSessionId, 'ABC-123_x');
  assert.strictEqual('{"sessionId":""}'.match(sessionId), null);
  assert.strictEqual(`{"requesterContext":{"sessionIdentity": "${uuid}"}}`.match(sessionIdentity).groups.sidSessionIdentity, uuid);
  assert.strictEqual('{"sessionIdentity":"S-0042"}'.match(sessionIdentity).groups.sidSessionIdentity, 'S-0042');
  assert.strictEqual('{"sessionIdentity":""}'.match(sessionIdentity), null);
  assert.strictEqual(`{"sessionIdentity":"${uuid}"}`.match(sessionId), null, 'sessionId is not sessionIdentity');
  // sidEcomm: the value in the brackets right after [SPLMessage] (any value, not only a UUID)
  assert.strictEqual(`INFO [SPLMessage][${uuid}][U] -/x - Request -\n{"a":1}`.match(ecomm).groups.sidEcomm, uuid);
  assert.strictEqual('INFO [SPLMessage][S-0042][U][VN]'.match(ecomm).groups.sidEcomm, 'S-0042');
  assert.strictEqual('INFO [MightyMessage][M-0007][U][VN]'.match(ecomm).groups.sidEcomm, 'M-0007');
  assert.strictEqual('INFO [SPLMessage][][U] {"a":1}'.match(ecomm), null, 'empty brackets: no session');
  // sidEnterprise: the value in the brackets right after [SPLHostMessage] (no space allowed between)
  assert.strictEqual(`INFO [SPLHostMessage][${uuid}]|[u] - /x - [Request]: {"a":1}`.match(ent).groups.sidEnterprise, uuid);
  assert.strictEqual(`INFO [SPLHostMessage] [${uuid}]|[<<USER_ID>>]`.match(ent), null, 'a space before [ is not read');
  assert.strictEqual('INFO [MightyHostMessage][H-0003]|[u]'.match(ent).groups.sidEnterprise, 'H-0003');
  assert.strictEqual(`| CIF:<<CIF_NUM>> | WLS:${uuid} | MS`.match(wls).groups.sidWls, uuid);
  // any value up to a space or |, not only a UUID; an empty WLS: is not a session
  assert.strictEqual('| WLS: S-0042 | SSO:'.match(wls).groups.sidWls, 'S-0042');
  assert.strictEqual('| WLS: | SSO:'.match(wls), null);
  // sessionId per layer (Session order), each layer falling back to NA
  assert.ok(spl.generate(spl.DEFAULT_CONFIG).includes('\n| eval sessionId=case(LayerName="eComm", coalesce(sidSessionId, sidSessionIdentity, sidEcomm, "NA"),\n'
    + '    LayerName="Enterprise", coalesce(sidSessionId, sidSessionIdentity, sidEnterprise, "NA"),\n'
    + '    LayerName="Host", coalesce(sidSessionId, sidSessionIdentity, sidWls, "NA"),\n'
    + '    LayerName="MS", coalesce(sidSessionId, sidSessionIdentity, sidWls, "NA"),\n'
    + '    true(),"NA")\n'));
  // no Session order: one coalesce() of all rules in list order
  const flat = spl.clone(spl.DEFAULT_CONFIG);
  flat.sessionOrder = [];
  assert.match(spl.generate(flat), /\n\| eval sessionId=coalesce\(sidSessionId, sidSessionIdentity, sidEcomm, sidEnterprise, sidWls, "NA"\)\n/);
  // an unknown field in the order is flagged
  flat.sessionOrder = [{ layer: 'eComm', fields: 'sidEcomm, sidNope' }];
  assert.ok(spl.validate(flat).some((w) => /"sidNope", which is not a Session Rule field/.test(w)));
});

test('Flow format: per-layer indent and [?]/[!] direction markers', () => {
  const out = spl.generate(spl.DEFAULT_CONFIG);
  assert.match(out, /\| eval Indent=case\(LayerName="eComm","",LayerName="Enterprise","> ",LayerName="Host",">>> ",LayerName="MS",">> "\)/);
  assert.match(out, /\| eval DirectionSymbol=if\(Direction="Request","\?","!"\)/);
  // the head and the extra lines, without a space before [?] / [!]
  assert.ok(out.includes('\n| eval FlowHead=printf("%s%s: %s[%s]",Indent,DisplayLayer, coalesce(API,"N/A"),DirectionSymbol)\n'));
  assert.ok(out.includes('\n| eval ServiceLines=if(LayerName="Host",mvmap(HostPairs,printf("- [%s][%s]",HostPairs,DirectionSymbol)),null())\n'));
  assert.ok(out.includes('\n| eval MsDetails=if(LayerName="MS" AND isnotnull(LastDGEEndpoint),printf("Endpoint: %s",LastDGEEndpoint),null())\n'));
  assert.ok(out.includes('\n| eval ServiceInfo=Flow'), 'ServiceInfo stays for the table');
  assert.ok(out.includes('\n    LayerName="Host",coalesce(DGEEndpoint,"N/A"))\n| eval PairKey='), 'API for Host');
  assert.ok(out.includes('| eval PairKey=case(LayerName="Host",printf("%s|%s|%s",LayerName,coalesce(DGEEndpoint,"N/A"),coalesce(mvjoin(HostPairs,"|"),"N/A")),\n'
    + '      true(),printf("%s|%s",LayerName,coalesce(API,"N/A")))\n'));
});

test('URL, eCommEndpoint (eComm) and EnterpriseEndpoint (Enterprise) read their line formats', () => {
  // SPL rex strings use \" for a literal quote; a leading (?i) becomes the JS i flag; a PCRE
  // possessive ++ is read as +.
  const toJs = (rex) => {
    const src = rex.replace(/\\"/g, '"').replace(/\+\+/g, '+');
    return src.startsWith('(?i)') ? new RegExp(src.slice(4), 'i') : new RegExp(src);
  };
  const urlLine = spl.generate(spl.DEFAULT_CONFIG).split('\n').find((l) => l.includes('(?<URL>'));
  const url = toJs(urlLine.match(/"(.*)"$/)[1]);
  assert.strictEqual('RestEndPointUFWAspect: | URL is /dge-idm/idm/user/profile/get:'.match(url).groups.URL, '/dge-idm/idm/user/profile/get');
  assert.strictEqual('WebLogUFWAspect: | URL:/dge-enq/enq/customer/portfolio | StartTime'.match(url).groups.URL, '/dge-enq/enq/customer/portfolio');

  const ecomm = toJs(spl.DEFAULT_CONFIG.endpointRules[0].rex);
  const ent = toJs(spl.DEFAULT_CONFIG.endpointRules[1].rex);
  const head = '[SPLMessage][dddddddd-0000-4000-8000-000000000004][U][VN][9.14][t][Android-SPL][][]';
  // eComm: -/path before "- Request-" / "- Response-"
  for (const dir of ['Request', 'Response']) {
    assert.strictEqual(`${head}-/dge-asv/aaa/bbb - ${dir}-`.match(ecomm)?.groups.eCommEndpoint, '/dge-asv/aaa/bbb', dir);
    assert.strictEqual(`${head} -/dge-asv/aaa/bbb - ${dir} -`.match(ecomm)?.groups.eCommEndpoint, '/dge-asv/aaa/bbb', dir);
  }
  assert.strictEqual(`${head}\n-/spl-banking/services/vn/security/preLogin - Request -`.match(ecomm).groups.eCommEndpoint, '/spl-banking/services/vn/security/preLogin');
  // eComm responses log no direction word: the payload follows on the next line or the same line
  assert.strictEqual(`${head} -/spl-banking/a/b -\n{"x":1}`.match(ecomm).groups.eCommEndpoint, '/spl-banking/a/b');
  assert.strictEqual(`${head} -/spl-banking/a/b - {"x":1}`.match(ecomm).groups.eCommEndpoint, '/spl-banking/a/b');
  assert.strictEqual(`${head} -/spl-banking/a/b - something else`.match(ecomm), null, 'not before other text');
  assert.strictEqual('[SPLHostMessage][x][] -/idm/user/profile/get - [Response]:'.match(ecomm), null, 'eComm only');

  // Enterprise: the path (leading / optional) after "]" and a -, with " - " (spaces on both sides)
  // before [Request] / [Response]; case-sensitive
  const entEp = (line) => line.match(ent)?.groups.EnterpriseEndpoint ?? null;
  assert.strictEqual(entEp('[SPLHostMessage][x][A], /enq/a - [Request]:'), null, 'a comma before the path: not read');
  assert.strictEqual(entEp('[SPLHostMessage][x][A] - enq/a - [Request]:'), 'enq/a', 'the eval (Add /) makes it /enq/a');
  assert.strictEqual(entEp('[SPLHostMessage][x][A] - /enq/a - [Request]:'), '/enq/a');
  assert.strictEqual(entEp('[SPLHostMessage][x][A] - /enq/a - [request]:'), null, 'case-sensitive');
  assert.strictEqual(entEp('[SPLHostMessage][x][A]-/enq/a - [Request]:'), '/enq/a');
  assert.strictEqual(entEp('[SPLHostMessage][x][A] -/enq/a - [Request]:'), '/enq/a');
  assert.strictEqual(entEp('[SPLHostMessage][x][A]   -   /enq/a   -   [Request]:'), '/enq/a');
  assert.strictEqual(entEp('[SPLHostMessage][x][A] - /enq/a -[Request]:'), null, 'also the - before [Request]');
  assert.strictEqual(entEp('[SPLHostMessage][x][A] - /enq/a- [Request]:'), null, 'also the - before [Request]');
  assert.strictEqual(entEp('[SPLHostMessage][x][Android-SPL][49ms] - /idm/user/profile/get - [Response]:'), '/idm/user/profile/get');
  assert.strictEqual(entEp('[SPLHostMessage] [x]|[u]\n[Android-SPL] - /insights/initInsights - [Request]:'), '/insights/initInsights');
  assert.strictEqual(entEp('[SPLHostMessage][x][A] - /enq/a - [RESPONSE]:'), null, 'case-sensitive');
  assert.strictEqual(entEp('[SPLHostMessage][x][A] /enq/a - [Request]:'), null, 'a space alone before the path: not read');
  // Add / (slash): the eval right after the rex, and the same in the simulator
  const q = spl.generate(spl.DEFAULT_CONFIG);
  assert.ok(q.includes('(?<EnterpriseEndpoint>/?[^\\s\\[\\]]++)\\s+-\\s+\\[(?:Request|Response)\\]"\n'
    + '| eval EnterpriseEndpoint=if(isnotnull(EnterpriseEndpoint) AND substr(EnterpriseEndpoint,1,1)!="/","/".EnterpriseEndpoint,EnterpriseEndpoint)\n'));
  const flow = require('../js/flow.js');
  const sid = 'aaaaaaaa-0000-4000-8000-000000000007';
  const apis = flow.run(spl.DEFAULT_CONFIG, [{ name: 'a.log', anySource: true, text:
    `2026-10-26 09:30:00.100 [x] INFO\n[SPLHostMessage][${sid}][U][VN][9.14][t][A][] - enq/a - [Request]:\n`
    + `2026-10-26 09:30:00.200 [x] INFO\n[SPLHostMessage][${sid}][U][VN][9.14][t][A][] - /enq/b - [Request]:\n` }], []).map((r) => r.API);
  assert.deepStrictEqual(apis, ['/enq/a', '/enq/b']);
  assert.strictEqual(entEp(`${head} -/spl-banking/a/b - Request -`), null, 'not before a plain Request');
  assert.strictEqual(entEp('[SPLHostMessage][x][] -/idm/user/profile/get - Request -'), null, 'only before [Request] / [Response]');
  assert.strictEqual('[ENQWSAppLog] [t] - [::dge-enq:enq.a] - RestEndPointUFWAspect: | URL is /a request:'.match(ent), null);
});

test('SubLayer: MS is layer 2 with sub-layer 1; a layer without a sub-layer number counts as 0', () => {
  const cfg = spl.clone(spl.DEFAULT_CONFIG);
  assert.ok(spl.generate(cfg).includes('\n| eval SubLayer=if(LayerName="MS",1,0)\n'));
  // a layer without a sub-layer number counts as 0: it is not listed
  cfg.layers.push({ name: 'OPI', match: 'match(_raw,"OPIAppLog")', layer: 4, indent: '' });
  assert.ok(spl.generate(cfg).includes('\n| eval SubLayer=if(LayerName="MS",1,0)\n'));
  // two layers with a sub-layer: case() with 0 for the rest
  cfg.layers[cfg.layers.length - 1].subLayer = 2;
  assert.ok(spl.generate(cfg).includes('\n| eval SubLayer=case(LayerName="MS",1,LayerName="OPI",2,true(),0)\n'));
});

test('dropNoDirection adds | where isnotnull(Direction) right after Direction', () => {
  const cfg = spl.clone(spl.DEFAULT_CONFIG);
  assert.match(spl.generate(cfg), /"Response"\)\n\| where isnotnull\(Direction\)\n\| eval DirectionSymbol=if\(Direction="Request","\?","!"\)\n\| eval SortKey=/);
  cfg.dropNoDirection = false;
  assert.doesNotMatch(spl.generate(cfg), /isnotnull\(Direction\)/);
});

test('DGEEndpoint reads what follows [::, [:a: or [a:b: up to the ]', () => {
  const flow = require('../js/flow.js');
  const cfg = spl.clone(spl.DEFAULT_CONFIG);
  const at = (stamp, line) => `2026-10-26 ${stamp} [x] INFO\n${line}\n`;
  const log = at('09:30:00.000', '<EAI> <SvcCode>A_X</SvcCode> Request Message - [:dge-enq:enq.a.VN.V1] WLS:aaaaaaaa-0000-4000-8000-000000000001 |')
    + at('09:30:01.000', '<EAI> <SvcCode>B_X</SvcCode> Request Message - [::dge-enq:enq.b.VN.V1] WLS:aaaaaaaa-0000-4000-8000-000000000001 |');
  const more = at('09:30:02.000', '<EAI> <SvcCode>C_X</SvcCode> Request Message - [ESB:dge-bfs:bfs.c.VN.V1] WLS:aaaaaaaa-0000-4000-8000-000000000001 |')
    + at('09:30:03.000', '<EAI> <SvcCode>D_X</SvcCode> Request Message - [dge-x] WLS:aaaaaaaa-0000-4000-8000-000000000001 |');
  const rows = flow.run(cfg, [{ name: 'a.log', text: log + more, anySource: true }], []);
  assert.deepStrictEqual(rows.map((r) => r.DGEEndpoint ?? null), ['enq.a.VN.V1', 'dge-enq:enq.b.VN.V1', 'bfs.c.VN.V1', null]);
  // the SPL rex reads the same
  const line = spl.generate(cfg).split('\n').find((l) => l.includes('(?<DGEEndpoint>'));
  const re = new RegExp(line.match(/"(.*)"$/)[1]);
  assert.deepStrictEqual(['[::a:b]', '[:x:a.b]', '[x:y:a.b]', '[x:a.b]'].map((t) => t.match(re)?.groups.DGEEndpoint ?? null), ['a:b', 'a.b', 'a.b', null]);
});

test('URL reads "URL:/path", "URL is /path", "url=/path" and http(s)://host/path (any case), up to a space, :, | or ?', () => {
  const line = spl.generate(spl.DEFAULT_CONFIG).split('\n').find((l) => l.includes('(?<URL>'));
  // (?i) is Splunk's inline flag; JavaScript takes it as the i flag
  const re = new RegExp(line.match(/"(.*)"$/)[1].replace(/^\(\?i\)/, ''), 'i');
  const url = (s) => s.match(re)?.groups.URL;
  assert.strictEqual(url('URL:/dge-asv/cpm/user/getActive |'), '/dge-asv/cpm/user/getActive');
  assert.strictEqual(url('URL is /dge-asv/cpm/user/getActive '), '/dge-asv/cpm/user/getActive');
  assert.strictEqual(url('Url: https://idm.example:8443/dge-idm/idm/user/get |'), '/dge-idm/idm/user/get');
  assert.strictEqual(url('url is http://host/a/b request:'), '/a/b');
  assert.strictEqual(url('GET url=/dge-enq/enq/a?lang=en&x=1 done'), '/dge-enq/enq/a');
  assert.strictEqual(url('call https://api.example/dge-fr/fr/check?id=7 sent'), '/dge-fr/fr/check');
  assert.strictEqual(url('URL : /a/b:extra'), '/a/b');
  // no \b before URL now: a longer word ending in URL is read too
  assert.strictEqual(url('redirectURL:/other |'), '/other');
  assert.strictEqual(url('URL: none'), undefined);
});

test('transactionRef / transactionCode read the JSON keys, not a longer key that ends in them', () => {
  // (?i) is Splunk's inline flag; JavaScript takes it as the i flag
  const rex = (field) => new RegExp(spl.DEFAULT_CONFIG.params.find((p) => p.field === field).rex.replace(/\\"/g, '"').replace('(?i)', ''), 'i');
  const ref = rex('transactionRef'); const code = rex('transactionCode');
  assert.strictEqual('{"transactionReferenceNumber":"9990000000000101"}'.match(ref).groups.transactionRef, '9990000000000101');
  assert.strictEqual('transactionRef=ABC123,'.match(ref).groups.transactionRef, 'ABC123');
  assert.strictEqual('{"transactionCode": "SEC02"}'.match(code).groups.transactionCode, 'SEC02');
  assert.strictEqual('{"originalTransactionReferenceNumber":"111"}'.match(ref), null);
  assert.strictEqual('{"oldTransactionCode":"X"}'.match(code), null);
});

test('renameMarker: a marker renamed in a source filter is renamed in the layer logic', () => {
  const cfg = spl.clone(spl.DEFAULT_CONFIG);
  const changed = spl.renameMarker(cfg, '("[SPLMessage]" OR "[MightyMessage]")', '("[SPLRenamed]" OR "[MightyMessage]")');
  assert.deepStrictEqual(changed, ['Layer eComm', 'Session rule sidEcomm']);
  assert.strictEqual(cfg.layers[0].match, String.raw`match(_raw,"\[SPLRenamed\]|\[MightyMessage\]")`);
  const sid = (field) => cfg.sessionRules.find((r) => r.field === field).rex;
  assert.ok(sid('sidEcomm').startsWith(String.raw`(?i)(?:\[SPLRenamed\]|\[MightyMessage\])\[`), sid('sidEcomm'));
  assert.strictEqual(cfg.layers[1].match, String.raw`match(_raw,"\[SPLHostMessage\]|\[MightyHostMessage\]")`, 'other markers untouched');
  assert.deepStrictEqual(spl.renameMarker(cfg, '("[SPLHostMessage]" OR "[MightyHostMessage]")', '("[SPLHostRenamed]" OR "[MightyHostMessage]")'), ['Layer Enterprise', 'Session rule sidEnterprise']);
  assert.strictEqual(cfg.layers[1].match, String.raw`match(_raw,"\[SPLHostRenamed\]|\[MightyHostMessage\]")`);
  assert.ok(sid('sidEnterprise').startsWith(String.raw`(?i)(?:\[SPLHostRenamed\]|\[MightyHostMessage\])\[`), sid('sidEnterprise'));
  // wildcards are not copied into the regex
  assert.deepStrictEqual(spl.renameMarker(cfg, '"*WSAppLog*" ("request:")', '"*OPIAppLog*" ("request:")'), ['Layer MS']);
  assert.strictEqual(cfg.layers.find((l) => l.name === 'MS').match, 'match(_raw,"(?i)OPIAppLog|Apsect|Aspect|IDMAppLog|FRAppLog")');
  // nothing when several terms change, or none
  assert.deepStrictEqual(spl.renameMarker(cfg, '"A" "B"', '"C" "D"'), []);
  assert.deepStrictEqual(spl.renameMarker(cfg, '"A"', '"A" OR "B"'), []);
});

test('Start time / End time: earliest/latest in whole seconds and a where clause with the milliseconds', () => {
  const cfg = spl.clone(spl.DEFAULT_CONFIG);
  assert.doesNotMatch(spl.generate(cfg), /earliest=|_time>=/, 'empty: no time limit');
  cfg.startTime = '2026-11-18 15:28:25.554';
  cfg.endTime = '2026-11-18 15:30:00';
  const out = spl.generate(cfg);
  assert.ok(out.includes('\nearliest="11/18/2026:15:28:25" latest="11/18/2026:15:30:01"\n'));
  assert.ok(out.includes('\n| where _time>=strptime("2026-11-18 15:28:25.554","%Y-%m-%d %H:%M:%S.%3N") AND _time<=strptime("2026-11-18 15:30:00.000","%Y-%m-%d %H:%M:%S.%3N")\n| eval LayerName='));
  assert.deepStrictEqual(spl.validate(cfg), []);
  cfg.endTime = '';
  assert.ok(spl.generate(cfg).includes('\nearliest="11/18/2026:15:28:25"\n| where _time>=strptime("2026-11-18 15:28:25.554"'));
  cfg.endTime = '2026-11-18 15:00:00.000';
  assert.ok(spl.validate(cfg).some((w) => /Start time must be earlier than End time/.test(w)));
  cfg.endTime = cfg.startTime;
  assert.ok(spl.validate(cfg).some((w) => /Start time must be earlier than End time/.test(w)), 'equal times too');
  cfg.startTime = '2026-02-30 10:00:00';
  assert.ok(spl.validate(cfg).some((w) => /Start time .* is not a time/.test(w)));
});

test('log query: the same sources, terms and time window, raw events sorted by time', () => {
  const cfg = spl.clone(spl.DEFAULT_CONFIG);
  cfg.startTime = '2026-10-26 09:00:00.000';
  const flow = spl.generate(cfg);
  const logs = spl.generateLogs(cfg);
  const base = logs.slice(0, logs.indexOf('| sort 0 _time'));
  assert.ok(flow.startsWith(base));
  assert.ok(base.includes('earliest="10/26/2026:09:00:00"'));
  assert.ok(logs.endsWith('| sort 0 _time\n| eval EventTime=strftime(_time,"%Y-%m-%d %H:%M:%S.%3N")\n| table EventTime _raw\n'));
  assert.ok(!logs.includes('LayerName'));
});

test('typed Start / End times are tidied to YYYY-MM-DD hh:mm:ss.mmm, nonsense is refused', () => {
  const n = spl.normaliseTime;
  assert.strictEqual(n('2026-10-26 09:30'), '2026-10-26 09:30:00.000');
  assert.strictEqual(n(' 2026/10/26 9:30:15.25 '), '2026-10-26 09:30:15.250');
  assert.strictEqual(n('2026-10-26T09:30:15.123'), '2026-10-26 09:30:15.123');
  assert.strictEqual(n('2026.1.5'), '2026-01-05 00:00:00.000');
  assert.strictEqual(n('10/26/2026:09:30:00'), '2026-10-26 09:30:00.000');
  for (const bad of ['', 'yesterday', '2026-02-30 10:00', '2026-10-26 24:00', '2026-10-26 09:60', '2026-10-26 09:30:61']) {
    assert.strictEqual(n(bad), null, bad);
  }
});

test('source table: each source is matched to its layer by its key filter, then gets that layer\'s path', () => {
  const cfg = spl.clone(spl.DEFAULT_CONFIG);
  assert.deepStrictEqual(cfg.sources.map((s) => spl.sourceLayer(cfg, s)), ['eComm', 'Enterprise', 'MS', 'Host']);
  const table = [
    ['Country', 'Module', 'eComm', 'Enterprise', 'MS', 'Host'],
    ['ID', 'AAA', '/var/log/pods/IDAAA/spl-banking-*log', '/var/log/pods/IDAAA/spl-banking-host-*log', '/var/log/pods/IDAAA/spl-ms-*log', '/var/log/pods/IDAAA/mqinfo/spl-ms-*log'],
    ['VN', 'BBB', '/var/log/pods/VNBBB/spl-banking-*log', '/var/log/pods/VNBBB/spl-banking-host-*log', '/var/log/pods/VNBBB/spl-ms-*log', '/var/log/pods/VNBBB/mqinfo/spl-ms-*log'],
    ['', '', '', '', '', ''],
  ];
  const t = spl.sourceTable(table, cfg);
  assert.deepStrictEqual(t.layers, ['eComm', 'Enterprise', 'Host', 'MS']);
  assert.deepStrictEqual(t.entries.map((e) => `${e.country}/${e.module}`), ['ID/AAA', 'VN/BBB']);
  const done = spl.applySourcePaths(cfg, t.entries[1].paths);
  assert.deepStrictEqual(done.map((d) => d.layer), ['eComm', 'Enterprise', 'MS', 'Host']);
  assert.deepStrictEqual(cfg.sources.map((s) => s.source), ['/var/log/pods/VNBBB/spl-banking-*log', '/var/log/pods/VNBBB/spl-banking-host-*log', '/var/log/pods/VNBBB/spl-ms-*log', '/var/log/pods/VNBBB/mqinfo/spl-ms-*log']);
  assert.ok(spl.generate(cfg).includes('source="/var/log/pods/VNBBB/mqinfo/spl-ms-*log"'));
  // header names are matched without case; a table without Country / Module is refused
  assert.strictEqual(spl.sourceTable([['country', 'MODULE', 'ecomm'], ['SG', 'AAA', '/x']], cfg).entries[0].paths.eComm, '/x');
  assert.throws(() => spl.sourceTable([['Region', 'eComm']], cfg), /Country and Module/);
});

test('source table: N/A leaves that layer\'s source out of the search until a real path comes back', () => {
  const cfg = spl.clone(spl.DEFAULT_CONFIG);
  const t = spl.sourceTable([
    ['Country', 'Module', 'eComm', 'Enterprise', 'MS', 'Host'],
    ['SG', 'AAA', '/var/log/pods/SGAAA/spl-banking-*log', 'N/A', '/var/log/pods/SGAAA/spl-ms-*log', 'n/a'],
    ['SG', 'BBB', '/var/log/pods/SGBBB/spl-banking-*log', '/var/log/pods/SGBBB/spl-banking-host-*log', '/var/log/pods/SGBBB/spl-ms-*log', '/var/log/pods/SGBBB/mqinfo/spl-ms-*log'],
  ], cfg);
  const done = spl.applySourcePaths(cfg, t.entries[0].paths);
  assert.deepStrictEqual(done.filter((d) => d.off).map((d) => d.layer), ['Enterprise', 'Host']);
  assert.deepStrictEqual(cfg.sources.map((s) => s.enabled), [true, false, true, false]);
  const block = spl.generate(cfg).split('\n)\n')[0]; // the source block
  assert.ok(!block.includes('SPLHostMessage') && !block.includes('<EAI>') && block.includes('SGAAA/spl-ms'), 'N/A sources are not searched');
  assert.strictEqual((spl.generateLogs(cfg).match(/source="/g) || []).length, 2, 'nor in the log query');
  // a source switched off by hand stays off; one N/A switched off comes back with a real path
  cfg.sources[0].enabled = false;
  spl.applySourcePaths(cfg, t.entries[1].paths);
  assert.deepStrictEqual(cfg.sources.map((s) => s.enabled), [false, true, true, true]);
  assert.strictEqual(cfg.sources[3].source, '/var/log/pods/SGBBB/mqinfo/spl-ms-*log');
});

test('Session query (eComm API): the newest eComm event with the API gives the sessionId', () => {
  const cfg = spl.clone(spl.DEFAULT_CONFIG);
  cfg.termMode = 'api';
  assert.strictEqual(spl.generateSession(cfg), [
    'source="/var/log/pods/spl-banking-*log"',
    '\t("[SPLMessage]" OR "[MightyMessage]")',
    '\t("- Request -" OR "- Response -")',
    '\t"/application/confirm"',
    String.raw`| rex field=_raw "\"sessionId\"\s*:\s*\"(?<sidSessionId>[^\"]+)\""`,
    String.raw`| rex field=_raw "\"sessionIdentity\"\s*:\s*\"(?<sidSessionIdentity>[^\"]+)\""`,
    String.raw`| rex field=_raw "(?i)(?:\[SPLMessage\]|\[MightyMessage\])\[(?<sidEcomm>[^\]]+)\]"`,
    '| eval sessionId=coalesce(sidSessionId, sidSessionIdentity, sidEcomm)',
    '| where isnotnull(sessionId)',
    '| sort 0 - _time',
    '| head 1',
    '| table sessionId',
  ].join('\n') + '\n');
  // until it has run, the Flow and Log queries hold a placeholder, and a warning says so
  for (const q of [spl.generate(cfg), spl.generateLogs(cfg)]) {
    assert.ok(q.includes('\n"<sessionId from the Session query>"\n'));
    assert.ok(!q.includes('[search') && !q.includes('2576dfc8'));
  }
  assert.ok(spl.validate(cfg).some((w) => /Session query has not run/.test(w)));
  // its sessionId is then the search term of both
  cfg.apiSession = 'sid-123';
  for (const q of [spl.generate(cfg), spl.generateLogs(cfg)]) assert.ok(q.includes('\n)\n"sid-123"\n'));
  assert.deepStrictEqual(spl.validate(cfg), []);
  // the time window applies to the Session query too
  cfg.startTime = '2026-11-18 10:00:00';
  assert.ok(spl.generateSession(cfg).includes('\t"/application/confirm"\nearliest="11/18/2026:10:00:00"\n| where _time>='));
  // Session IDs: unchanged, no Session query involved
  cfg.termMode = 'session';
  assert.ok(spl.generate(cfg).includes('("2576dfc8-495a-837a-8a2f291fd003d" OR "7f269c48-f03a-4fef-bc3007538ec1a2")'));
  assert.ok(!spl.generate(cfg).includes('| where in(sessionId'));
  assert.ok(!spl.generateLogs(cfg).includes('sessionId'));
  // Session IDs: the same text search, then only events whose sessionId is one of them
  cfg.termMode = 'sid';
  const q = spl.generate(cfg);
  assert.ok(q.includes('("2576dfc8-495a-837a-8a2f291fd003d" OR "7f269c48-f03a-4fef-bc3007538ec1a2")'));
  const where = '| where in(sessionId, "2576dfc8-495a-837a-8a2f291fd003d", "7f269c48-f03a-4fef-bc3007538ec1a2")';
  assert.ok(q.includes('true(),"NA")\n' + where + '\n'));
  // the Log query: LayerName, the session rules and sessionId as in the Flow query, then the where
  const logs = spl.generateLogs(cfg);
  assert.ok(logs.includes('| eval LayerName=case('));
  assert.ok(logs.includes('| rex field=_raw "' + cfg.sessionRules[0].rex));
  assert.ok(logs.includes('true(),"NA")\n' + where + '\n| sort 0 _time\n'));
  assert.ok(logs.endsWith('| table EventTime _raw\n'));
  cfg.terms = [];
  assert.ok(!spl.generate(cfg).includes('| where in(sessionId'));
  assert.ok(!spl.generateLogs(cfg).includes('sessionId'));
  assert.ok(spl.validate(cfg).some((w) => /No session IDs/.test(w)));
});

test('Session query (Enterprise API): Enterprise source and session order; an unknown layer falls back to eComm', () => {
  const cfg = spl.clone(spl.DEFAULT_CONFIG);
  cfg.termMode = 'api';
  cfg.apiLayer = 'Enterprise';
  const q = spl.generateSession(cfg);
  assert.ok(q.startsWith('source="/var/log/pods/spl-banking-*log"\n\t("[SPLHostMessage]" OR "[MightyHostMessage]")\n\t("[Request]" OR "[Response]")\n\t"/application/confirm"\n'));
  assert.ok(!q.includes('[SPLMessage]'));
  assert.ok(q.includes('| eval sessionId=coalesce(sidSessionId, sidSessionIdentity, sidEnterprise)'));
  cfg.sources[1].enabled = false;
  assert.ok(spl.validate(cfg).some((w) => /No enabled Enterprise source/.test(w)));
  // two sources of the layer: each in ( ), joined with OR, the API below
  cfg.sources[1].enabled = true;
  cfg.sources.push({ ...cfg.sources[1], source: '/var/log/pods/other-*log' });
  assert.ok(spl.generateSession(cfg).startsWith('(\n\t(\n\t\tsource="/var/log/pods/spl-banking-*log"\n'));
  assert.ok(spl.generateSession(cfg).includes('\t)\n\tOR\n\t(\n\t\tsource="/var/log/pods/other-*log"\n'));
  assert.ok(spl.generateSession(cfg).includes('\n)\n"/application/confirm"\n'));
  cfg.apiLayer = 'Nope';
  assert.strictEqual(spl.apiLayer(cfg), 'eComm');
});

test('API Trace: one search over the chosen countries\' eComm sources, the newest event per Country', () => {
  const cfg = spl.clone(spl.DEFAULT_CONFIG);
  const q = spl.generateMining(cfg, [
    { country: 'ID', path: '/var/log/pods/IDAAA/spl-banking-*log' },
    { country: 'MY', path: '/var/log/pods/MYAAA/spl-banking-*log' },
  ], 'application/submission');
  // each country's source with the eComm filters, joined with OR, then the API
  assert.ok(q.startsWith('(\n\t(\n\t\tsource="/var/log/pods/IDAAA/spl-banking-*log"\n\t\t("[SPLMessage]" OR "[MightyMessage]")\n\t\t("- Request -" OR "- Response -")\n\t)\n\tOR\n\t(\n\t\tsource="/var/log/pods/MYAAA/spl-banking-*log"\n'));
  assert.ok(q.includes('\n)\n"application/submission"\n'));
  assert.ok(!q.includes('[SPLHostMessage]'), 'only the eComm layer');
  // Country from the source path (* is % in like())
  assert.ok(q.includes('| eval Country=case(like(source,"/var/log/pods/IDAAA/spl-banking-%log"),"ID",\n    like(source,"/var/log/pods/MYAAA/spl-banking-%log"),"MY")'));
  assert.ok(q.includes('| eval sessionId=coalesce(sidSessionId, sidSessionIdentity, sidEcomm)\n| where isnotnull(sessionId) AND isnotnull(Country)'));
  assert.ok(q.includes('(?<eCommEndpoint>') && q.includes('| eval Endpoint=coalesce(eCommEndpoint,"N/A")'));
  assert.ok(q.endsWith('| sort 0 - _time\n| dedup Country\n| eval EventTime=strftime(_time,"%Y-%m-%d %H:%M:%S.%3N")\n| sort 0 Country\n| table Country EventTime sessionId Endpoint\n'));
  // the Start / End time applies
  cfg.startTime = '2026-11-18 10:00:00';
  assert.ok(spl.generateMining(cfg, [{ country: 'SG', path: '/p/*log' }], 'x').includes('\n"x"\nearliest="11/18/2026:10:00:00"\n'));
});

test('API Trace (Enterprise API): Enterprise filters, session order and endpoint rules', () => {
  const cfg = spl.clone(spl.DEFAULT_CONFIG);
  const q = spl.generateMining(cfg, [{ country: 'ID', path: '/var/log/pods/IDAAA/spl-banking-*log' }], '/application/confirm', 'Enterprise');
  assert.ok(q.startsWith('(\n\t(\n\t\tsource="/var/log/pods/IDAAA/spl-banking-*log"\n\t\t("[SPLHostMessage]" OR "[MightyHostMessage]")\n\t\t("[Request]" OR "[Response]")\n\t)\n)\n"/application/confirm"\n'));
  assert.ok(!q.includes('[SPLMessage]') && !q.includes('eCommEndpoint'));
  assert.ok(q.includes('| eval sessionId=coalesce(sidSessionId, sidSessionIdentity, sidEnterprise)'));
  assert.ok(q.includes('(?<EnterpriseEndpoint>'));
  assert.ok(q.includes('| eval Endpoint=coalesce(EnterpriseEndpoint,"N/A")'));
});

test('DGEEndpoint and URL rex come from the settings; empty uses the default', () => {
  const flow = require('../js/flow.js');
  const cfg = spl.clone(spl.DEFAULT_CONFIG);
  cfg.dgeRex = String.raw`\{(?<DGEEndpoint>[^}]+)\}`;
  cfg.urlRex = String.raw`PATH=(?<URL>\S+)`;
  const out = spl.generate(cfg);
  assert.ok(out.includes(`\n| rex field=_raw "${cfg.dgeRex}"\n| rex field=_raw "${cfg.urlRex}"\n`));
  const log = '2026-10-26 09:30:00.000 [x] [INFO ] [ENQWSAppLog] [t] - {enq.a.V1} - X: | WLS:aaaaaaaa-0000-4000-8000-000000000001 | PATH=/dge-enq/a request:\n';
  const [row] = flow.run(cfg, [{ name: 'a.log', text: log, anySource: true }], []);
  assert.strictEqual(row.URL, '/dge-enq/a');
  assert.strictEqual(row.DGEEndpoint, 'enq.a.V1');
  cfg.dgeRex = ' ';
  cfg.urlRex = '';
  assert.ok(spl.generate(cfg).includes(`| rex field=_raw "${spl.DEFAULT_CONFIG.dgeRex}"\n| rex field=_raw "${spl.DEFAULT_CONFIG.urlRex}"\n`));
  assert.ok(spl.validate(cfg).some((w) => /DGEEndpoint rex is empty/.test(w)));
});

test('Session Comparer query: the layer\'s sources, API and session IDs, then exact IDs, direction and endpoint', () => {
  const cfg = spl.clone(spl.DEFAULT_CONFIG);
  const q = spl.generateCompareApi(cfg, { layer: 'Enterprise', pattern: '/Application/Confirm', sessionIds: ['a1', ' b2 ', ''], part: 'both' });
  assert.ok(q.startsWith('source="/var/log/pods/spl-banking-*log"\n\t("[SPLHostMessage]" OR "[MightyHostMessage]")\n\t("[Request]" OR "[Response]")\n"/Application/Confirm"\n("a1" OR "b2")\n'));
  assert.ok(!q.includes('[SPLMessage]'));
  assert.ok(q.includes('| eval sessionId=coalesce(sidSessionId, sidSessionIdentity, sidEnterprise)\n| where in(sessionId, "a1", "b2")\n'));
  assert.ok(q.includes('| eval Direction=case(match(_raw,"(?i)\\[Request\\]"),"Request",\n    match(_raw,"(?i)\\[Response\\]"),"Response")\n| where isnotnull(Direction)\n'));
  assert.ok(q.includes('| eval Endpoint=coalesce(EnterpriseEndpoint,"N/A")\n| where like(lower(Endpoint), "%/application/confirm%")\n'));
  assert.ok(q.endsWith('| sort 0 _time\n| eval EventTime=strftime(_time,"%Y-%m-%d %H:%M:%S.%3N")\n| table EventTime sessionId Direction Endpoint _raw\n'));
  // one direction; eComm: its own source, session order and endpoint rule
  const e = spl.generateCompareApi(cfg, { layer: 'eComm', pattern: '/x', sessionIds: ['a1'], part: 'Response' });
  assert.ok(e.startsWith('source="/var/log/pods/spl-banking-*log"\n\t("[SPLMessage]" OR "[MightyMessage]")'));
  assert.ok(e.includes('\n"/x"\n"a1"\n'));
  assert.ok(e.includes('| where Direction="Response"\n'));
  // one direction: only its filter term and its direction rule
  assert.ok(e.includes('\t"- Response -"\n'));
  assert.ok(e.includes('| eval Direction=case(match(_raw,"(?i)- Response -"),"Response")\n'));
  assert.ok(!/"- Request -"|"Request"\)/.test(e));
  const r = spl.generateCompareApi(cfg, { layer: 'Enterprise', pattern: '/x', sessionIds: ['a1'], part: 'Request' });
  assert.ok(r.includes('\t"[Request]"\n') && !r.includes('"[Response]"'));
  assert.ok(r.includes('| eval Direction=case(match(_raw,"(?i)\\[Request\\]"),"Request")\n| where Direction="Request"\n'));
  // a direction filter that is not quoted terms joined by OR is kept as it is
  cfg.sources[1].dirFilter = '"[Request]" NOT debug';
  assert.ok(spl.generateCompareApi(cfg, { layer: 'Enterprise', pattern: '/x', sessionIds: ['a1'], part: 'Response' }).includes('\t"[Request]" NOT debug\n'));
  assert.ok(e.includes('coalesce(sidSessionId, sidSessionIdentity, sidEcomm)'));
  assert.ok(e.includes('| eval Endpoint=coalesce(eCommEndpoint,"N/A")'));
});

test('Latest sessions query (Session Comparer 3): the n newest eComm sessions of the API; n 2 to 20, default 2', () => {
  const cfg = spl.clone(spl.DEFAULT_CONFIG);
  const q = spl.generateLatestSessions(cfg, { layer: 'eComm', pattern: '/application/confirm', n: 7 });
  assert.ok(q.startsWith('source="/var/log/pods/spl-banking-*log"\n\t("[SPLMessage]" OR "[MightyMessage]")\n\t("- Request -" OR "- Response -")\n"/application/confirm"\n'));
  assert.ok(q.includes('| eval sessionId=coalesce(sidSessionId, sidSessionIdentity, sidEcomm)\n| where isnotnull(sessionId)\n'));
  assert.ok(q.includes('| where like(lower(Endpoint), "%/application/confirm%")\n| stats max(_time) as LastTime by sessionId\n| sort 0 - LastTime\n| head 7\n'));
  assert.ok(q.endsWith('| table sessionId EventTime\n'));
  assert.deepStrictEqual([undefined, '', 'x', 1, 2, 20, 21, 3.6].map(spl.latestCount), [2, 2, 2, 2, 2, 20, 20, 4]);
  assert.ok(spl.generateLatestSessions(cfg, { layer: 'eComm', pattern: '/a', n: 99 }).includes('| head 20\n'));
});

test('Latest sessions query (Session Comparer 4): Enterprise sources, session order and endpoint rule', () => {
  const cfg = spl.clone(spl.DEFAULT_CONFIG);
  const q = spl.generateLatestSessions(cfg, { layer: 'Enterprise', pattern: '/application/confirm' });
  assert.ok(q.startsWith('source="/var/log/pods/spl-banking-*log"\n\t("[SPLHostMessage]" OR "[MightyHostMessage]")\n\t("[Request]" OR "[Response]")\n"/application/confirm"\n'));
  assert.ok(!q.includes('[SPLMessage]'));
  assert.ok(q.includes('| eval sessionId=coalesce(sidSessionId, sidSessionIdentity, sidEnterprise)'));
  assert.ok(q.includes('| eval Endpoint=coalesce(EnterpriseEndpoint,"N/A")'));
  assert.ok(q.includes('| head 2\n'));
});

test('Session Comparer, Host: its source and session order; DGEEndpoint and SvcCode as the Endpoint (no Endpoint rule)', () => {
  const cfg = spl.clone(spl.DEFAULT_CONFIG);
  const q = spl.generateCompareApi(cfg, { layer: 'Host', pattern: 'BA_ACCT_INFO_N3', sessionIds: ['a1', 'b2'], part: 'Request' });
  assert.ok(q.startsWith('source="/var/log/pods/spl-ms-*log"\n\t"<EAI>" "<SvcCode>"\n\t"Request Message"\n"BA_ACCT_INFO_N3"\n("a1" OR "b2")\n'));
  assert.ok(q.includes('| eval sessionId=coalesce(sidSessionId, sidSessionIdentity, sidWls)'));
  assert.ok(q.includes('| eval Direction=case(match(_raw,"(?i)Request Message"),"Request")\n| where Direction="Request"\n'));
  assert.ok(q.includes('| rex field=_raw "' + cfg.dgeRex + '"\n| rex field=_raw max_match=0 "<SvcCode>(?<SvcCode>[^<]+)</SvcCode>"\n'));
  assert.ok(q.includes('| eval Endpoint=coalesce(DGEEndpoint,"N/A").if(isnotnull(SvcCode)," · ".mvjoin(SvcCode,","),"")\n| where like(lower(Endpoint), "%ba_acct_info_n3%")\n'));
  const l = spl.generateLatestSessions(cfg, { layer: 'Host', pattern: 'BA_ACCT_INFO_N3', n: 4 });
  assert.ok(l.includes('<SvcCode>(?<SvcCode>[^<]+)</SvcCode>') && l.includes('| head 4\n'));
  // eComm keeps its Endpoint rule, no DGEEndpoint
  assert.ok(!spl.generateCompareApi(cfg, { layer: 'eComm', pattern: '/a', sessionIds: ['a1'], part: 'both' }).includes('DGEEndpoint'));
});

test('Session Comparer, MS: its source and direction words; URL and DGEEndpoint as the Endpoint (no Endpoint rule)', () => {
  const cfg = spl.clone(spl.DEFAULT_CONFIG);
  const q = spl.generateCompareApi(cfg, { layer: 'MS', pattern: '/dge-enq/enq/customer/portfolio', sessionIds: ['a1', 'b2'], part: 'Response' });
  assert.ok(q.startsWith('source="/var/log/pods/spl-ms-*log"\n\t("*WSAppLog*" OR "*Apsect*" OR "*Aspect*" OR "*IDMAppLog*" OR "*FRAppLog*")\n\t("RESPONSE from" OR "Response:" OR "Response Body")\n'));
  assert.ok(!q.includes('"request:"') && !q.includes('<EAI>'));
  assert.ok(q.includes('| eval sessionId=coalesce(sidSessionId, sidSessionIdentity, sidWls)'));
  assert.ok(q.includes('| rex field=_raw "' + cfg.urlRex + '"\n| rex field=_raw "' + cfg.dgeRex + '"\n| eval Endpoint=coalesce(mvjoin(mvappend(URL,DGEEndpoint)," · "),"N/A")\n| where like(lower(Endpoint), "%/dge-enq/enq/customer/portfolio%")\n'));
  assert.ok(spl.generateCompareApi(cfg, { layer: 'MS', pattern: '/x', sessionIds: ['a1'], part: 'Request' }).includes('\t"request:"\n'));
  assert.ok(spl.generateLatestSessions(cfg, { layer: 'MS', pattern: '/x' }).includes('mvappend(URL,DGEEndpoint)'));
});

test('Session Finder, Host and MS: their source filters and Endpoint (DGEEndpoint and SvcCode / URL and DGEEndpoint)', () => {
  const cfg = spl.clone(spl.DEFAULT_CONFIG);
  const countries = [{ country: 'VN', path: '/var/log/pods/vn-ms-*log' }];
  const h = spl.generateMining(cfg, countries, 'BA_ACCT_INFO_N3', 'Host');
  assert.ok(h.startsWith('(\n\t(\n\t\tsource="/var/log/pods/vn-ms-*log"\n\t\t"<EAI>" "<SvcCode>"\n\t\t("Request Message" OR "Response Message")\n\t)\n)\n"BA_ACCT_INFO_N3"\n'));
  assert.ok(h.includes('coalesce(sidSessionId, sidSessionIdentity, sidWls)'));
  assert.ok(h.includes('| eval Endpoint=coalesce(DGEEndpoint,"N/A").if(isnotnull(SvcCode)," · ".mvjoin(SvcCode,","),"")\n| sort 0 - _time\n| dedup Country\n'));
  assert.ok(!h.includes('| where like('));
  const m = spl.generateMining(cfg, countries, '/dge-enq/enq/customer/portfolio', 'MS');
  assert.ok(m.includes('\t\t("*WSAppLog*" OR "*Apsect*" OR "*Aspect*" OR "*IDMAppLog*" OR "*FRAppLog*")\n'));
  assert.ok(m.includes('| eval Endpoint=coalesce(mvjoin(mvappend(URL,DGEEndpoint)," · "),"N/A")\n'));
});
