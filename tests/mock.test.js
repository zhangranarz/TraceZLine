'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const spl = require('../js/spl.js');
const sim = require('../tools/simulate.js');
const flow = require('../js/flow.js');

const mock = (f) => path.join(__dirname, '..', 'mock', f);
const files = [mock('spl-banking-mock.log'), mock('spl-ms-mock.log')];
const rows = sim.run(spl.DEFAULT_CONFIG, files, []);
const bySession = (sid) => rows.filter((r) => r.sessionId === sid);
const S1 = 'aaaaaaaa-0000-4000-8000-000000000001';
const S2 = 'bbbbbbbb-0000-4000-8000-000000000002';
const S3 = 'cccccccc-0000-4000-8000-000000000003';

test('mock output matches mock/expected.txt (regenerate it after an intended change)', () => {
  const expected = fs.readFileSync(mock('expected.txt'), 'utf8').replace(/\r/g, '');
  assert.strictEqual(sim.format(rows, spl.DEFAULT_CONFIG.columns), expected);
});

test('every mock event is returned and gets a layer, a direction and a sessionId', () => {
  const total = files.map((f) => fs.readFileSync(f, 'utf8').match(/^\d{4}-\d\d-\d\d /gm).length).reduce((a, b) => a + b);
  assert.strictEqual(rows.length, total);
  for (const r of rows) {
    assert.ok(r.LayerName, r.raw.slice(0, 80));
    assert.ok(r.Direction === 'Request' || r.Direction === 'Response', r.raw.slice(0, 80));
    assert.ok([S1, S2, S3].includes(r.sessionId), r.raw.slice(0, 80));
  }
});

test('E: multi-subservice EAI call pairs SvcCodes', () => {
  const host = bySession(S1).find((r) => r.LayerName === 'Host' && r.SvcCode.includes('AC_ACCT_SUM_X'));
  assert.deepStrictEqual(host.ServiceInfo.slice(1), ['- [AC_ACCT_SUM_X ~ AC_RBK_SUMM_N][?]', '- [AC_VSA_SUMM_N ~ AC_VSA_SUMM_N][?]']);
});

test('H: interleaved sessions keep their own Step numbers', () => {
  assert.deepStrictEqual(bySession(S1).map((r) => r.Step), [...Array(16).keys()].map((i) => i + 1));
  assert.deepStrictEqual(bySession(S2).map((r) => r.Step), [...Array(8).keys()].map((i) => i + 1));
});

test('G1: MS timeout leaves a request without a response and the Enterprise hop takes ~30s', () => {
  const s3 = bySession(S3);
  const ws = s3.filter((r) => r.LayerName === 'MS' && r.API === '/dge-bfs/bfs/bp/initiate');
  assert.deepStrictEqual(ws.map((r) => r.Direction), ['Request']);
  const ent = s3.find((r) => r.API === '/bfs/quick/bp/initiate' && r.Direction === 'Response');
  assert.strictEqual(ent.ElapsedMs, 30006);
});

test('search terms keep only the listed sessions', () => {
  const only = sim.run(spl.DEFAULT_CONFIG, files, [S2]);
  assert.ok(only.length > 0);
  assert.ok(only.every((r) => r.sessionId === S2));
});

test('Session IDs keep only events whose sessionId is one of the IDs (exact)', () => {
  const cfg = { ...spl.DEFAULT_CONFIG, termMode: 'sid' };
  assert.strictEqual(sim.run(cfg, files, [S2.toUpperCase()]).length, 0);
  const only = sim.run(cfg, files, [S2]);
  assert.ok(only.length > 0);
  assert.ok(only.every((r) => r.sessionId === S2));
  assert.strictEqual(only.length, bySession(S2).length);
});

test('PlantUML: one diagram per session with nested calls and elapsed times', () => {
  const puml = simPuml();
  const blocks = puml.split(/(?=@startuml)/);
  assert.strictEqual(blocks.length, 3);
  for (const b of blocks) assert.match(b.trim(), /^@startuml[\s\S]*@enduml$/);
  const s1 = blocks[0];
  assert.match(s1, /^actor App as P_App$/m);
  assert.match(s1, /^participant "Host" as P_Host$/m);
  // a MS call shows its Endpoint: the URL, then the service endpoint
  assert.match(s1, /^P_Enterprise -> P_MS : \/dge-idm\/idm\/user\/profile\/get\\nidm.user\.profile\.get\.VN\.V7\.6\\n<size:10>TxnCode=SEC02<\/size>$/m);
  assert.match(s1, /^P_Host --> P_MS : enq\.customer\.portfolio\.VN\.V2\.3 \(1100 ms\)\\nAC_ACCT_SUM_X ~ AC_RBK_SUMM_N\\nAC_VSA_SUMM_N ~ AC_VSA_SUMM_N$/m);
  assert.match(s1, /^P_eComm --> P_App : \/spl-banking\/services\/vn\/security\/auth\/v2\/login \(2110 ms\)$/m);
  // every activate has a matching deactivate
  for (const b of blocks) assert.strictEqual((b.match(/^activate /gm) || []).length, (b.match(/^deactivate /gm) || []).length);
});

test('PlantUML: a request without a response gets a note and is closed', () => {
  const s3 = simPuml().split(/(?=@startuml)/)[2];
  assert.match(s3, /^note over P_MS #FFE0B2 : No response\\n\/dge-bfs\/bfs\/bp\/initiate\ndeactivate P_MS$/m);
  assert.match(s3, /^P_Enterprise --> P_eComm : \/bfs\/quick\/bp\/initiate \(30006 ms\)/m);
});

test('PlantUML server encoding uses its 64-character alphabet, 4 characters per 3 bytes', () => {
  const flow = require('../js/flow.js');
  assert.strictEqual(flow.plantUmlEncode64(new Uint8Array([0, 0, 0])), '0000');
  assert.strictEqual(flow.plantUmlEncode64(new Uint8Array([255, 255, 255])), '____');
  assert.strictEqual(flow.plantUmlEncode64(new Uint8Array(7)).length, 12);
});

function simPuml() {
  return require('../js/flow.js').toPlantUml(rows, spl.DEFAULT_CONFIG);
}

test('dropNoDirection: an event no direction rule matches is excluded, or kept when off', () => {
  const log = '2026-10-26 09:30:00.000 [x] INFO\n[SPLMessage][aaaaaaaa-0000-4000-8000-000000000009][U][VN][9.14][t][A][][] -/x/hello - note -\n';
  const cfg = spl.clone(spl.DEFAULT_CONFIG);
  cfg.sources[0].dirFilter = ''; // let the event past the source filter, to test the direction step
  const trace = [];
  assert.strictEqual(flow.run(cfg, [{ name: 'a.log', text: log, anySource: true }], [], trace).length, 0);
  assert.ok(trace.some((t) => /no Direction/.test(t.reason || '')));
  cfg.dropNoDirection = false;
  assert.strictEqual(flow.run(cfg, [{ name: 'a.log', text: log, anySource: true }], []).length, 1);
});

test('same millisecond: requests eComm > Enterprise > MS > Host, responses Host > MS > Enterprise > eComm', () => {
  const sid = 'aaaaaaaa-0000-4000-8000-000000000007';
  const ev = (line) => `2026-10-26 09:30:00.000 [x] INFO\n${line}\n`;
  // written to the file in the wrong order on purpose
  const req = ev(`<EAI> <SvcCode>A_X</SvcCode> Request Message - [:dge-enq:enq.a.VN.V1] WLS:${sid} |`)
    + ev(`WSAppLog | WLS:${sid} | request: URL:/dge-enq/a |`)
    + ev(`[SPLHostMessage][${sid}][U][VN][9.14][t][A][] - /enq/a - [Request]:`)
    + ev(`[SPLMessage][${sid}][U][VN][9.14][t][A][][] -/spl-banking/a - Request -`);
  const res = ev(`[SPLMessage][${sid}][U][VN][9.14][t][A][][1ms] -/spl-banking/a - Response -`)
    + ev(`[SPLHostMessage][${sid}][U][VN][9.14][t][A][1ms] - /enq/a - [Response]:`)
    + ev(`WSAppLog | WLS:${sid} | Response: URL:/dge-enq/a |`)
    + ev(`<EAI> <SvcCode>A_X</SvcCode> Response Message - [:dge-enq:enq.a.VN.V1] WLS:${sid} |`);
  const order = (text) => flow.run(spl.DEFAULT_CONFIG, [{ name: 'a.log', text, anySource: true }], [])
    .map((r) => `${r.LayerName} ${r.Direction} ${r.SortKey}`);
  assert.deepStrictEqual(order(req), ['eComm Request 10', 'Enterprise Request 20', 'MS Request 21', 'Host Request 30']);
  assert.deepStrictEqual(order(res), ['Host Response -30', 'MS Response -21', 'Enterprise Response -20', 'eComm Response -10']);
});

test('a Host event without its own [:dge-…] shows API N/A; a MS response without a URL takes LastMsURL', () => {
  const sid = 'aaaaaaaa-0000-4000-8000-000000000008';
  const at = (ms, line) => `2026-10-26 09:30:00.${ms} [x] INFO\n${line}\n`;
  const log = at('100', `WSAppLog | WLS:${sid} | request: URL:/dge-enq/a | [:dge-enq:enq.a.VN.V1]`)
    + at('200', `<EAI> <SvcCode>A_X</SvcCode> Request Message WLS:${sid} |`)
    + at('300', `<EAI> <SvcCode>A_X</SvcCode> Response Message WLS:${sid} |`)
    + at('400', `WSAppLog | WLS:${sid} | Response: | [:dge-enq:enq.a.VN.V1]`);
  const rows = flow.run(spl.DEFAULT_CONFIG, [{ name: 'a.log', text: log, anySource: true }], []);
  assert.deepStrictEqual(rows.map((r) => [r.LayerName, r.Direction, r.API]), [
    ['MS', 'Request', '/dge-enq/a'],
    ['Host', 'Request', 'N/A'],
    ['Host', 'Response', 'N/A'],
    ['MS', 'Response', '/dge-enq/a'], // no URL of its own: LastMsURL, so it pairs with the request
  ]);
  assert.deepStrictEqual(rows.map((r) => r.ElapsedMs ?? null), [null, null, 100, 300]);
});

test('an eComm event without an Endpoint shows API N/A instead of dropping out', () => {
  // the endpoint is not after the - (the rex needs -/path), but the line still has "- Request -"
  const log = '2026-10-26 09:30:00.000 [x] INFO\n[SPLMessage][aaaaaaaa-0000-4000-8000-000000000006][U][VN][9.14][t][A][][] received - Request -\n';
  const rows = flow.run(spl.DEFAULT_CONFIG, [{ name: 'a.log', text: log, anySource: true }], []);
  assert.deepStrictEqual(rows.map((r) => [r.LayerName, r.Direction, r.API, r.Flow]), [['eComm', 'Request', 'N/A', 'eComm: N/A[?]']]);
});

test('pairing is by layer name: an Enterprise request and a MS response with the same API do not pair', () => {
  const sid = 'aaaaaaaa-0000-4000-8000-000000000005';
  const at = (ms, line) => `2026-10-26 09:30:00.${ms} [x] INFO\n${line}\n`;
  const log = at('100', `[SPLHostMessage][${sid}][U][VN][9.14][t][A][] - /same/api - [Request]:`)
    + at('300', `WSAppLog | WLS:${sid} | Response: URL:/same/api |`);
  const rows = flow.run(spl.DEFAULT_CONFIG, [{ name: 'a.log', text: log, anySource: true }], []);
  assert.deepStrictEqual(rows.map((r) => [r.LayerName, r.Direction, r.PairKey, r.ElapsedMs ?? null]), [
    ['Enterprise', 'Request', 'Enterprise|/same/api', null],
    ['MS', 'Response', 'MS|/same/api', null],
  ]);
});

test('a * in a search term is a wildcard: "*WSAppLog*" finds [ENQWSAppLog] lines', () => {
  const log = '2026-10-26 09:30:00.000 [x] [INFO ] [ENQWSAppLog] [t] - [:dge-enq:enq.a.VN.V1] - X: | WLS:aaaaaaaa-0000-4000-8000-000000000004 | URL is /dge-enq/a request:\n';
  const cfg = spl.clone(spl.DEFAULT_CONFIG);
  const found = (filter) => { cfg.sources[2].filter = filter; return flow.run(cfg, [{ name: 'spl-ms-x.log', text: log }], []).length; };
  assert.strictEqual(found('("*WSAppLog*" ("request:"))'), 1);
  assert.strictEqual(found('("*WSAppLog" ("request:"))'), 1);
  assert.strictEqual(found('("WSApp*Log" ("request:"))'), 1);
  assert.strictEqual(found('("*OPIAppLog*" ("request:"))'), 0);
});

test('one diagram for all sessions: sessions in time order, separated by dividers', () => {
  const seq = require('../js/sequence.js');
  const models = flow.sequenceModel(rows, spl.DEFAULT_CONFIG);
  const [all] = flow.combineDiagrams(models);
  assert.deepStrictEqual(all.title, ['3 sessions', '33 steps']);
  assert.deepStrictEqual(all.participants.map((p) => p.name), ['App', 'eComm', 'Enterprise', 'MS', 'Host']);
  assert.deepStrictEqual(all.items.filter((it) => it.t === 'divider').map((it) => it.text.split(' · ')[0]), [`Session ${S1}`, `Session ${S2}`, `Session ${S3}`]);
  assert.strictEqual(all.items.length, models.reduce((t, d) => t + d.items.length + 1, 0));
  assert.deepStrictEqual(flow.combineDiagrams(models.slice(0, 1)), models.slice(0, 1), 'one session: unchanged');

  const puml = flow.toPlantUml(rows, spl.DEFAULT_CONFIG, { combine: true });
  assert.strictEqual(puml.match(/@startuml/g).length, 1);
  assert.match(puml, new RegExp(`^== Session ${S2} · 8 steps, [0-9]+ ms ==$`, 'm'));
  assert.strictEqual(flow.toPlantUml(rows, spl.DEFAULT_CONFIG).match(/@startuml/g).length, 3);

  const svg = seq.render(all, (t, size) => t.length * size * 0.56);
  assert.ok(svg.includes(`>Session ${S3} · `));
  assert.strictEqual((svg.match(/<text [^>]*font-weight="600"[^>]*>Session /g) || []).length, 3);
});

test('diagram options: notes and elapsed times can be left out', () => {
  const s3 = flow.sequenceModel(bySession(S3), spl.DEFAULT_CONFIG)[0];
  const texts = (d) => d.items.filter((it) => it.lines).map((it) => it.lines[0].text);
  assert.ok(s3.items.some((it) => it.t === 'note'), 'S3 has a No response note');
  assert.ok(texts(s3).some((t) => / \(\d+ ms\)$/.test(t)));

  const noNotes = flow.viewDiagram(s3, { notes: false });
  assert.ok(!noNotes.items.some((it) => it.t === 'note'));
  assert.strictEqual(noNotes.items.length, s3.items.length - s3.items.filter((it) => it.t === 'note').length);

  const noTimes = flow.viewDiagram(s3, { elapsed: false });
  assert.ok(!texts(noTimes).some((t) => / ms\)$/.test(t)), 'no (123 ms) left');
  assert.ok(texts(noTimes).includes('/spl-banking/services/vn/payment/precapture'));
  assert.strictEqual(flow.viewDiagram(s3), s3, 'defaults: unchanged');

  const puml = flow.toPlantUml(bySession(S3), spl.DEFAULT_CONFIG, { notes: false, elapsed: false });
  assert.doesNotMatch(puml, /note over|ms\)/);
});

test('Start time / End time keep only the events in the window', () => {
  const cfg = spl.clone(spl.DEFAULT_CONFIG);
  const logs = files.map((f) => ({ name: path.basename(f), text: fs.readFileSync(f, 'utf8') }));
  cfg.startTime = '2026-10-26 09:30:03.000';
  cfg.endTime = '2026-10-26 09:30:03.110';
  const trace = [];
  const kept = flow.run(cfg, logs, [], trace);
  assert.ok(kept.length > 0 && kept.length < rows.length);
  assert.ok(kept.every((r) => r.EventTime >= '2026-10-26 09:30:03.000' && r.EventTime <= '2026-10-26 09:30:03.110'));
  assert.ok(kept.some((r) => r.EventTime === '2026-10-26 09:30:03.110'), 'End time is included');
  assert.ok(trace.some((t) => t.reason === 'Excluded: outside Start time / End time'));
});

test('MS rows: API (else the previous MS URL) and "Endpoint: <LastDGEEndpoint>"; pairing uses the API', () => {
  const sid = 'aaaaaaaa-0000-4000-8000-000000000003';
  const at = (ms, line) => `2026-10-26 09:30:00.${ms} [x] INFO\n${line}\n`;
  const log = at('100', `[ENQWSAppLog] [t] - [:dge-enq:enq.a.VN.V1] - X: | WLS:${sid} | URL is /dge-enq/a request:`)
    + at('300', `[ENQWSAppLog] [t] - Y: | WLS:${sid} | Response: {}`);
  const rows = flow.run(spl.DEFAULT_CONFIG, [{ name: 'a.log', text: log, anySource: true }], []);
  // the response has no URL and no [::…] of its own: both are carried over from the request
  assert.deepStrictEqual(rows.map((r) => r.ServiceInfo), [
    ['>> MS [Enterprise]: /dge-enq/a[?]', 'Endpoint: enq.a.VN.V1'],
    ['>> MS [Enterprise]: /dge-enq/a[!]', 'Endpoint: enq.a.VN.V1'],
  ]);
  assert.strictEqual(rows[1].API, '/dge-enq/a', 'API keeps the previous MS URL for pairing');
  assert.strictEqual(rows[1].ElapsedMs, 200);
});

test('an event with none of the session forms gets sessionId NA', () => {
  // a MS request line with no WLS: and no "sessionId" / "sessionIdentity"
  const log = '2026-10-26 09:30:00.000 [x] [INFO ] [ENQWSAppLog] [t] - [:dge-enq:enq.a.VN.V1] - X: | URL is /dge-enq/a request:\n';
  const rows = flow.run(spl.DEFAULT_CONFIG, [{ name: 'a.log', text: log, anySource: true }], []);
  assert.deepStrictEqual(rows.map((r) => [r.LayerName, r.sessionId]), [['MS', 'NA']]);
});

test('Host PairKey includes the SvcCode pairs: a response with other pairs does not pair', () => {
  const sid = 'aaaaaaaa-0000-4000-8000-000000000002';
  const at = (ms, line) => `2026-10-26 09:30:00.${ms} [x] INFO\n${line}\n`;
  const host = (ms, dir, codes) => at(ms, `<EAI> ${codes.map((c) => `<SvcCode>${c}</SvcCode>`).join(' ')} ${dir} Message [:dge-enq:enq.a.VN.V1] WLS:${sid} |`);
  const run = (log) => flow.run(spl.DEFAULT_CONFIG, [{ name: 'a.log', text: log, anySource: true }], []);
  const same = run(host('100', 'Request', ['A_X', 'A_Y']) + host('300', 'Response', ['A_X', 'A_Y']));
  assert.deepStrictEqual(same.map((r) => r.ElapsedMs ?? null), [null, 200]);
  assert.strictEqual(same[0].PairKey, 'Host|enq.a.VN.V1|A_X ~ A_Y');
  const other = run(host('100', 'Request', ['A_X', 'A_Y', 'B_X']) + host('300', 'Response', ['A_X', 'A_Y']));
  assert.deepStrictEqual(other.map((r) => r.ElapsedMs ?? null), [null, null]);
});

test('step range: the diagrams show only steps x to y of each session', () => {
  const s1 = bySession(S1);
  const part = flow.stepRange(s1, 4, 9);
  assert.deepStrictEqual(part.map((r) => r.Step), [4, 5, 6, 7, 8, 9]);
  assert.strictEqual(flow.stepRange(s1, null, null), s1, 'no range: all rows');
  assert.deepStrictEqual(flow.stepRange(s1, 15, null).map((r) => r.Step), [15, 16], 'open end');
  // steps 4-9 of session 1: Enterprise profile/get with its MS call, and the next Enterprise request
  const puml = flow.toPlantUml(part, spl.DEFAULT_CONFIG);
  assert.match(puml, /\/idm\/user\/profile\/get/);
  assert.doesNotMatch(puml, /preLogin/, 'step 1-2 left out');
  // every session is cut on its own steps
  const both = flow.stepRange(rows, 1, 2);
  assert.deepStrictEqual([...new Set(both.map((r) => r.sessionId))].length, 3);
});

test('steps per session: different step ranges for different sessions in one diagram', () => {
  const ranges = [{ sessionId: S1, from: 3, to: 5 }, { sessionId: S2, from: 1, to: 2 }];
  const part = flow.stepRanges(rows, ranges);
  assert.deepStrictEqual(part.map((r) => [r.sessionId === S1 ? 'S1' : r.sessionId === S2 ? 'S2' : 'S3', r.Step]),
    [['S1', 3], ['S1', 4], ['S1', 5], ['S2', 1], ['S2', 2]]);
  // a session row without steps takes all of that session; "All sessions" with steps cuts every session
  assert.strictEqual(flow.stepRanges(rows, [{ sessionId: S3, from: '', to: '' }]).length, bySession(S3).length);
  assert.strictEqual(flow.stepRanges(rows, [{ sessionId: '', from: 1, to: 1 }]).length, 3);
  // nothing set: every row; from > to is read the other way round
  assert.strictEqual(flow.stepRanges(rows, [{ sessionId: '', from: '', to: '' }]), rows);
  assert.deepStrictEqual(flow.stepRanges(bySession(S1), [{ sessionId: S1, from: 5, to: 3 }]).map((r) => r.Step), [3, 4, 5]);
  // the combined diagram has one divider per chosen session
  const [all] = flow.combineDiagrams(flow.sequenceModel(part, spl.DEFAULT_CONFIG));
  assert.strictEqual(all.items.filter((it) => it.t === 'divider').length, 2);
});

test('[MightyMessage] is an eComm marker like [SPLMessage]: key filter, layer and session', () => {
  const at = (ms, line) => `2026-10-26 09:30:00.${ms} [x] INFO\n${line}\n`;
  const log = at('100', '[MightyMessage][M-0007][U][VN][9.14][t][A][][] -/spl-banking/m - Request -')
    + at('200', '[MightyMessage][M-0007][U][VN][9.14][t][A][][5ms] -/spl-banking/m - Response -')
    + at('300', '[SPLMessage][S-0001][U][VN][9.14][t][A][][] -/spl-banking/s - Request -');
  const rows = flow.run(spl.DEFAULT_CONFIG, [{ name: 'spl-banking-x.log', text: log, anySource: true }], []);
  assert.deepStrictEqual(rows.map((r) => `${r.LayerName} ${r.sessionId} ${r.API} ${r.Direction}`), [
    'eComm M-0007 /spl-banking/m Request',
    'eComm M-0007 /spl-banking/m Response',
    'eComm S-0001 /spl-banking/s Request',
  ]);
});

test('[MightyHostMessage] is an Enterprise marker like [SPLHostMessage]: key filter, layer and session', () => {
  const at = (ms, line) => `2026-10-26 09:30:00.${ms} [x] INFO\n${line}\n`;
  const log = at('100', '[MightyHostMessage][H-0003][U][VN][9.14][t][A][] - /enq/m - [Request]:')
    + at('200', '[MightyHostMessage][H-0003][U][VN][9.14][t][A][4ms] - /enq/m - [Response]:');
  const rows = flow.run(spl.DEFAULT_CONFIG, [{ name: 'spl-banking-x.log', text: log, anySource: true }], []);
  assert.deepStrictEqual(rows.map((r) => `${r.LayerName} ${r.sessionId} ${r.API} ${r.Direction}`), [
    'Enterprise H-0003 /enq/m Request',
    'Enterprise H-0003 /enq/m Response',
  ]);
});

test('DGEEndpoint: the part after the second colon in [:a:endpoint], else in [a:b:endpoint]', () => {
  const sid = 'aaaaaaaa-0000-4000-8000-000000000011';
  const at = (ms, line) => `2026-10-26 09:30:00.${ms} [x] INFO\n${line}\n`;
  const log = at('100', `<EAI> <SvcCode>A_X</SvcCode> Request Message - [:dge-enq:enq.a.VN.V1] WLS:${sid} |`)
    + at('200', `<EAI> <SvcCode>B_Y</SvcCode> Request Message - [ESB:dge-bfs:bfs.b.VN.V1] WLS:${sid} |`);
  const rows = flow.run(spl.DEFAULT_CONFIG, [{ name: 'spl-ms-x.log', text: log, anySource: true }], []);
  assert.deepStrictEqual(rows.map((r) => r.API), ['enq.a.VN.V1', 'bfs.b.VN.V1']);
});

test('MS key: WSAppLog, Apsect or Aspect anywhere in the event', () => {
  const sid = 'aaaaaaaa-0000-4000-8000-000000000012';
  const at = (ms, line) => `2026-10-26 09:30:00.${ms} [x] INFO\n${line}\n`;
  const log = at('100', `[t] - [:dge-a:a.VN.V1] - RestEndPointAspect: | WLS:${sid} | URL is /dge-a/a request:`)
    + at('200', `[t] - [:dge-b:b.VN.V1] - WebLogApsect: | WLS:${sid} | URL:/dge-b/b | Response:{}`);
  const rows = flow.run(spl.DEFAULT_CONFIG, [{ name: 'spl-ms-x.log', text: log, anySource: true }], []);
  assert.deepStrictEqual(rows.map((r) => `${r.LayerName} ${r.API} ${r.Direction}`), ['MS /dge-a/a Request', 'MS /dge-b/b Response']);
});

test('focusRanges: the first request with the API pattern up to its own response, per session', () => {
  const r = (Step, sessionId, LayerName, API, Direction) => ({ Step, sessionId, LayerName, API, Direction, PairKey: `${LayerName}|${API}` });
  const rows = [
    r(1, 's1', 'eComm', '/x/preLogin', 'Request'), r(2, 's1', 'eComm', '/x/preLogin', 'Response'),
    r(3, 's1', 'eComm', '/x/application/confirm', 'Request'), r(4, 's1', 'Enterprise', '/e/a', 'Request'),
    r(5, 's1', 'eComm', '/x/application/confirm', 'Request'), r(6, 's1', 'eComm', '/x/application/confirm', 'Response'),
    r(7, 's1', 'Enterprise', '/e/a', 'Response'), r(8, 's1', 'eComm', '/x/application/confirm', 'Response'),
    r(9, 's1', 'eComm', '/x/application/confirm', 'Request'),
    r(1, 's2', 'eComm', '/x/Application/Confirm', 'Request'), r(2, 's2', 'MS', '/m', 'Request'),
    r(1, 's3', 'Enterprise', '/application/confirm', 'Request'),
  ];
  const f = flow.focusRanges(rows, 'eComm', '/application/confirm');
  assert.deepStrictEqual(f, [
    { sessionId: 's1', from: 3, to: 8, found: true },
    { sessionId: 's2', from: 1, to: '', found: false },
  ]);
  assert.deepStrictEqual(flow.stepRanges(rows, f).map((x) => `${x.sessionId}:${x.Step}`), ['s1:3', 's1:4', 's1:5', 's1:6', 's1:7', 's1:8', 's2:1', 's2:2']);
  assert.deepStrictEqual(flow.focusRanges(rows, 'eComm', ' '), []);
});

test('a MS response without its request is still drawn (notes off): a dashed return to the open Enterprise call', () => {
  const sid = 'aaaaaaaa-0000-4000-8000-000000000006';
  const at = (ms, line) => `2026-10-26 09:30:00.${ms} [x] INFO\n${line}\n`;
  const log = at('100', `[SPLHostMessage][${sid}][U][VN][9.14][t][A][] - /enq/customer/portfolio - [Request]:`)
    + at('200', `WSAppLog | WLS:${sid} | URL:/dge-enq/enq/customer/portfolio | Response Body: {}`)
    + at('300', `[SPLHostMessage][${sid}][U][VN][9.14][t][A][200ms] - /enq/customer/portfolio - [Response]:`);
  const rows = flow.run(spl.DEFAULT_CONFIG, [{ name: 'a.log', text: log, anySource: true }], []);
  assert.deepStrictEqual(rows.map((r) => [r.LayerName, r.Direction]), [['Enterprise', 'Request'], ['MS', 'Response'], ['Enterprise', 'Response']]);
  const puml = flow.toPlantUml(rows, spl.DEFAULT_CONFIG, { notes: false, elapsed: false });
  assert.match(puml, /P_MS --> P_Enterprise : \/dge-enq\/enq\/customer\/portfolio/);
  assert.doesNotMatch(puml, /without a request/);
  assert.match(flow.toPlantUml(rows, spl.DEFAULT_CONFIG, { notes: true }), /Response without a request/);
});
