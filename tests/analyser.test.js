// Run from the repo root with: node --test
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const A = require('../js/analyser.js');

const field = (r, name) => r.fieldDetail.find((f) => f.field === name);
const useCase = (r, id) => r.useCaseResults.find((u) => u.id === id);

test('unparseable logs cannot score well (no free points)', () => {
  const text = ['something happened on the server', 'user logged in', 'another free text line'].join('\n');
  const r = A.analyse(text, 'Authentication');
  const s = A.score(r);
  assert.equal(r.parseRate, 0);
  assert.equal(s.fields, 0);
  assert.equal(s.detection, 0);
  assert.ok(s.total <= 50, `total was ${s.total}`);
  assert.equal(s.grade, 'F');
});

test('field names are matched exactly, not by substring', () => {
  // user_agent contains "user" but is not a user name
  const r = A.analyse('time=2026-03-02T09:00:00Z user_agent=Mozilla src_ip=198.51.100.1 result=failure', 'Authentication');
  assert.equal(field(r, 'user.name').pct, 0);
  assert.equal(field(r, 'source.ip').pct, 100);
});

test('vendor names from different log types map to one ECS field', () => {
  const lines = [
    'src_ip=198.51.100.1 dst_ip=203.0.113.9 dst_port=443 proto=tcp action=allow time=1',
    'source_ip=198.51.100.2 dest_ip=203.0.113.9 dest_port=443 transport=tcp act=allow ts=2',
  ];
  const r = A.analyse(lines.join('\n'), 'Firewall');
  ['source.ip', 'destination.ip', 'destination.port', 'network.transport'].forEach((f) => {
    assert.equal(field(r, f).pct, 100, f);
  });
});

test('CEF extension values may contain spaces', () => {
  const line = 'CEF:0|ExampleNet|EdgeFW|9.1|100|Logon|5|rt=Mar 02 2026 09:14:03 msg=Login failed for admin suser=admin src=203.0.113.5 outcome=failure';
  const { fields } = A.parseLine(line, {});
  assert.equal(fields.msg, 'Login failed for admin');
  assert.equal(fields.suser, 'admin');
  const ecs = A.normaliseFields(fields);
  assert.equal(ecs['user.name'].value, 'admin');
  assert.equal(ecs['source.ip'].value, '203.0.113.5');
});

test('W3C logs use the #Fields header and "-" counts as missing', () => {
  const text = [
    '#Fields: date time c-ip cs-method cs-uri sc-status cs-bytes',
    '2026-03-02 09:00:00 10.0.0.5 GET http://example.com/ 200 512',
    '2026-03-02 09:00:01 10.0.0.5 GET http://example.com/ 200 -',
  ].join('\n');
  const r = A.analyse(text, 'Proxy');
  assert.equal(r.total, 2);
  assert.equal(r.formats.w3c, 2);
  assert.equal(field(r, 'source.bytes').pct, 50);
  assert.equal(field(r, 'http.response.status_code').pct, 100);
});

test('nested JSON (Winlogbeat style) is flattened and mapped', () => {
  const line = JSON.stringify({
    '@timestamp': '2026-03-02T09:00:00Z',
    winlog: { computer_name: 'DC01', event_data: { TargetUserName: 'bob', IpAddress: '198.51.100.1' } },
    event: { outcome: 'failure' },
  });
  const r = A.analyse(line, 'Authentication');
  r.fieldDetail.forEach((f) => assert.equal(f.pct, 100, f.field));
});

test('CSV with a header row is parsed by column name', () => {
  const text = ['timestamp,src_ip,dst_ip,dst_port,protocol,action', '2026-03-02T09:00:00Z,10.0.0.5,203.0.113.9,443,tcp,allow'].join('\n');
  const r = A.analyse(text, 'Firewall');
  assert.equal(r.total, 1);
  assert.equal(r.fieldCoverage, 100);
});

test('use-case readiness depends on required fields, not keywords', () => {
  // Every line says "allow", but destination.port is missing, so UC004 cannot run
  const lines = Array.from({ length: 5 }, (_, i) => `time=${i} src_ip=10.0.0.${i} dst_ip=203.0.113.9 action=allow`);
  const r = A.analyse(lines.join('\n'), 'Firewall');
  const uc = useCase(r, 'UC004');
  assert.equal(uc.activity, 5);
  assert.equal(uc.status, 'Not ready');
  assert.deepEqual(uc.missing, ['destination.port']);
});

test('only use cases for the selected log type are scored', () => {
  const r = A.analyse('time=1 user=bob src_ip=10.0.0.1 host=DC01 result=success', 'Authentication');
  assert.deepEqual(r.useCaseResults.map((u) => u.id), ['UC001', 'UC002']);
});

test('keywords match whole words only', () => {
  assert.equal(A.matchesKeyword('uploaded sample.docx to sandbox', 'sam'), false);
  assert.equal(A.matchesKeyword('sha256=3f9ac2e1d4', 'c2'), false);
  assert.equal(A.matchesKeyword('C2 beacon detected', 'c2'), true);
  assert.equal(A.matchesKeyword('C:\\Windows\\System32\\cmd.exe /c whoami', 'cmd.exe'), true);
  assert.equal(A.matchesKeyword('powershell -enc SQBFAFgA', '-enc'), true);
});

test('"status" is read as an HTTP code or an outcome depending on its value', () => {
  assert.ok(A.normaliseFields({ status: '404' })['http.response.status_code']);
  assert.ok(A.normaliseFields({ status: 'failure' })['event.outcome']);
});

test('duplicate rate counts extra copies of identical events', () => {
  const r = A.analyse(['a=1 b=2', 'a=1 b=2', 'a=3 b=4', 'a=5 b=6'].join('\n'), 'Firewall');
  assert.equal(r.duplicatePct, 25);
  assert.equal(r.uniqueCount, 3);
});

test('zero-width and replacement characters are flagged', () => {
  assert.equal(A.hasNonPrintable('user=mlo\u200bpez'), true);
  assert.equal(A.hasNonPrintable('process=notepad\ufffd.exe'), true);
  assert.equal(A.hasNonPrintable('normal\tline'), false);
});

test('storage sizing uses events per second and event size', () => {
  const s = A.storageCalc(100, 500, 10);
  assert.equal(s.eventsPerDay, 8640000);
  assert.equal(s.dailyGB.toFixed(2), '4.02');
  assert.equal(s.exceeded, false);
});

test('bundled samples parse fully and expose their deliberate gaps', () => {
  const dir = path.join(__dirname, '..', 'sample-logs');
  const auth = A.analyse(fs.readFileSync(path.join(dir, 'authentication.jsonl'), 'utf8'), 'Authentication');
  assert.equal(auth.parseRate, 100);
  assert.ok(field(auth, 'source.ip').pct < 90);
  const ep = A.analyse(fs.readFileSync(path.join(dir, 'endpoint.kv.log'), 'utf8'), 'Endpoint');
  assert.equal(useCase(ep, 'UC005').status, 'Partial');
  assert.ok(ep.nonPrintableCount >= 1);
});
