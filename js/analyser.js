/*
 * Detection Log Quality Analyser - scoring engine
 *
 * Pure functions, no UI. Loaded by index.html in the browser and by the
 * Node tests in tests/analyser.test.js.
 *
 * Pipeline:
 *   1. parseLine()       detect the format of each line and pull out raw key/value pairs
 *   2. normaliseFields() map vendor field names onto one schema (Elastic Common Schema)
 *   3. analyse()         measure encoding, field coverage, use-case readiness, duplicates
 *   4. score()           turn those measurements into a 0-100 score (4 x 25 points)
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.LogAnalyser = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  // ---------------------------------------------------------------------------
  // Schema: Elastic Common Schema (ECS) field names.
  // ECS uses one namespace across every log type (source.ip means the same thing
  // in auth, firewall and proxy logs), which keeps the use-case checks simple.
  // Splunk CIM names are accepted as aliases, so Splunk exports score correctly.
  // ---------------------------------------------------------------------------
  const FIELD_ALIASES = {
    '@timestamp': ['@timestamp', 'timestamp', 'time', '_time', 'datetime', 'date_time', 'eventtime',
      'event_time', 'generated_time', 'receive_time', 'rt', 'start', 'ts', 'created_at', 'timecreated',
      'systemtime', 'devtime', 'syslog_timestamp', 'utctime'],
    'user.name': ['user.name', 'user', 'username', 'user_name', 'userid', 'user_id', 'account',
      'account_name', 'accountname', 'targetusername', 'target_user_name', 'subjectusername', 'suser',
      'duser', 'cs-username', 'login', 'src_user', 'userprincipalname', 'upn', 'usrname'],
    'source.ip': ['source.ip', 'src_ip', 'srcip', 'source_ip', 'sourceip', 'source_address',
      'sourceaddress', 'client_ip', 'clientip', 'c-ip', 'ipaddress', 'ip_address', 'callerip',
      'remote_ip', 'remoteip', 'ip', 'src_addr'],
    'source.domain': ['source.domain', 'src_host', 'source_host', 'shost', 'workstationname', 'workstation_name'],
    'source.port': ['source.port', 'spt', 'src_port', 'srcport', 'source_port', 'sport', 'c-port'],
    'destination.ip': ['destination.ip', 'dst_ip', 'dest_ip', 'dstip', 'destination_ip', 'destinationip',
      'destination_address', 'destinationaddress', 's-ip', 'server_ip', 'target_ip', 'dst_addr'],
    'destination.port': ['destination.port', 'dpt', 'dst_port', 'dest_port', 'dstport', 'destination_port',
      'destinationport', 's-port', 'dport'],
    'event.outcome': ['event.outcome', 'outcome', 'result', 'auth_result', 'login_result', 'logon_result'],
    'event.action': ['event.action', 'action', 'act', 'disposition', 'rule_action', 'fw_action', 'verdict'],
    'network.transport': ['network.transport', 'proto', 'protocol', 'transport', 'ip_protocol'],
    'url.original': ['url.original', 'url', 'request', 'uri', 'cs-uri', 'cs-uri-stem', 'request_url',
      'requesturl', 'full_url'],
    'http.request.method': ['http.request.method', 'method', 'http_method', 'requestmethod',
      'request_method', 'cs-method', 'verb'],
    'http.response.status_code': ['http.response.status_code', 'status_code', 'statuscode', 'sc-status',
      'http_status', 'response_code'],
    'source.bytes': ['source.bytes', 'bytes_out', 'bytesout', 'bytes_sent', 'sent_bytes', 'sentbytes',
      'out', 'cs-bytes', 'out_bytes', 'client_bytes', 'http.request.bytes', 'bytes'],
    'host.name': ['host.name', 'host', 'hostname', 'dhost', 'computer', 'computername', 'computer_name',
      'device_name', 'devicename', 'endpoint', 'machine', 'agent.hostname', 'dest_host', 'dvchost'],
    'process.name': ['process.name', 'process.executable', 'process_name', 'processname', 'image', 'sproc',
      'dproc', 'exe', 'newprocessname', 'new_process_name'],
    'process.command_line': ['process.command_line', 'command_line', 'commandline', 'cmdline',
      'process_command_line', 'cmd'],
    'process.parent.name': ['process.parent.name', 'process.parent.executable', 'parent_process_name', 'parentprocessname',
      'parent_image', 'parentimage', 'parent_process', 'parent', 'ppname'],
  };

  // Keys whose meaning depends on the value (mostly Splunk CIM names that are
  // reused across data models).
  const AMBIGUOUS_KEYS = {
    status: (v) => (/^\d{3}$/.test(v) ? 'http.response.status_code' : 'event.outcome'),
    src: (v) => (isIp(v) ? 'source.ip' : 'source.domain'),
    dst: (v) => (isIp(v) ? 'destination.ip' : 'host.name'),
    dest: (v) => (isIp(v) ? 'destination.ip' : 'host.name'),
    process: (v) => (/\s/.test(v) ? 'process.command_line' : 'process.name'),
  };

  // When a JSON key is nested (winlog.event_data.TargetUserName) we also try its
  // last segment, except for segments too generic to mean anything on their own.
  const GENERIC_SEGMENTS = new Set(['ip', 'name', 'port', 'address', 'id', 'type', 'domain', 'bytes',
    'status', 'action', 'outcome', 'original', 'method', 'path', 'version', 'code', 'user', 'host',
    'time', 'start', 'out', 'request', 'result', 'protocol', 'process', 'parent', 'login', 'executable']);

  const ALIAS_INDEX = {};
  Object.entries(FIELD_ALIASES).forEach(([ecsField, aliases]) => {
    aliases.forEach((alias) => { ALIAS_INDEX[alias.toLowerCase()] = ecsField; });
  });

  // Values that mean "field present but empty". Windows and W3C logs use "-".
  const EMPTY_VALUES = new Set(['', '-', 'null', 'n/a', 'undefined', '(null)', 'nil']);

  // ---------------------------------------------------------------------------
  // Baseline fields each log type needs. "a|b" means either field satisfies it.
  // ---------------------------------------------------------------------------
  const REQUIRED_FIELDS = {
    Authentication: ['@timestamp', 'user.name', 'source.ip', 'host.name', 'event.outcome|event.action'],
    Firewall: ['@timestamp', 'source.ip', 'destination.ip', 'destination.port', 'network.transport',
      'event.action|event.outcome'],
    Proxy: ['@timestamp', 'source.ip', 'url.original', 'http.request.method', 'http.response.status_code',
      'source.bytes'],
    Endpoint: ['@timestamp', 'host.name', 'user.name', 'process.name', 'process.command_line',
      'process.parent.name'],
  };

  // ---------------------------------------------------------------------------
  // Detection use cases. requiredFields decides readiness (can the rule run on
  // this source?). keywords only count how much matching activity the sample has.
  // ---------------------------------------------------------------------------
  const USE_CASES = [
    {
      id: 'UC001', name: 'Brute force login', mitre: 'T1110', logTypes: ['Authentication'],
      requiredFields: ['@timestamp', 'user.name', 'source.ip', 'event.outcome|event.action'],
      keywords: ['failed', 'failure', '4625', 'invalid password', 'authentication failure'],
      description: 'Many failed logins for one account or from one source in a short window',
    },
    {
      id: 'UC002', name: 'Successful login after failures', mitre: 'T1078', logTypes: ['Authentication'],
      requiredFields: ['@timestamp', 'user.name', 'source.ip', 'event.outcome|event.action'],
      keywords: ['success', 'succeeded', 'accepted', '4624'],
      description: 'A success after a run of failures for the same account: possible compromise',
    },
    {
      id: 'UC003', name: 'Encoded or download-cradle PowerShell', mitre: 'T1059.001', logTypes: ['Endpoint'],
      requiredFields: ['@timestamp', 'host.name', 'user.name', 'process.name', 'process.command_line'],
      keywords: ['-enc', '-encodedcommand', 'downloadstring', 'invoke-webrequest', 'iex'],
      description: 'PowerShell launched with an encoded command or a download cradle',
    },
    {
      id: 'UC004', name: 'Outbound connection to rare destination', mitre: 'T1071', logTypes: ['Firewall'],
      requiredFields: ['@timestamp', 'source.ip', 'destination.ip', 'destination.port',
        'event.action|event.outcome'],
      keywords: ['allow', 'allowed', 'accept', 'accepted', 'permit'],
      description: 'Allowed outbound traffic to a destination rarely seen in the environment (possible C2)',
    },
    {
      id: 'UC005', name: 'Office or script host spawning a shell', mitre: 'T1059', logTypes: ['Endpoint'],
      requiredFields: ['@timestamp', 'host.name', 'process.name', 'process.parent.name', 'process.command_line'],
      keywords: ['cmd.exe', 'powershell.exe', 'rundll32.exe', 'mshta.exe', 'wscript.exe', 'cscript.exe',
        'regsvr32.exe'],
      description: 'A shell or LOLBin started by Word, Excel, Outlook or a script host',
    },
    {
      id: 'UC006', name: 'Large outbound transfer', mitre: 'T1041', logTypes: ['Firewall'],
      requiredFields: ['@timestamp', 'source.ip', 'destination.ip', 'source.bytes'],
      keywords: [],
      description: 'Unusually high bytes sent from one internal host to one external destination',
    },
    {
      id: 'UC007', name: 'Upload to web or cloud storage', mitre: 'T1567', logTypes: ['Proxy'],
      requiredFields: ['@timestamp', 'source.ip', 'url.original', 'http.request.method', 'source.bytes'],
      keywords: ['post', 'put', 'upload'],
      description: 'Large POST or PUT requests to file-sharing or cloud storage sites',
    },
    {
      id: 'UC008', name: 'Web beaconing', mitre: 'T1071.001', logTypes: ['Proxy'],
      requiredFields: ['@timestamp', 'source.ip', 'url.original', 'http.response.status_code'],
      keywords: [],
      description: 'Requests from one host to one URL at regular intervals',
    },
  ];

  const READY_THRESHOLD = 90;   // % of events that must carry every required field
  const PARTIAL_THRESHOLD = 50;
  const DEFAULT_EVENT_BYTES = 500;

  // ---------------------------------------------------------------------------
  // Small helpers
  // ---------------------------------------------------------------------------
  function isIp(v) {
    return /^(\d{1,3}\.){3}\d{1,3}$/.test(v) || (/^[0-9a-f:]+$/i.test(v) && v.includes(':') && v.length > 2);
  }

  function isEmpty(v) {
    return v === undefined || v === null || EMPTY_VALUES.has(String(v).trim().toLowerCase());
  }

  function hasNonPrintable(str) {
    // ASCII control characters (tab, LF and CR are allowed)
    if (/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/.test(str)) return true;
    // Unicode replacement character: a sign of a wrong encoding upstream
    if (/�/.test(str)) return true;
    // Zero-width and bidirectional control characters
    if (/[​-‏‪-‮⁠-⁤﻿]/.test(str)) return true;
    // Private use area and C1 control characters
    if (/[-\u0080-\u009F]/.test(str)) return true;
    return false;
  }

  function escapeRegex(s) {
    return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }

  // Whole-word match: "sam" must not match "sample", "c2" must not match a hash.
  const keywordCache = {};
  function matchesKeyword(text, keyword) {
    const k = keyword.toLowerCase();
    if (!keywordCache[k]) {
      keywordCache[k] = new RegExp('(^|[^a-z0-9])' + escapeRegex(k) + '([^a-z0-9]|$)', 'i');
    }
    return keywordCache[k].test(text);
  }

  function utf8Length(str) {
    if (typeof TextEncoder !== 'undefined') return new TextEncoder().encode(str).length;
    return unescape(encodeURIComponent(str)).length;
  }

  // ---------------------------------------------------------------------------
  // Format parsers. Each returns a flat object of raw key -> value.
  // ---------------------------------------------------------------------------
  function flatten(obj, prefix, out) {
    out = out || {};
    Object.keys(obj).forEach((k) => {
      const v = obj[k];
      const key = prefix ? prefix + '.' + k : k;
      if (v && typeof v === 'object' && !Array.isArray(v)) flatten(v, key, out);
      else out[key] = Array.isArray(v) ? v.join(',') : v;
    });
    return out;
  }

  // key=value pairs; values may be "double quoted" or 'single quoted'
  function parseKeyValue(text) {
    const out = {};
    const re = /(?:^|[\s,;|])([A-Za-z_@][\w.@\-[\]]*)=("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[^\s,;|]*)/g;
    let m;
    while ((m = re.exec(text)) !== null) {
      let value = m[2];
      if (/^(".*"|'.*')$/.test(value)) value = value.slice(1, -1).replace(/\\(.)/g, '$1');
      if (!(m[1] in out)) out[m[1]] = value;
    }
    return out;
  }

  // ArcSight CEF: CEF:Version|Vendor|Product|Version|SignatureID|Name|Severity|Extension
  function parseCEF(line) {
    const start = line.indexOf('CEF:');
    const body = line.slice(start + 4);
    const header = [];
    let cur = '';
    let i = 0;
    for (; i < body.length && header.length < 7; i++) {
      const ch = body[i];
      if (ch === '\\' && i + 1 < body.length) { cur += body[i + 1]; i++; continue; }
      if (ch === '|') { header.push(cur); cur = ''; continue; }
      cur += ch;
    }
    if (header.length < 7) return null;
    const fields = {
      cef_vendor: header[1], cef_product: header[2], cef_signature_id: header[4],
      cef_name: header[5], cef_severity: header[6],
    };
    // Extension values can contain spaces, so a value runs until the next " key="
    const ext = body.slice(i);
    const keyRe = /(?:^|\s)([\w.[\]-]+)=/g;
    const keys = [];
    let m;
    while ((m = keyRe.exec(ext)) !== null) {
      keys.push({ key: m[1], keyStart: m.index, valueStart: m.index + m[0].length });
    }
    keys.forEach((k, idx) => {
      const end = idx + 1 < keys.length ? keys[idx + 1].keyStart : ext.length;
      fields[k.key] = ext.slice(k.valueStart, end).trim().replace(/\\=/g, '=').replace(/\\\\/g, '\\');
    });
    // A syslog header in front of "CEF:" carries the receive time
    const prefix = line.slice(0, start).trim();
    const sys = prefix ? parseSyslogHeader(prefix + ' x: x') : null;
    if (sys && sys.fields.syslog_timestamp) fields.syslog_timestamp = sys.fields.syslog_timestamp;
    return fields;
  }

  // IBM QRadar LEEF 1.0 (tab-delimited) and 2.0 (custom delimiter)
  function parseLEEF(line) {
    const body = line.slice(line.indexOf('LEEF:') + 5);
    const parts = body.split('|');
    const isV2 = parts[0].trim().startsWith('2');
    const headerCount = isV2 ? 6 : 5;
    if (parts.length < headerCount + 1) return null;
    const fields = { leef_vendor: parts[1], leef_product: parts[2], leef_event_id: parts[4] };
    let delimiter = '\t';
    if (isV2 && parts[5]) {
      const d = parts[5].trim();
      delimiter = /^(0?x|\\x)[0-9a-f]{2}$/i.test(d) ? String.fromCharCode(parseInt(d.slice(-2), 16)) : d;
    }
    const attrs = parts.slice(headerCount).join('|');
    const pieces = attrs.includes(delimiter) ? attrs.split(delimiter) : null;
    if (pieces) {
      pieces.forEach((p) => {
        const eq = p.indexOf('=');
        if (eq > 0) fields[p.slice(0, eq).trim()] = p.slice(eq + 1).trim();
      });
    } else {
      Object.assign(fields, parseKeyValue(attrs)); // tabs often become spaces when pasted
    }
    return fields;
  }

  // RFC 3164: "<34>Oct 11 22:14:15 mymachine sshd[123]: message"
  // RFC 5424: "<34>1 2026-10-11T22:14:15Z mymachine sshd 123 ID47 - message"
  function parseSyslogHeader(line) {
    let m = line.match(/^(?:<\d{1,3}>)?([A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^:[\s]+)(?:\[\d+\])?:\s?(.*)$/);
    if (m) return { fields: { syslog_timestamp: m[1], hostname: m[2], process_name: m[3] }, message: m[4] };
    m = line.match(/^<\d{1,3}>\d\s+(\S+)\s+(\S+)\s+(\S+)\s+\S+\s+\S+\s+(?:-|\[.*?\])\s?(.*)$/);
    if (m) return { fields: { syslog_timestamp: m[1], hostname: m[2], process_name: m[3] }, message: m[4] };
    return null;
  }

  function splitCsv(line) {
    const out = [];
    let cur = '';
    let quoted = false;
    for (let i = 0; i < line.length; i++) {
      const c = line[i];
      if (quoted) {
        if (c === '"') {
          if (line[i + 1] === '"') { cur += '"'; i++; } else quoted = false;
        } else cur += c;
      } else if (c === '"') quoted = true;
      else if (c === ',') { out.push(cur); cur = ''; }
      else cur += c;
    }
    out.push(cur);
    return out.map((s) => s.trim());
  }

  function looksLikeCsvHeader(line) {
    if (/[={]/.test(line) || line.includes('CEF:')) return false;
    const cols = splitCsv(line);
    if (cols.length < 3) return false;
    return cols.every((c) => /^[A-Za-z_@][\w .@()-]*$/.test(c) && !isIp(c));
  }

  function zip(keys, values) {
    const out = {};
    keys.forEach((k, i) => { out[k] = values[i]; });
    return out;
  }

  /**
   * Parse one line. ctx carries state between lines (CSV header, W3C #Fields).
   * Returns { format, fields }. Directive and header lines are not events.
   */
  function parseLine(line, ctx) {
    const t = line.trim();

    if (t.startsWith('#')) {
      if (/^#Fields:/i.test(t)) ctx.w3cFields = t.replace(/^#Fields:\s*/i, '').split(/\s+/);
      return { format: 'directive', fields: {} };
    }
    if (t.startsWith('{')) {
      try { return { format: 'json', fields: flatten(JSON.parse(t)) }; } catch (e) { /* fall through */ }
    }
    if (/CEF:\d/.test(t)) {
      const f = parseCEF(t);
      if (f) return { format: 'cef', fields: f };
    }
    if (/LEEF:\d/.test(t)) {
      const f = parseLEEF(line);
      if (f) return { format: 'leef', fields: f };
    }
    if (ctx.w3cFields) {
      const cols = t.split(/\s+/);
      if (cols.length === ctx.w3cFields.length) return { format: 'w3c', fields: zip(ctx.w3cFields, cols) };
    }
    if (ctx.csvHeader) {
      const cols = splitCsv(t);
      if (cols.length === ctx.csvHeader.length) return { format: 'csv', fields: zip(ctx.csvHeader, cols) };
    } else if (!ctx.seenEvent && looksLikeCsvHeader(t)) {
      ctx.csvHeader = splitCsv(t);
      return { format: 'header', fields: {} };
    }

    const sys = parseSyslogHeader(t);
    const kv = parseKeyValue(sys ? sys.message : t);
    if (Object.keys(kv).length >= 2) {
      return { format: sys ? 'syslog' : 'kv', fields: Object.assign({}, sys ? sys.fields : {}, kv) };
    }
    if (sys) return { format: 'syslog', fields: sys.fields };
    return { format: 'unparsed', fields: {} };
  }

  function resolveField(rawKey, value) {
    const key = String(rawKey).toLowerCase();
    if (AMBIGUOUS_KEYS[key]) return AMBIGUOUS_KEYS[key](value);
    if (ALIAS_INDEX[key]) return ALIAS_INDEX[key];
    const segment = key.split('.').pop();
    if (segment !== key && !GENERIC_SEGMENTS.has(segment)) {
      if (AMBIGUOUS_KEYS[segment]) return AMBIGUOUS_KEYS[segment](value);
      return ALIAS_INDEX[segment] || null;
    }
    return null;
  }

  /** Map raw keys onto ECS fields. The first non-empty value wins. */
  function normaliseFields(fields) {
    const ecs = {};
    Object.keys(fields).forEach((rawKey) => {
      const raw = fields[rawKey];
      const value = raw === undefined || raw === null ? '' : String(raw).trim();
      const target = resolveField(rawKey, value);
      if (!target) return;
      if (ecs[target] && !isEmpty(ecs[target].value)) return;
      ecs[target] = { value, sourceKey: rawKey };
    });
    return ecs;
  }

  /** Does this event satisfy a field spec such as "event.outcome|event.action"? */
  function fieldMatch(ecs, spec) {
    const options = spec.split('|');
    for (let i = 0; i < options.length; i++) {
      const f = ecs[options[i]];
      if (f && !isEmpty(f.value)) return f;
    }
    return null;
  }

  function pct(part, whole) {
    return whole ? (part / whole) * 100 : 0;
  }

  function mean(values) {
    return values.length ? values.reduce((a, b) => a + b, 0) / values.length : 0;
  }

  // ---------------------------------------------------------------------------
  // Analysis
  // ---------------------------------------------------------------------------
  function analyse(text, logType, useCases) {
    useCases = useCases || USE_CASES;
    const ctx = {};
    const events = [];
    const formats = {};

    String(text || '').split(/\r?\n/).forEach((raw) => {
      if (!raw.trim()) return;
      const parsed = parseLine(raw, ctx);
      if (parsed.format === 'directive' || parsed.format === 'header') return;
      ctx.seenEvent = true;
      events.push({ raw, format: parsed.format, ecs: normaliseFields(parsed.fields) });
      formats[parsed.format] = (formats[parsed.format] || 0) + 1;
    });

    const total = events.length;
    if (!total) return null;

    // 1. Encoding integrity
    const nonPrintableCount = events.filter((e) => hasNonPrintable(e.raw)).length;

    // 2. Baseline field coverage for this log type
    const required = REQUIRED_FIELDS[logType] || [];
    const fieldDetail = required.map((spec) => {
      const mappedFrom = new Set();
      let present = 0;
      events.forEach((e) => {
        const f = fieldMatch(e.ecs, spec);
        if (f) { present++; mappedFrom.add(f.sourceKey); }
      });
      return { field: spec, pct: pct(present, total), mappedFrom: Array.from(mappedFrom).slice(0, 5) };
    });
    const fieldCoverage = mean(fieldDetail.map((f) => f.pct));

    // 3. Use-case readiness: can each applicable rule actually run on this data?
    const applicable = useCases.filter((uc) => uc.logTypes.includes(logType));
    const useCaseResults = applicable.map((uc) => {
      const fields = uc.requiredFields.map((spec) => ({
        field: spec,
        pct: pct(events.filter((e) => fieldMatch(e.ecs, spec)).length, total),
      }));
      const readyEvents = events.filter((e) => uc.requiredFields.every((spec) => fieldMatch(e.ecs, spec))).length;
      const readiness = pct(readyEvents, total);
      let status = 'Not ready';
      if (readiness >= READY_THRESHOLD) status = 'Ready';
      else if (readiness >= PARTIAL_THRESHOLD) status = 'Partial';
      const activity = uc.keywords.length
        ? events.filter((e) => uc.keywords.some((k) => matchesKeyword(e.raw, k))).length
        : null;
      return Object.assign({}, uc, {
        fields,
        readiness,
        status,
        missing: fields.filter((f) => f.pct < READY_THRESHOLD).map((f) => f.field),
        activity,
      });
    });
    const detectionReadiness = mean(useCaseResults.map((u) => u.readiness));

    // 4. Duplicates: identical raw events usually mean double ingestion
    const counts = {};
    events.forEach((e) => { counts[e.raw] = (counts[e.raw] || 0) + 1; });
    const duplicates = Object.keys(counts)
      .filter((l) => counts[l] > 1)
      .map((l) => ({ log: l, count: counts[l] }))
      .sort((a, b) => b.count - a.count);
    const extraCopies = duplicates.reduce((a, d) => a + d.count - 1, 0);

    const parsedCount = events.filter((e) => e.format !== 'unparsed').length;
    const avgEventBytes = Math.round(mean(events.map((e) => utf8Length(e.raw))));

    return {
      logType,
      total,
      formats,
      parseRate: pct(parsedCount, total),
      unparsedSamples: events.filter((e) => e.format === 'unparsed').slice(0, 5).map((e) => e.raw),
      nonPrintableCount,
      nonPrintablePct: pct(nonPrintableCount, total),
      required,
      fieldDetail,
      fieldCoverage,
      useCaseResults,
      detectionReadiness,
      duplicates,
      duplicatePct: pct(extraCopies, total),
      uniqueCount: total - extraCopies,
      avgEventBytes,
    };
  }

  // ---------------------------------------------------------------------------
  // Scoring: four checks, 25 points each. Volume is reported but not scored,
  // because a high EPS is not a quality problem by itself.
  // ---------------------------------------------------------------------------
  const STATUS_POINTS = { Ready: 1, Partial: 0.5, 'Not ready': 0 };

  function score(r) {
    // Hygiene points only count for events the parser could read, so a pile of
    // unparseable text cannot score well just because it is clean and unique.
    const parsed = r.parseRate / 100;
    // 10% of lines with broken characters -> 0 points
    const encoding = Math.round(Math.max(0, 25 - r.nonPrintablePct * 2.5) * parsed);
    // Average completeness of the baseline fields for this log type
    const fields = Math.round((r.fieldCoverage / 100) * 25);
    // A use case either runs reliably on this source or it does not:
    // Ready = full credit, Partial = half, Not ready = none
    const detection = r.useCaseResults.length
      ? Math.round(mean(r.useCaseResults.map((u) => STATUS_POINTS[u.status])) * 25)
      : 0;
    // 50% duplicate events -> 0 points
    const duplicates = Math.round(Math.max(0, 25 - r.duplicatePct * 0.5) * parsed);
    const total = encoding + fields + detection + duplicates;
    let grade = 'F';
    let verdict = 'Not fit for detection';
    if (total >= 85) { grade = 'A'; verdict = 'Production ready'; }
    else if (total >= 70) { grade = 'B'; verdict = 'Needs tuning'; }
    else if (total >= 50) { grade = 'C'; verdict = 'Significant gaps'; }
    return { encoding, fields, detection, duplicates, total, grade, verdict };
  }

  // Daily and yearly volume from events per second and average event size
  function storageCalc(eps, avgEventBytes, dailyLimitGB) {
    const GB = 1024 * 1024 * 1024;
    const e = parseFloat(eps) || 0;
    const bytes = avgEventBytes || DEFAULT_EVENT_BYTES;
    const limit = parseFloat(dailyLimitGB) || 10;
    const eventsPerDay = e * 86400;
    const dailyGB = (eventsPerDay * bytes) / GB;
    return {
      eventsPerDay,
      eventBytes: bytes,
      dailyGB,
      yearlyGB: dailyGB * 365,
      limitGB: limit,
      pct: Math.min((dailyGB / limit) * 100, 100),
      exceeded: dailyGB > limit,
    };
  }

  return {
    FIELD_ALIASES,
    REQUIRED_FIELDS,
    USE_CASES,
    READY_THRESHOLD,
    PARTIAL_THRESHOLD,
    STATUS_POINTS,
    parseLine,
    normaliseFields,
    matchesKeyword,
    hasNonPrintable,
    analyse,
    score,
    storageCalc,
  };
});
