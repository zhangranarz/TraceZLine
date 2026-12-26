// SPL generator: builds the base flow query from a config object.
// The query structure is fixed; only the values in the config are variable.
// Regex and match() text is inserted exactly as typed (already SPL-escaped).
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.TraceSpl = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const DEFAULT_CONFIG = {
    version: 1,
    // true: each source in its own ( ) inside the outer ( ); false: sources only share the outer ( ).
    groupSources: true,
    // true: | where isnotnull(Direction) drops events no direction rule matched; they would
    // otherwise read as responses ([!]) further down.
    dropNoDirection: true,
    // One source block per layer marker: eComm, Enterprise, MS, Host.
    // filter: the key condition (which layer); dirFilter: the direction condition (request or
    // response). Each is a line of its own in the source block.
    sources: [
      { enabled: true, source: '/var/log/pods/spl-banking-*log', filter: '("[SPLMessage]" OR "[MightyMessage]")', dirFilter: '("- Request -" OR "- Response -")' },
      { enabled: true, source: '/var/log/pods/spl-banking-*log', filter: '("[SPLHostMessage]" OR "[MightyHostMessage]")', dirFilter: '("[Request]" OR "[Response]")' },
      { enabled: true, source: '/var/log/pods/spl-ms-*log', filter: '("*WSAppLog*" OR "*Apsect*" OR "*Aspect*" OR "*IDMAppLog*" OR "*FRAppLog*")', dirFilter: '("request:" OR "RESPONSE from" OR "Response:" OR "Response Body")' },
      { enabled: true, source: '/var/log/pods/spl-ms-*log', filter: '"<EAI>" "<SvcCode>"', dirFilter: '("Request Message" OR "Response Message")' },
    ],
    // Search terms: 'session' searches the event text for the terms; 'sid' also keeps only events
    // whose sessionId is one of the terms; 'api' finds the newest event of the apiLayer (eComm or
    // Enterprise) whose text has apiPattern, and searches for that event's session ID.
    termMode: 'session',
    terms: ['2576dfc8-495a-837a-8a2f291fd003d', '7f269c48-f03a-4fef-bc3007538ec1a2'],
    apiPattern: '/application/confirm',
    apiLayer: 'eComm',
    // With termMode 'api': the diagrams and Call Details keep only the first request with apiPattern
    // (of apiLayer), its response and the steps in between.
    focusApiCall: true,
    // Optional time window, "2026-11-18 15:28:25.554" (milliseconds optional); empty = no limit.
    startTime: '',
    endTime: '',
    layers: [
      { name: 'eComm', match: String.raw`match(_raw,"\[SPLMessage\]|\[MightyMessage\]")`, layer: 1, indent: '', subLayer: 0 },
      { name: 'Enterprise', match: String.raw`match(_raw,"\[SPLHostMessage\]|\[MightyHostMessage\]")`, layer: 2, indent: '> ', subLayer: 0 },
      { name: 'Host', match: String.raw`match(_raw,"<EAI>") AND match(_raw,"<SvcCode>")`, layer: 3, indent: '>>> ', subLayer: 0 },
      { name: 'MS', match: String.raw`match(_raw,"(?i)WSAppLog|Apsect|Aspect|IDMAppLog|FRAppLog")`, layer: 2, indent: '>> ', subLayer: 1 },
    ],
    // rex that extracts the direction word, and an optional raw first case() pair.
    // Optional: a DirWord rex and a first raw case() rule. Not used by default.
    dirWordRex: '',
    directionFirst: '',
    // One Request / Response rule per layer, the same text as that layer's source filter.
    directions: [
      { layer: 'eComm', pattern: '(?i)- Request -', direction: 'Request' },
      { layer: 'eComm', pattern: '(?i)- Response -', direction: 'Response' },
      { layer: 'Enterprise', pattern: String.raw`(?i)\[Request\]`, direction: 'Request' },
      { layer: 'Enterprise', pattern: String.raw`(?i)\[Response\]`, direction: 'Response' },
      { layer: 'Host', pattern: '(?i)Request Message', direction: 'Request' },
      { layer: 'Host', pattern: '(?i)Response Message', direction: 'Response' },
      { layer: 'MS', pattern: '(?i)request:', direction: 'Request' },
      { layer: 'MS', pattern: '(?i)(RESPONSE from|Response:|Response Body)', direction: 'Response' },
    ],
    endpointRules: [
      // eComm: -/path - Request-, -/path - Response-, or -/path - then the payload
      // (eComm responses log no direction word).
      { field: 'eCommEndpoint', layer: 'eComm', rex: String.raw`\s*-\s*(?<eCommEndpoint>/\S+)\s*-\s*(?:Request|Response|\{|\r?\n|$)` },
      // Enterprise: the path after "] -" (leading / optional), before " - [Request]" / " - [Response]";
      // slash: a path without its leading / gets one (eval after the rex)
      { field: 'EnterpriseEndpoint', layer: 'Enterprise', rex: String.raw`\]\s*-\s*(?<EnterpriseEndpoint>/?[^\s\[\]]++)\s+-\s+\[(?:Request|Response)\]`, slash: true },
    ],
    // Built-in endpoint fields, shown at the top of the Endpoint Rule: DGEEndpoint (MS and Host)
    // and URL (MS). An empty rex uses the default.
    dgeRex: String.raw`\[(?:::|:[^:\]]+:|(?:[^:\]]+:){2})(?<DGEEndpoint>[^\]]+)\]`,
    urlRex: String.raw`(?i)(?:https?://[^/ ]+|url=|URL\s*:\s*|URL\s+is\s+)(?<URL>/[^\s:|?]+)`,
    // sessionId per layer: the session rules of sessionOrder, in that order, else "NA" (no
    // sessionOrder: all rules in list order). One row per layer; fields comma separated.
    sessionOrder: [
      { layer: 'eComm', fields: 'sidSessionId, sidSessionIdentity, sidEcomm' },
      // Enterprise: the JSON IDs first, as the header's first bracket can also be the country code
      // ([SPLHostMessage][VN]) or the elapsed time ([SPLHostMessage][11ms]).
      { layer: 'Enterprise', fields: 'sidSessionId, sidSessionIdentity, sidEnterprise' },
      { layer: 'Host', fields: 'sidSessionId, sidSessionIdentity, sidWls' },
      { layer: 'MS', fields: 'sidSessionId, sidSessionIdentity, sidWls' },
    ],
    // The marker in sidEcomm and
    // sidEnterprise follows the source filter (renaming a marker there renames it here).
    sessionRules: [
      { field: 'sidSessionId', rex: String.raw`\"sessionId\"\s*:\s*\"(?<sidSessionId>[^\"]+)\"` },
      { field: 'sidSessionIdentity', rex: String.raw`\"sessionIdentity\"\s*:\s*\"(?<sidSessionIdentity>[^\"]+)\"` },
      { field: 'sidEcomm', rex: String.raw`(?i)(?:\[SPLMessage\]|\[MightyMessage\])\[(?<sidEcomm>[^\]]+)\]` },
      { field: 'sidEnterprise', rex: String.raw`(?i)(?:\[SPLHostMessage\]|\[MightyHostMessage\])\[(?<sidEnterprise>[^\]]+)\]` },
      { field: 'sidWls', rex: String.raw`(?i)\bWLS:\s*(?<sidWls>[^\s|]+)` },
    ],
    params: [
      { field: 'transactionRef', label: 'TxnRefNo', rex: String.raw`(?i)\btransactionRef(?:erenceNumber)?\"?\s*[:=]\s*\"?(?<transactionRef>[^\",]+)` },
      { field: 'transactionCode', label: 'TxnCode', rex: String.raw`(?i)\btransactionCode\"?\s*[:=]\s*\"?(?<transactionCode>[^\",]+)` },
    ],
    columns: ['Step', 'EventTime', 'sessionId', 'Flow', 'Params', 'ElapsedMs'],
  };

  const FLOW_BLOCK = String.raw`| rex field=_raw "__DGE_REX__"
| rex field=_raw "__URL_REX__"
| rex field=_raw max_match=0 "<SvcCode>(?<SvcCode>[^<]+)</SvcCode>"
| where LayerName!="Host" OR mvcount(SvcCode)>=1
| sort 0 _time SortKey
| eval CurrentMsURL=if(LayerName="MS" AND isnotnull(URL),URL,null())
| eval CurrentDGEEndpoint=if(LayerName="MS" AND isnotnull(DGEEndpoint),DGEEndpoint,null())
| streamstats last(CurrentMsURL) as PreviousMsURL by sessionId
| streamstats last(CurrentDGEEndpoint) as PreviousDGEEndpoint by sessionId
| eval LastMsURL=coalesce(CurrentMsURL,PreviousMsURL)
| eval LastDGEEndpoint=coalesce(CurrentDGEEndpoint,PreviousDGEEndpoint)
| eval pairIndex=if(LayerName="Host",mvrange(0,ceil(mvcount(SvcCode)/2)),null())
| eval HostPairs=if(LayerName="Host",mvmap(pairIndex, mvindex(SvcCode,pairIndex*2) . " ~ ".coalesce(mvindex(SvcCode,pairIndex*2+1),mvindex(SvcCode,pairIndex*2))),null())
| eval API=case(__API_RULES__LayerName="MS",coalesce(URL,LastMsURL,DGEEndpoint,LastDGEEndpoint,"N/A"),
    LayerName="Host",coalesce(DGEEndpoint,"N/A"))
| eval PairKey=case(LayerName="Host",printf("%s|%s|%s",LayerName,coalesce(DGEEndpoint,"N/A"),coalesce(mvjoin(HostPairs,"|"),"N/A")),
      true(),printf("%s|%s",LayerName,coalesce(API,"N/A")))
| eval ReqTime=if(Direction="Request",_time,null())
| streamstats last(ReqTime) as LastReqTime by sessionId LayerName PairKey
| eval ElapsedMs=if(Direction="Response" AND isnotnull(LastReqTime),round((_time-LastReqTime)*1000,0),null())
__INDENT__
| eval DisplayLayer=if(LayerName="MS","MS [Enterprise]",LayerName)
| eval FlowHead=printf("%s%s: %s[%s]",Indent,DisplayLayer, coalesce(API,"N/A"),DirectionSymbol)
| eval ServiceLines=if(LayerName="Host",mvmap(HostPairs,printf("- [%s][%s]",HostPairs,DirectionSymbol)),null())
| eval MsDetails=if(LayerName="MS" AND isnotnull(LastDGEEndpoint),printf("Endpoint: %s",LastDGEEndpoint),null())
| eval Flow=case(LayerName="Host" AND isnotnull(ServiceLines),mvappend(FlowHead,ServiceLines),
    LayerName="MS" AND isnotnull(MsDetails),mvappend(FlowHead,MsDetails),
    true(),FlowHead)
| eval ServiceInfo=Flow`;

  const TAIL_BLOCK = String.raw`| streamstats count as Step by sessionId
| eval EventTime=strftime(_time,"%Y-%m-%d %H:%M:%S.%3N")`;

  function clone(obj) {
    return JSON.parse(JSON.stringify(obj));
  }

  // The Flow / Log query's search term until the Session query has returned a session ID
  const SESSION_PLACEHOLDER = '<sessionId from the Session query>';

  function quoteTerm(term) {
    return '"' + term.replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';
  }

  // "2026-11-18 15:28:25.554" (milliseconds optional) -> ms since 1970 as UTC wall clock, the
  // same clock as the parsed log times; null when empty or not in that format.
  const TIME_RE = /^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,3}))?$/;
  function parseTime(s) {
    const m = String(s ?? '').trim().match(TIME_RE);
    if (!m) return null;
    const t = Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6], +(m[7] || '0').padEnd(3, '0'));
    return new Date(t).getUTCDate() === +m[3] ? t : null; // rejects 2026-02-30
  }
  // A typed time as "YYYY-MM-DD hh:mm:ss.mmm", or null when it is not a valid time. Accepts
  // - or / or . between date parts, T or space before the time, missing seconds or
  // milliseconds, a date alone (midnight), and Splunk's MM/DD/YYYY:hh:mm:ss.
  function normaliseTime(text) {
    const s = String(text ?? '').trim();
    let m = s.match(/^(\d{4})[-/.](\d{1,2})[-/.](\d{1,2})(?:[ T]+(\d{1,2}):(\d{2})(?::(\d{2})(?:[.,](\d{1,3}))?)?)?$/);
    if (!m) {
      const u = s.match(/^(\d{1,2})\/(\d{1,2})\/(\d{4})(?:[: ](\d{1,2}):(\d{2})(?::(\d{2}))?)?$/);
      if (u) m = [u[0], u[3], u[1], u[2], u[4], u[5], u[6]];
    }
    if (!m) return null;
    const p = (v, w = 2) => String(v || '0').padStart(w, '0');
    const out = `${m[1]}-${p(m[2])}-${p(m[3])} ${p(m[4])}:${p(m[5])}:${p(m[6])}.${String(m[7] || '0').padEnd(3, '0')}`;
    return parseTime(out) == null || +m[4] > 23 || +m[5] > 59 || +m[6] > 59 ? null : out;
  }

  // { from, to } in ms (either may be null), or null when neither is set.
  function timeRange(cfg) {
    const from = parseTime(cfg.startTime);
    const to = parseTime(cfg.endTime);
    return from == null && to == null ? null : { from, to };
  }

  // sessionOrder rows with a layer and at least one field: [{ layer, fields: [field] }].
  function sessionOrders(cfg) {
    return (cfg.sessionOrder || [])
      .map((o) => ({ layer: String(o.layer ?? '').trim(), fields: String(o.fields ?? '').split(/[\s,]+/).filter(Boolean) }))
      .filter((o) => o.layer && o.fields.length);
  }

  // The layer a source belongs to: the first layer whose match(_raw,"…") conditions all find
  // something in the source's key filter text (eComm's \[SPLMessage\] in "[SPLMessage]", Host's
  // <EAI> and <SvcCode> in "<EAI>" "<SvcCode>"). null when no layer fits.
  function sourceLayer(cfg, source) {
    const text = String(source.filter ?? '');
    const fits = (layer) => {
      const res = [...String(layer.match ?? '').matchAll(/match\(_raw,"((?:\\.|[^"\\])*)"\)/g)].map((m) => m[1].replace(/\\"/g, '"'));
      return res.length > 0 && res.every((src) => {
        const i = src.startsWith('(?i)');
        try { return new RegExp(i ? src.slice(4) : src, i ? 'i' : '').test(text); } catch (e) { return false; }
      });
    };
    return cfg.layers.find((l) => l.name.trim() && fits(l))?.name.trim() ?? null;
  }

  // A source table (rows of cells, header first): Country, Module, then one column per layer
  // name (eComm, Enterprise, MS, Host) holding that layer's source= path. Returns
  // { entries: [{ country, module, paths: { layer: path } }], layers: [layer columns found] }.
  function sourceTable(table, cfg) {
    const head = (table[0] || []).map((h) => String(h ?? '').trim());
    const at = (name) => head.findIndex((h) => h.toLowerCase() === name.toLowerCase());
    const iCountry = at('Country');
    const iModule = at('Module');
    if (iCountry < 0 || iModule < 0) throw new Error('the header row needs Country and Module columns (found: ' + (head.join(', ') || 'nothing') + ')');
    const layers = cfg.layers.map((l) => l.name.trim()).filter((n) => n && at(n) >= 0);
    if (!layers.length) throw new Error('no column is named after a layer (' + cfg.layers.map((l) => l.name.trim()).join(', ') + ')');
    const cell = (r, i) => String(r[i] ?? '').trim();
    const entries = table.slice(1)
      .map((r) => ({ country: cell(r, iCountry), module: cell(r, iModule), paths: Object.fromEntries(layers.map((n) => [n, cell(r, at(n))]).filter(([, p]) => p)) }))
      .filter((e) => e.country && e.module);
    return { entries, layers };
  }

  // Sets source= of every source whose layer has a path in `paths` ({ layer: path }). A path of
  // N/A switches the source off (left out of the search); a later real path switches it back on,
  // but only when N/A switched it off (naOff), not when it was switched off by hand. Changes cfg;
  // returns [{ layer, from, to, off }] for the sources it changed (off: excluded by N/A).
  function applySourcePaths(cfg, paths) {
    const done = [];
    cfg.sources.forEach((s) => {
      const layer = sourceLayer(cfg, s);
      const path = layer && paths[layer];
      if (!path) return;
      if (/^N\/?A$/i.test(path)) {
        if (s.enabled) { s.enabled = false; s.naOff = true; }
        done.push({ layer, from: s.source, to: s.source, off: true });
        return;
      }
      if (s.naOff) { s.enabled = true; delete s.naOff; }
      done.push({ layer, from: s.source, to: path, off: false });
      s.source = path;
    });
    return done;
  }

  // Splits a pasted block of search terms on newlines and commas.
  function parseTerms(text) {
    return text.split(/[\r\n,]+/).map((t) => t.trim()).filter(Boolean);
  }

  // A filter with OR at its top level is wrapped in ( ), so the OR stays inside it:
  // a OR b -> (a OR b). Text in quotes is ignored; an already wrapped filter is kept.
  function wrapFilter(filter) {
    let depth = 0;
    let quoted = false;
    let topOr = false;
    let wrapped = filter.startsWith('(');
    for (let i = 0; i < filter.length; i++) {
      const c = filter[i];
      if (quoted) {
        if (c === '\\') i++;
        else if (c === '"') quoted = false;
        continue;
      }
      if (c === '"') quoted = true;
      else if (c === '(') depth++;
      else if (c === ')') {
        depth--;
        if (depth === 0 && i < filter.length - 1) wrapped = false; // the first group closes early
      } else if (depth === 0 && /^\sOR\s/.test(filter.slice(i, i + 4))) topOr = true;
    }
    return topOr && !wrapped ? `(${filter})` : filter;
  }

  // The base search both queries share: sources, search terms and the time window.
  function baseSearch(cfg) {
    const out = [];

    const sources = cfg.sources.filter((s) => s.enabled && s.source.trim());
    // Everything inside the outer ( ) is tab-indented; grouped sources get one more tab.
    const indent = cfg.groupSources ? '\t\t' : '\t';
    const blocks = sources.map((s) => {
      const body = [`${indent}source="${s.source.trim()}"`];
      if (s.filter.trim()) body.push(indent + wrapFilter(s.filter.trim()));
      if (String(s.dirFilter ?? '').trim()) body.push(indent + wrapFilter(s.dirFilter.trim()));
      return cfg.groupSources ? ['\t(', ...body, '\t)'].join('\n') : body.join('\n');
    });
    out.push('(\n' + blocks.join('\n\tOR\n') + '\n)');

    if (cfg.termMode === 'api') {
      // The session ID the Session query returned (apiSession), or a placeholder until it has run
      out.push(quoteTerm(String(cfg.apiSession ?? '').trim() || SESSION_PLACEHOLDER));
    } else {
      const terms = cfg.terms.map((t) => t.trim()).filter(Boolean);
      // part of the base search, so no |; two or more terms are grouped: ("a" OR "b")
      if (terms.length) out.push(terms.length > 1 ? '(' + terms.map(quoteTerm).join(' OR ') + ')' : quoteTerm(terms[0]));
    }

    out.push(...timeWindow(cfg));
    return out;
  }

  // Time window: earliest/latest (whole seconds, Splunk's MM/DD/YYYY:HH:MM:SS) let Splunk skip
  // the rest of the index; the where clause then keeps the exact milliseconds.
  function timeWindow(cfg) {
    const out = [];
    const range = timeRange(cfg);
    if (range) {
      const pad = (n, w = 2) => String(n).padStart(w, '0');
      const d = (t) => new Date(t);
      const splunk = (t) => `${pad(d(t).getUTCMonth() + 1)}/${pad(d(t).getUTCDate())}/${d(t).getUTCFullYear()}:${pad(d(t).getUTCHours())}:${pad(d(t).getUTCMinutes())}:${pad(d(t).getUTCSeconds())}`;
      const exact = (t) => d(t).toISOString().replace('T', ' ').slice(0, 23);
      const mods = [];
      if (range.from != null) mods.push(`earliest="${splunk(Math.floor(range.from / 1000) * 1000)}"`);
      if (range.to != null) mods.push(`latest="${splunk(Math.floor(range.to / 1000) * 1000 + 1000)}"`);
      out.push(mods.join(' '));
      const conds = [];
      if (range.from != null) conds.push(`_time>=strptime("${exact(range.from)}","%Y-%m-%d %H:%M:%S.%3N")`);
      if (range.to != null) conds.push(`_time<=strptime("${exact(range.to)}","%Y-%m-%d %H:%M:%S.%3N")`);
      out.push('| where ' + conds.join(' AND '));
    }
    return out;
  }

  // The top layer (lowest layer number, eComm): the one whose events carry the API pattern.
  function topLayer(cfg) {
    return cfg.layers.filter((l) => l.name.trim()).sort((a, b) => Number(a.layer) - Number(b.layer))[0]?.name.trim() ?? null;
  }

  // DGEEndpoint / URL rex of the settings, else the default (empty, or saved before they existed).
  function builtinRex(cfg, key) {
    return String(cfg[key] ?? '').trim() || DEFAULT_CONFIG[key];
  }

  // An endpoint rule's rex line; with "Add /" (slash), then an eval that gives a value without
  // a leading / one.
  function endpointRexLines(r) {
    const f = r.field.trim();
    const out = [`| rex field=_raw "${r.rex.trim()}"`];
    if (r.slash) out.push(`| eval ${f}=if(isnotnull(${f}) AND substr(${f},1,1)!="/","/".${f},${f})`);
    return out;
  }

  // The layer searched for the API pattern: apiLayer when it names a layer, else the top layer.
  function apiLayer(cfg) {
    const name = String(cfg.apiLayer ?? '').trim();
    return cfg.layers.some((l) => l.name.trim() === name) ? name : topLayer(cfg);
  }

  // Session query (Search terms by API): the newest apiLayer event with the API pattern, and its
  // session ID (that layer's session order; events without one are skipped). Its sessionId is then
  // the search term of the Flow and Log queries.
  function generateSession(cfg) {
    const layer = apiLayer(cfg);
    const sources = cfg.sources.filter((s) => s.enabled && s.source.trim() && sourceLayer(cfg, s) === layer);
    const filters = (s) => [s.filter, s.dirFilter].map((f) => String(f ?? '').trim()).filter(Boolean).map(wrapFilter);
    const pattern = String(cfg.apiPattern ?? '').trim();
    // one source: source= with its filters and the API below it; several: each in ( ), joined with OR
    const out = sources.length > 1
      ? ['(\n' + sources.map((s) => ['\t(', `\t\tsource="${s.source.trim()}"`, ...filters(s).map((f) => '\t\t' + f), '\t)'].join('\n')).join('\n\tOR\n') + '\n)',
        ...(pattern ? [quoteTerm(pattern)] : [])]
      : sources.map((s) => [`source="${s.source.trim()}"`, ...filters(s).map((f) => '\t' + f), ...(pattern ? ['\t' + quoteTerm(pattern)] : [])].join('\n'));
    out.push(...timeWindow(cfg));
    const rules = cfg.sessionRules.filter((r) => r.field.trim() && r.rex.trim());
    const order = sessionOrders(cfg).find((o) => o.layer === layer);
    const fields = order ? order.fields : rules.map((r) => r.field.trim());
    rules.filter((r) => fields.includes(r.field.trim())).forEach((r) => out.push(`| rex field=_raw "${r.rex.trim()}"`));
    out.push(`| eval sessionId=coalesce(${fields.join(', ')})`, '| where isnotnull(sessionId)', '| sort 0 - _time', '| head 1', '| table sessionId');
    return out.join('\n') + '\n';
  }

  // Session Finder: per country, the newest event of a layer (eComm) with the API pattern, its session ID
  // and its endpoint. countries: [{ country, path }], the layer's source= path of each country (from
  // the Source table). One search over all their sources; Country comes from the source path, and
  // dedup Country after the newest-first sort keeps each country's last event.
  function generateMining(cfg, countries, pattern, layerName) {
    const layer = String(layerName ?? '').trim() || topLayer(cfg);
    const src = cfg.sources.find((s) => sourceLayer(cfg, s) === layer) || { filter: '', dirFilter: '' };
    const filters = [src.filter, src.dirFilter].map((f) => String(f ?? '').trim()).filter(Boolean).map(wrapFilter);
    const quote = (v) => String(v).replace(/\\/g, '\\\\').replace(/"/g, '\\"');
    const out = ['(\n' + countries.map((c) => ['\t(', `\t\tsource="${quote(c.path)}"`, ...filters.map((f) => '\t\t' + f), '\t)'].join('\n')).join('\n\tOR\n') + '\n)'];
    if (String(pattern ?? '').trim()) out.push(quoteTerm(String(pattern).trim()));
    out.push(...timeWindow(cfg));
    // source= wildcards (*) are % in like()
    out.push('| eval Country=case(' + countries.map((c) => `like(source,"${quote(c.path).replace(/\*/g, '%')}"),"${quote(c.country)}"`).join(',\n    ') + ')');
    const rules = cfg.sessionRules.filter((r) => r.field.trim() && r.rex.trim());
    const order = sessionOrders(cfg).find((o) => o.layer === layer);
    const fields = order ? order.fields : rules.map((r) => r.field.trim());
    rules.filter((r) => fields.includes(r.field.trim())).forEach((r) => out.push(`| rex field=_raw "${r.rex.trim()}"`));
    out.push(`| eval sessionId=coalesce(${fields.join(', ')})`, '| where isnotnull(sessionId) AND isnotnull(Country)');
    // Endpoint: the layer's endpoint rules (coalesce when there are several), else N/A
    const eps = cfg.endpointRules.filter((r) => r.field.trim() && r.rex.trim() && String(r.layer ?? '').trim() === layer);
    eps.forEach((r) => out.push(...endpointRexLines(r)));
    out.push(`| eval Endpoint=coalesce(${eps.map((r) => r.field.trim()).concat('"N/A"').join(',')})`);
    out.push('| sort 0 - _time', '| dedup Country', '| eval EventTime=strftime(_time,"%Y-%m-%d %H:%M:%S.%3N")', '| sort 0 Country', '| table Country EventTime sessionId Endpoint');
    return out.join('\n') + '\n';
  }

  // Compare APIs: the layer's Endpoint, and only events whose Endpoint has the pattern (any case;
  // like() wildcards % and _ aside, the pattern is literal). A layer with Endpoint rules (eComm,
  // Enterprise) uses them; one without uses the built-in fields the Flow query uses: Host its
  // DGEEndpoint and SvcCode values ("DGEEndpoint · SvcCode,SvcCode"), MS (any other) its URL and
  // DGEEndpoint ("URL · DGEEndpoint"), so the pattern can match either.
  function compareEndpointLines(cfg, layer, pattern) {
    const out = [];
    const eps = cfg.endpointRules.filter((r) => r.field.trim() && r.rex.trim() && String(r.layer ?? '').trim() === layer);
    if (eps.length) {
      eps.forEach((r) => out.push(...endpointRexLines(r)));
      out.push(`| eval Endpoint=coalesce(${eps.map((r) => r.field.trim()).concat('"N/A"').join(',')})`);
    } else if (layer === 'Host') {
      out.push(`| rex field=_raw "${builtinRex(cfg, 'dgeRex')}"`, '| rex field=_raw max_match=0 "<SvcCode>(?<SvcCode>[^<]+)</SvcCode>"',
        '| eval Endpoint=coalesce(DGEEndpoint,"N/A").if(isnotnull(SvcCode)," · ".mvjoin(SvcCode,","),"")');
    } else {
      out.push(`| rex field=_raw "${builtinRex(cfg, 'urlRex')}"`, `| rex field=_raw "${builtinRex(cfg, 'dgeRex')}"`,
        '| eval Endpoint=coalesce(mvjoin(mvappend(URL,DGEEndpoint)," · "),"N/A")');
    }
    if (pattern) out.push(`| where like(lower(Endpoint), "%${pattern.toLowerCase().replace(/\\/g, '\\\\').replace(/"/g, '\\"')}%")`);
    return out;
  }

  // A direction filter made of quoted terms joined by OR ("[Request]" OR "[Response]"), cut to the
  // terms one of the direction rules' patterns matches ("[Request]"). Anything else, or no term
  // left, keeps the filter as it is.
  function narrowDirFilter(filter, patterns) {
    const text = String(filter ?? '').trim();
    const inner = text.startsWith('(') && text.endsWith(')') ? text.slice(1, -1).trim() : text;
    const TERM = /"(?:[^"\\]|\\.)*"/y;
    const terms = [];
    let i = 0;
    while (i < inner.length) {
      TERM.lastIndex = i;
      const m = TERM.exec(inner);
      if (!m) return text;
      terms.push(m[0]);
      i = TERM.lastIndex;
      const sep = /\s+OR\s+|\s*$/y;
      sep.lastIndex = i;
      const g = sep.exec(inner);
      if (!g || (!g[0] && i < inner.length)) return text;
      i = sep.lastIndex;
      if (!g[0]) break;
    }
    const res = patterns.map((p) => {
      const ci = /^\(\?i\)/.test(p);
      try { return new RegExp(p.replace(/^\(\?i\)/, ''), ci ? 'i' : ''); } catch (e) { return null; }
    }).filter(Boolean);
    const word = (t) => t.slice(1, -1).replace(/\\(.)/g, '$1').replace(/^\*+|\*+$/g, '');
    const kept = terms.filter((t) => res.some((re) => re.test(word(t))));
    if (!kept.length || kept.length === terms.length) return text;
    return kept.length === 1 ? kept[0] : '(' + kept.join(' OR ') + ')';
  }

  // Compare APIs: the request and/or response events of one eComm or Enterprise API in the given
  // sessions. The layer's sources with the API pattern and the session IDs (fast text search), then
  // that layer's session ID, direction and endpoint rules; only the IDs typed (exact), the chosen
  // direction(s) and events whose endpoint has the pattern (any case). Oldest first.
  // opts: { layer, pattern, sessionIds: [id], part: 'Request' | 'Response' | 'both' }
  function generateCompareApi(cfg, opts) {
    const layer = String(opts.layer ?? '').trim() || topLayer(cfg);
    const pattern = String(opts.pattern ?? '').trim();
    const ids = (opts.sessionIds || []).map((t) => String(t).trim()).filter(Boolean);
    const sources = cfg.sources.filter((s) => s.enabled && s.source.trim() && sourceLayer(cfg, s) === layer);
    // One direction: only its direction rules, and only the direction filter terms they match
    const one = opts.part === 'Request' || opts.part === 'Response';
    const dirs = cfg.directions.filter((d) => String(d.layer ?? '').trim() === layer && d.pattern.trim() && (!one || d.direction === opts.part));
    const filters = (s) => [s.filter, one ? narrowDirFilter(s.dirFilter, dirs.map((d) => d.pattern)) : s.dirFilter]
      .map((f) => String(f ?? '').trim()).filter(Boolean).map(wrapFilter);
    const out = [sources.length > 1
      ? '(\n' + sources.map((s) => ['\t(', `\t\tsource="${s.source.trim()}"`, ...filters(s).map((f) => '\t\t' + f), '\t)'].join('\n')).join('\n\tOR\n') + '\n)'
      : sources.map((s) => [`source="${s.source.trim()}"`, ...filters(s).map((f) => '\t' + f)].join('\n')).join('')];
    if (pattern) out.push(quoteTerm(pattern));
    if (ids.length) out.push(ids.length > 1 ? '(' + ids.map(quoteTerm).join(' OR ') + ')' : quoteTerm(ids[0]));
    out.push(...timeWindow(cfg));
    const rules = cfg.sessionRules.filter((r) => r.field.trim() && r.rex.trim());
    const order = sessionOrders(cfg).find((o) => o.layer === layer);
    const fields = order ? order.fields : rules.map((r) => r.field.trim());
    rules.filter((r) => fields.includes(r.field.trim())).forEach((r) => out.push(`| rex field=_raw "${r.rex.trim()}"`));
    out.push(`| eval sessionId=coalesce(${fields.join(', ')})`);
    out.push(ids.length ? `| where in(sessionId, ${ids.map(quoteTerm).join(', ')})` : '| where isnotnull(sessionId)');
    out.push('| eval Direction=case(' + dirs.map((d) => `match(_raw,"${d.pattern.trim()}"),"${d.direction}"`).join(',\n    ') + ')');
    out.push(one ? `| where Direction="${opts.part}"` : '| where isnotnull(Direction)');
    out.push(...compareEndpointLines(cfg, layer, pattern));
    out.push('| sort 0 _time', '| eval EventTime=strftime(_time,"%Y-%m-%d %H:%M:%S.%3N")', '| table EventTime sessionId Direction Endpoint _raw');
    return out.join('\n') + '\n';
  }

  // Compare APIs, latest sessions: the n newest sessions (by their last event) with an event of
  // the layer's API, newest first. The layer's sources with the API pattern, its session ID rules
  // and endpoint rules (the endpoint must have the pattern, any case). n: 2 to 20, default 2.
  const LATEST_MAX = 20;
  const LATEST_PLACEHOLDER = '<session IDs from the Latest sessions query>';
  function latestCount(n) {
    const v = Math.round(Number(n));
    return Number.isFinite(v) && String(n ?? '').trim() !== '' ? Math.min(LATEST_MAX, Math.max(2, v)) : 2;
  }
  function generateLatestSessions(cfg, opts) {
    const layer = String(opts.layer ?? '').trim() || topLayer(cfg);
    const pattern = String(opts.pattern ?? '').trim();
    const sources = cfg.sources.filter((s) => s.enabled && s.source.trim() && sourceLayer(cfg, s) === layer);
    const filters = (s) => [s.filter, s.dirFilter].map((f) => String(f ?? '').trim()).filter(Boolean).map(wrapFilter);
    const out = [sources.length > 1
      ? '(\n' + sources.map((s) => ['\t(', `\t\tsource="${s.source.trim()}"`, ...filters(s).map((f) => '\t\t' + f), '\t)'].join('\n')).join('\n\tOR\n') + '\n)'
      : sources.map((s) => [`source="${s.source.trim()}"`, ...filters(s).map((f) => '\t' + f)].join('\n')).join('')];
    if (pattern) out.push(quoteTerm(pattern));
    out.push(...timeWindow(cfg));
    const rules = cfg.sessionRules.filter((r) => r.field.trim() && r.rex.trim());
    const order = sessionOrders(cfg).find((o) => o.layer === layer);
    const fields = order ? order.fields : rules.map((r) => r.field.trim());
    rules.filter((r) => fields.includes(r.field.trim())).forEach((r) => out.push(`| rex field=_raw "${r.rex.trim()}"`));
    out.push(`| eval sessionId=coalesce(${fields.join(', ')})`, '| where isnotnull(sessionId)');
    out.push(...compareEndpointLines(cfg, layer, pattern));
    out.push('| stats max(_time) as LastTime by sessionId', '| sort 0 - LastTime', `| head ${latestCount(opts.n)}`,
      '| eval EventTime=strftime(LastTime,"%Y-%m-%d %H:%M:%S.%3N")', '| table sessionId EventTime');
    return out.join('\n') + '\n';
  }

  // Log query: the raw events of the sources and search terms, oldest first
  // (sort 0 lifts Splunk's default 10,000-row limit on sort).
  function generateLogs(cfg) {
    const out = baseSearch(cfg);
    if (sidTerms(cfg).length) {
      // Session IDs: the same sessionId as the Flow query (LayerName only when the session
      // order is per layer), then only the events with one of the IDs
      if (sessionOrders(cfg).length) out.push(layerNameLine(cfg));
      out.push(...sessionIdLines(cfg), sidWhere(cfg));
    }
    return [...out, '| sort 0 _time', '| eval EventTime=strftime(_time,"%Y-%m-%d %H:%M:%S.%3N")', '| table EventTime _raw'].join('\n') + '\n';
  }

  // Session IDs mode: the IDs typed in the terms box; [] in any other mode
  function sidTerms(cfg) {
    return cfg.termMode === 'sid' ? cfg.terms.map((t) => t.trim()).filter(Boolean) : [];
  }

  // | where in(sessionId, "id1", "id2"): exact, case-sensitive
  function sidWhere(cfg) {
    return `| where in(sessionId, ${sidTerms(cfg).map(quoteTerm).join(', ')})`;
  }

  function layerNameLine(cfg) {
    const layers = cfg.layers.filter((l) => l.name.trim());
    return '| eval LayerName=case(' + layers.map((l) => `${l.match.trim()},"${l.name.trim()}"`).join(',\n    ') + ')';
  }

  // The session rules' rex lines and sessionId=case() (per layer) or coalesce()
  function sessionIdLines(cfg) {
    const sids = cfg.sessionRules.filter((r) => r.field.trim());
    const out = sids.filter((r) => r.rex.trim()).map((r) => `| rex field=_raw "${r.rex.trim()}"`);
    const orders = sessionOrders(cfg);
    out.push(orders.length
      ? '| eval sessionId=case(' + orders.map((o) => `LayerName="${o.layer}", coalesce(${o.fields.concat('"NA"').join(', ')})`).join(',\n    ') + ',\n    true(),"NA")'
      : '| eval sessionId=coalesce(' + sids.map((r) => r.field.trim()).concat('"NA"').join(', ') + ')');
    return out;
  }

  function generate(cfg) {
    const out = baseSearch(cfg);

    const layers = cfg.layers.filter((l) => l.name.trim());
    // One condition per line; events no layer condition matches are dropped. Layer=case() is
    // listed by layer number (stable for equal numbers).
    out.push(layerNameLine(cfg));
    out.push('| where isnotnull(LayerName)');
    const byNumber = layers.slice().sort((a, b) => Number(a.layer) - Number(b.layer));
    out.push('| eval Layer=case(' + byNumber.map((l) => `LayerName="${l.name.trim()}",${l.layer}`).join(',\n    ') + ')');
    // SubLayer marks processing inside a layer: MS is layer 2 like Enterprise, with SubLayer 1
    // because it runs inside Enterprise. A layer without a sub-layer number counts as 0, so
    // one such layer reads if(LayerName="MS",1,0).
    const subs = byNumber.filter((l) => Number(l.subLayer));
    out.push('| eval SubLayer=' + (!subs.length ? '0'
      : subs.length === 1 ? `if(LayerName="${subs[0].name.trim()}",${Number(subs[0].subLayer)},0)`
        : 'case(' + subs.map((l) => `LayerName="${l.name.trim()}",${Number(l.subLayer)}`).join(',') + ',true(),0)'));
    out.push('| eval LayerOrder=Layer*10+SubLayer');

    if (cfg.dirWordRex.trim()) out.push(`| rex field=_raw "${cfg.dirWordRex.trim()}"`);
    const dirCases = cfg.directions.filter((d) => d.layer.trim() && d.pattern.trim())
      .map((d) => `LayerName="${d.layer.trim()}" AND match(_raw,"${d.pattern.trim()}"),"${d.direction}"`);
    if (cfg.directionFirst.trim()) dirCases.unshift(cfg.directionFirst.trim());
    out.push('| eval Direction=case(' + dirCases.join(',\n    ') + ')');
    if (cfg.dropNoDirection) out.push('| where isnotnull(Direction)');
    out.push('| eval DirectionSymbol=if(Direction="Request","?","!")');
    // Order within one millisecond: requests down the layers, responses back up. The sort itself
    // stays later, just before the first streamstats (after the where clauses, so less to sort).
    out.push('| eval SortKey=if(Direction="Request",LayerOrder,-LayerOrder)');

    // Endpoint rules: their rex lines go just above the DGEEndpoint and URL rex. Each rule's field
    // is the API of its layer (API=case(), else N/A); several rules for one layer are combined into
    // <Layer>Endpoint=coalesce(...).
    const eps = cfg.endpointRules.filter((r) => r.field.trim());
    const endpointRex = eps.filter((r) => r.rex.trim()).flatMap(endpointRexLines);
    const byLayer = new Map();
    eps.filter((r) => String(r.layer ?? '').trim()).forEach((r) => {
      const k = r.layer.trim();
      if (!byLayer.has(k)) byLayer.set(k, []);
      byLayer.get(k).push(r.field.trim());
    });
    const fieldNames = new Set(eps.map((r) => r.field.trim()));
    const combined = (layer) => `${layer.replace(/\W/g, '')}Endpoint`;
    [...byLayer].filter(([layer, f]) => f.length > 1 && !fieldNames.has(combined(layer)))
      .forEach(([layer, f]) => endpointRex.push(`| eval ${combined(layer)}=coalesce(${f.join(',')})`));
    const endpointOfLayer = (layer, f) => (f.length > 1 && !fieldNames.has(combined(layer)) ? combined(layer) : f.join(','));
    const apiRules = [...byLayer].map(([layer, f]) => `LayerName="${layer}",coalesce(${endpointOfLayer(layer, f)},"N/A"),\n    `).join('');

    out.push(...sessionIdLines(cfg));
    // Session IDs: only the events whose sessionId is one of the IDs
    if (sidTerms(cfg).length) out.push(sidWhere(cfg));

    // Indent is per layer name: layers can share a number (Enterprise and MS are both 2).
    const indentLine = '| eval Indent=case('
      + layers.map((l) => `LayerName="${l.name.trim()}","${l.indent ?? ''}"`).join(',') + ')';
    out.push(...endpointRex);
    out.push(FLOW_BLOCK.replace('__API_RULES__', apiRules).replace('__INDENT__', indentLine)
      .replace('__DGE_REX__', () => builtinRex(cfg, 'dgeRex')).replace('__URL_REX__', () => builtinRex(cfg, 'urlRex')));

    const params = cfg.params.filter((p) => p.field.trim());
    params.filter((p) => p.rex.trim()).forEach((p) => out.push(`| rex field=_raw "${p.rex.trim()}"`));
    if (params.length) {
      out.push('| eval Params=mvappend(\n    ' + params.map((p) => {
        const f = p.field.trim();
        const label = (p.label || f).trim();
        return `if(isnotnull(${f}) AND len(trim(${f}))>0,"${label}=".${f}, null())`;
      }).join(',\n    ') + '\n)');
    } else {
      out.push('| eval Params=null()');
    }

    out.push(TAIL_BLOCK);
    out.push('| table ' + cfg.columns.map((c) => c.trim()).filter(Boolean).join(' '));

    return out.join('\n') + '\n';
  }

  // Non-fatal problems worth showing next to the preview.
  function validate(cfg) {
    const warnings = [];
    const layerNames = new Set(cfg.layers.map((l) => l.name.trim()).filter(Boolean));
    const activeSources = cfg.sources.filter((s) => s.enabled && s.source.trim());
    if (!activeSources.length) warnings.push('No enabled source: the search has no base filter.');
    if (!cfg.groupSources && activeSources.length > 1 && activeSources.some((s) => s.filter.trim())) {
      warnings.push('Sources are not grouped. Splunk evaluates OR before the implicit AND, so '
        + 'source="A" filterA OR source="B" filterB reads as source="A" AND (filterA OR source="B") AND filterB. '
        + 'Tick "Group each source" if events from the second source are missing.');
    }
    if (cfg.termMode === 'api') {
      if (!String(cfg.apiPattern ?? '').trim()) warnings.push('No API pattern: the Session query takes the newest session of any event from the source.');
      if (!cfg.sources.some((s) => s.enabled && s.source.trim() && sourceLayer(cfg, s) === apiLayer(cfg))) warnings.push(`No enabled ${apiLayer(cfg) || 'top layer'} source: the Session query finds nothing.`);
      else if (!String(cfg.apiSession ?? '').trim()) warnings.push('The Session query has not run: the Flow and Log queries hold a placeholder for its sessionId until Run in Splunk runs it first.');
    } else if (!cfg.terms.some((t) => t.trim())) warnings.push(cfg.termMode === 'sid' ? 'No session IDs: the query will scan every event from the sources.' : 'No search terms: the query will scan every event from the sources.');
    [['Start time', cfg.startTime], ['End time', cfg.endTime]].forEach(([label, v]) => {
      if (String(v ?? '').trim() && parseTime(v) == null) warnings.push(`${label} "${v}" is not a time like 2026-11-18 15:28:25.554; it is ignored.`);
    });
    const range = timeRange(cfg);
    if (range && range.from != null && range.to != null && range.from >= range.to) warnings.push('Start time must be earlier than End time: nothing can match.');
    if (!layerNames.size) warnings.push('No layers defined: LayerName=case() is empty and Splunk will reject it.');
    cfg.layers.forEach((l) => {
      if (l.name.trim() && !l.match.trim()) warnings.push(`Layer "${l.name}" has no match condition.`);
      if (l.name.trim() && !Number.isFinite(Number(l.layer))) warnings.push(`Layer "${l.name}" needs a numeric layer number.`);
      if (l.name.trim() && l.subLayer != null && l.subLayer !== '' && !Number.isFinite(Number(l.subLayer))) warnings.push(`Layer "${l.name}" needs a numeric sub-layer number.`);
    });
    cfg.directions.forEach((d) => {
      if (d.layer.trim() && !layerNames.has(d.layer.trim())) warnings.push(`Direction rule refers to unknown layer "${d.layer}".`);
    });
    if (!cfg.directionFirst.trim() && !cfg.directions.some((d) => d.layer.trim() && d.pattern.trim())) warnings.push('No Direction Rule: Direction=case() is empty.');
    if (!String(cfg.dgeRex ?? '').trim()) warnings.push('DGEEndpoint rex is empty: the default is used.');
    else if (!cfg.dgeRex.includes('(?<DGEEndpoint>')) warnings.push('DGEEndpoint rex has no (?<DGEEndpoint>...) named group, so MS and Host have no DGEEndpoint.');
    if (!String(cfg.urlRex ?? '').trim()) warnings.push('URL rex is empty: the default is used.');
    else if (!cfg.urlRex.includes('(?<URL>')) warnings.push('URL rex has no (?<URL>...) named group, so MS has no URL.');
    if (/\bDirWord\b/.test(cfg.directionFirst) && !cfg.dirWordRex.includes('(?<DirWord>')) {
      warnings.push('The first direction rule uses DirWord, but the DirWord rex has no (?<DirWord>...) named group, '
        + 'so DirWord is always null and Direction is empty for those events. Did you mean (?i)\\b(?<DirWord>Request|Response)\\b ?');
    }
    // case() stops at the first true pair, so a Layer<=N first rule hides later rules for layers it covers.
    const firstLayer = cfg.directionFirst.match(/^\s*Layer\s*(<=|<|=)\s*(\d+)\s*,/);
    if (firstLayer) {
      const [, op, n] = firstLayer;
      const covered = (num) => (op === '<=' ? num <= n : op === '<' ? num < n : num === Number(n));
      const shadowed = [...new Set(cfg.directions
        .filter((d) => cfg.layers.some((l) => l.name.trim() === d.layer.trim() && covered(Number(l.layer))))
        .map((d) => d.layer.trim()))];
      if (shadowed.length) {
        warnings.push(`The first direction rule (Layer${op}${n}) also matches ${shadowed.join(', ')}, `
          + `so the ${shadowed.join(', ')} direction rules below it are never used.`);
      }
    }
    if (!cfg.sessionRules.some((r) => r.field.trim())) warnings.push('No Session Rule: sessionId is always NA.');
    const sidFields = new Set(cfg.sessionRules.map((r) => r.field.trim()).filter(Boolean));
    sessionOrders(cfg).forEach((o) => {
      if (!layerNames.has(o.layer)) warnings.push(`Session order refers to unknown layer "${o.layer}".`);
      o.fields.filter((f) => !sidFields.has(f)).forEach((f) => warnings.push(`Session order for ${o.layer} uses "${f}", which is not a Session Rule field.`));
    });
    if (!cfg.endpointRules.some((r) => r.field.trim())) warnings.push('No Endpoint Rule: the eComm and Enterprise API will be N/A.');
    cfg.endpointRules.forEach((r) => {
      if (!r.field.trim()) return;
      const layer = String(r.layer ?? '').trim();
      if (!layer) warnings.push(`Endpoint rule "${r.field}" has no layer: it is not used for Endpoint.`);
      else if (!layerNames.has(layer)) warnings.push(`Endpoint rule "${r.field}" refers to unknown layer "${layer}".`);
    });
    // Splunk rejects a rex with no named group ("does not extract anything"), which fails the whole search.
    generate(cfg).split('\n').filter((l) => /^\| rex /.test(l) && !l.includes('(?<')).forEach((l) => {
      warnings.push('Splunk will reject this rex because it has no (?<name>...) group: ' + l);
    });
    const fields = [...cfg.endpointRules, ...cfg.sessionRules, ...cfg.params].map((r) => r.field.trim()).filter(Boolean);
    const dup = fields.filter((f, i) => fields.indexOf(f) !== i);
    if (dup.length) warnings.push('Duplicate field name(s): ' + [...new Set(dup)].join(', '));
    cfg.endpointRules.concat(cfg.sessionRules, cfg.params).forEach((r) => {
      const f = r.field.trim();
      if (f && r.rex.trim() && !r.rex.includes(`(?<${f}>`)) warnings.push(`rex for "${f}" has no named group (?<${f}>...).`);
    });
    if (!cfg.columns.some((c) => c.trim())) warnings.push('No output columns selected.');
    return warnings;
  }

  // A source filter edited from oldFilter to newFilter: when exactly one quoted term changed
  // ("[SPLMessage]" -> "[MightyMesage]"), the same marker is renamed where the layer logic
  // uses it: layer conditions, session, endpoint and direction rules. * wildcards are left
  // out ("*WSAppLog*" is WSAppLog in match(_raw,"WSAppLog")); regex forms are matched escaped
  // (\[SPLMessage\]). Changes cfg; returns what changed, e.g. ['Layer eComm', 'Session rule sidEcomm'].
  function renameMarker(cfg, oldFilter, newFilter) {
    const terms = (f) => [...new Set([...String(f ?? '').matchAll(/"((?:\\.|[^"\\])*)"/g)].map((m) => m[1]))];
    const before = terms(oldFilter);
    const after = terms(newFilter);
    const removed = before.filter((t) => !after.includes(t));
    const added = after.filter((t) => !before.includes(t));
    if (removed.length !== 1 || added.length !== 1) return [];
    const core = (t) => t.replace(/^\*+|\*+$/g, '');
    const from = core(removed[0]);
    const to = core(added[0]);
    if (!from || !to || from === to) return [];
    const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const rename = (s) => s.split(esc(from)).join(esc(to)).split(from).join(to);
    const changed = [];
    const fix = (list, key, label) => list.forEach((item) => {
      if (typeof item[key] !== 'string') return;
      const next = rename(item[key]);
      if (next !== item[key]) { item[key] = next; changed.push(label(item)); }
    });
    fix(cfg.layers, 'match', (l) => `Layer ${l.name}`);
    fix(cfg.sessionRules, 'rex', (r) => `Session rule ${r.field}`);
    fix(cfg.endpointRules, 'rex', (r) => `Endpoint rule ${r.field}`);
    fix(cfg.directions, 'pattern', (d) => `Direction rule ${d.layer}`);
    return changed;
  }

  return { DEFAULT_CONFIG, clone, generate, generateLogs, generateSession, generateMining, generateCompareApi, generateLatestSessions, latestCount, LATEST_MAX, LATEST_PLACEHOLDER, SESSION_PLACEHOLDER, topLayer, apiLayer, builtinRex, validate, parseTerms, quoteTerm, renameMarker, parseTime, normaliseTime, timeRange, sessionOrders, sourceLayer, sourceTable, applySourcePaths };
});
