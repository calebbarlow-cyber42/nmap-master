/* grader.js — parse an nmap command line and compare it against a reference.
 *
 * Goals, in order:
 *   1. Never fail a command that would really do the job.
 *   2. When it is wrong, say exactly which option is missing, wrong or surplus.
 *
 * Option order is irrelevant. -sSU equals -sS -sU. -p- equals -p 1-65535.
 * -A equals -O -sV -sC --traceroute. -sC equals --script default. -g equals
 * --source-port. -sP equals -sn. 5m equals 300s equals 300000 (ms).
 */
(function (global) {
  'use strict';

  var N = global.NMAP;
  var MAP = N.MAP, ALIAS = N.ALIAS, EXPAND = N.EXPAND;
  var SUGAR = Object.keys(EXPAND);
  var FREE = N.FREE_EXTRA;

  var TIME_OPTS = ['--host-timeout', '--scan-delay', '--max-scan-delay',
    '--initial-rtt-timeout', '--min-rtt-timeout', '--max-rtt-timeout', '--stats-every'];
  var LIST_OPTS = ['-D', '--proxies', '--dns-servers', '--exclude'];

  /* ------------------------------------------------------------------ */
  /* tokenizing                                                         */
  /* ------------------------------------------------------------------ */
  function tokenize(s) {
    var out = [], cur = '', q = null, i, c;
    for (i = 0; i < s.length; i++) {
      c = s[i];
      if (q) { if (c === q) q = null; else cur += c; continue; }
      if (c === '"' || c === "'") { q = c; continue; }
      if (c === ' ' || c === '\t' || c === '\n' || c === '\r') {
        if (cur) { out.push(cur); cur = ''; }
        continue;
      }
      cur += c;
    }
    if (cur) out.push(cur);
    return out;
  }

  /* ------------------------------------------------------------------ */
  /* parsing                                                            */
  /* ------------------------------------------------------------------ */
  function parse(cmdStr) {
    var toks = tokenize(String(cmdStr || ''));
    var res = {
      prog: null, opts: {}, order: [], targets: [],
      unknown: [], raw: String(cmdStr || '').trim()
    };
    var i = 0;

    function set(flag, val) {
      flag = ALIAS[flag] || flag;
      if (flag === '--script' && res.opts[flag] != null && val != null) {
        val = res.opts[flag] + ',' + val;
      }
      if (res.order.indexOf(flag) < 0) res.order.push(flag);
      res.opts[flag] = (val === undefined ? null : val);
    }
    function nextVal(attached) {
      if (attached !== '' && attached != null) return attached;
      var v = toks[i + 1];
      /* Only refuse the next token if it looks like another option
       * (a dash followed by a letter). That lets "-p -1024" work. */
      if (v != null && !/^--?[A-Za-z]/.test(v)) { i++; return v; }
      return null;
    }

    for (; i < toks.length; i++) {
      var t = toks[i], m;

      if (/^(sudo|doas|runas)$/i.test(t)) continue;
      if (!res.prog && /^(nmap|nmap\.exe|ncrack|\.\/nmap)$/i.test(t)) { res.prog = 'nmap'; continue; }

      if (t.charAt(0) !== '-' || t === '-' || t === '--') { res.targets.push(t); continue; }

      /* ---- long options ---- */
      if (t.slice(0, 2) === '--') {
        var name = t, val = null, eq = t.indexOf('=');
        if (eq > 0) { name = t.slice(0, eq); val = t.slice(eq + 1); }
        var canon = ALIAS[name] || name;
        var meta = MAP[canon];
        if (!meta) { res.unknown.push(name); set(name, val); continue; }
        if (meta.arg === 'req' && val === null) val = nextVal(null);
        set(name, val);
        continue;
      }

      /* ---- short options ---- */
      if ((m = /^-T([0-5])$/.exec(t))) { set('-T', m[1]); continue; }
      if (t === '-T') { set('-T', nextVal(null)); continue; }
      if (/^-v+$/.test(t)) { set('-v', String(t.length - 1)); continue; }
      if (/^-d+$/.test(t)) { set('-d', String(t.length - 1)); continue; }
      if (/^-f+$/.test(t)) { set('-f', String(t.length - 1)); continue; }

      if ((m = /^-p(.*)$/.exec(t))) { set('-p', nextVal(m[1])); continue; }

      if ((m = /^-P([nSAUYOEPMR0N])(.*)$/.exec(t))) {
        set('-P' + m[1], m[2] === '' ? null : m[2]);
        continue;
      }

      if ((m = /^-o([NXGSA])(.*)$/.exec(t))) { set('-o' + m[1], nextVal(m[2])); continue; }

      if (t === '-sn' || t === '-sP') { set(t, null); continue; }
      if ((m = /^-sI(.*)$/.exec(t))) { set('-sI', nextVal(m[1])); continue; }
      if ((m = /^-s(.+)$/.exec(t))) {
        var letters = m[1], ok = true, k;
        for (k = 0; k < letters.length; k++) {
          if (N.S_CHARS.indexOf(letters.charAt(k)) < 0) { ok = false; break; }
        }
        if (ok) {
          for (k = 0; k < letters.length; k++) set('-s' + letters.charAt(k), null);
        } else { res.unknown.push(t); set(t, null); }
        continue;
      }

      if ((m = /^-i([LR])(.*)$/.exec(t))) { set('-i' + m[1], nextVal(m[2])); continue; }
      if ((m = /^-([DSebg])(.*)$/.exec(t))) { set('-' + m[1], nextVal(m[2])); continue; }

      if (MAP[ALIAS[t] || t]) { set(t, null); continue; }
      res.unknown.push(t);
      set(t, null);
    }
    return res;
  }

  /* ------------------------------------------------------------------ */
  /* value normalisation                                                */
  /* ------------------------------------------------------------------ */
  function toMs(v) {
    var m = /^([0-9]*\.?[0-9]+)\s*(ms|s|m|h)?$/i.exec(String(v).trim());
    if (!m) return null;
    var n = parseFloat(m[1]), u = (m[2] || 'ms').toLowerCase();
    if (u === 's') n *= 1000; else if (u === 'm') n *= 60000; else if (u === 'h') n *= 3600000;
    return String(Math.round(n));
  }

  function sortedList(v) {
    return v.split(',').map(function (s) { return s.trim(); })
      .filter(Boolean).sort().join(',');
  }

  function normVal(flag, val) {
    if (val == null) return null;
    var v = String(val).trim().replace(/^["']|["']$/g, '');
    var meta = MAP[flag] || {};

    if (flag === '-p' || flag === '--exclude-ports') {
      if (v === '-') return '1-65535';
      v = v.replace(/\s+/g, '');
      var parts = v.split(',').map(function (p) {
        if (/^-\d+$/.test(p)) return '1' + p;
        if (/^\d+-$/.test(p)) return p + '65535';
        return p;
      });
      return parts.join(',').toLowerCase().split(',').sort().join(',');
    }
    if (flag === '--script' || flag === '--script-help') {
      return sortedList(v.toLowerCase().replace(/\s+and\s+/g, ' and '));
    }
    if (flag === '--script-args') {
      return sortedList(v.toLowerCase().replace(/\s*=\s*/g, '='));
    }
    if (LIST_OPTS.indexOf(flag) >= 0) {
      return v.toLowerCase().split(',').map(function (s) { return s.trim(); })
        .filter(Boolean).join(',');
    }
    if (TIME_OPTS.indexOf(flag) >= 0) {
      var ms = toMs(v);
      return ms === null ? v.toLowerCase() : ms;
    }
    if (meta.loose) return '*';
    return v.toLowerCase();
  }

  /* ------------------------------------------------------------------ */
  /* normalising a whole command                                        */
  /* ------------------------------------------------------------------ */
  function normalize(cmdStr) {
    var p = parse(cmdStr);
    var opts = {}, order = [], prov = {};

    function add(flag, val, via) {
      flag = ALIAS[flag] || flag;
      var nv = normVal(flag, val);
      if (flag === '--script' && opts[flag] != null && nv != null) {
        nv = sortedList(opts[flag] + ',' + nv);
      }
      if (order.indexOf(flag) < 0) order.push(flag);
      /* a real, explicit value always beats one inherited from sugar */
      if (!(flag in opts) || opts[flag] == null || via == null) opts[flag] = nv;
      if (via && !prov[flag]) prov[flag] = via;
    }

    p.order.forEach(function (f) {
      add(f, p.opts[f], null);
      var ex = EXPAND[f];
      if (ex) ex.forEach(function (pair) { add(pair[0], pair[1], f); });
    });

    /* sugar options are only a shorthand for what they expand to */
    SUGAR.forEach(function (s) {
      if (s in opts) {
        delete opts[s];
        var ix = order.indexOf(s);
        if (ix >= 0) order.splice(ix, 1);
      }
    });

    return {
      opts: opts, order: order, prov: prov, raw: p.raw, prog: p.prog,
      unknown: p.unknown,
      targets: p.targets.map(function (t) { return t.toLowerCase(); }),
      typed: p.order.slice()
    };
  }

  /* ------------------------------------------------------------------ */
  /* comparing                                                          */
  /* ------------------------------------------------------------------ */
  function canon(f) { return ALIAS[f] || f; }
  function setEq(a, b) {
    if (a.length !== b.length) return false;
    var x = a.slice().sort(), y = b.slice().sort();
    for (var i = 0; i < x.length; i++) if (x[i] !== y[i]) return false;
    return true;
  }

  function valEq(flag, uv, rv) {
    if (rv == null) return true;                 /* reference did not pin a value */
    if (uv == null) return false;
    if (uv === rv) return true;
    if (flag === '-D') return setEq(uv.split(','), rv.split(','));
    return false;
  }

  var SOFT = ['-T', '-v', '-d', '-f'];

  function compareOne(u, r, q, refRaw, prefs) {
    var rows = [], missing = 0, hardWrong = 0, softWrong = 0, badExtra = 0, notes = [];
    var optional = (q.optional || []).map(canon);
    var forbidden = (q.forbidden || []).map(canon);
    var subs = [];

    /* expand sugar inside optional/forbidden so -sC in a list works too */
    optional.forEach(function (f) {
      if (EXPAND[f]) EXPAND[f].forEach(function (p) { optional.push(canon(p[0])); });
    });

    r.order.forEach(function (flag) {
      if (optional.indexOf(flag) >= 0) return;
      var rv = r.opts[flag];
      var meta = MAP[flag] || {};
      if (!(flag in u.opts)) {
        var sub = null;
        if (meta.fam) {
          for (var i = 0; i < u.order.length; i++) {
            var f2 = u.order[i];
            if (f2 !== flag && (MAP[f2] || {}).fam === meta.fam && !(f2 in r.opts)) { sub = f2; break; }
          }
        }
        if (sub) subs.push(sub);
        rows.push({ st: 'miss', flag: flag, refVal: rv, sub: sub, via: r.prov[flag] });
        missing++;
        return;
      }
      var uv = u.opts[flag];
      if (valEq(flag, uv, rv)) {
        rows.push({ st: 'ok', flag: flag, userVal: uv, via: r.prov[flag] });
      } else if (meta.arg === 'att' && rv == null) {
        rows.push({ st: 'ok', flag: flag, userVal: uv });
      } else {
        rows.push({ st: 'wrong', flag: flag, userVal: uv, refVal: rv });
        if (SOFT.indexOf(flag) >= 0) softWrong++; else hardWrong++;
      }
    });

    u.order.forEach(function (flag) {
      if (flag in r.opts) return;
      if (subs.indexOf(flag) >= 0) return;
      var uv = u.opts[flag];
      if (forbidden.indexOf(flag) >= 0) {
        rows.push({ st: 'extra', flag: flag, userVal: uv, bad: true });
        badExtra += 2;
      } else if (u.unknown.indexOf(flag) >= 0) {
        rows.push({ st: 'extra', flag: flag, userVal: uv, unknown: true });
        badExtra += 2;
      } else if (FREE.indexOf(flag) >= 0 || optional.indexOf(flag) >= 0) {
        rows.push({ st: 'bonus', flag: flag, userVal: uv });
      } else {
        rows.push({ st: 'extra', flag: flag, userVal: uv });
        badExtra++;
      }
    });

    /* targets */
    var targetBad = false;
    if (r.targets.length) {
      if (!u.targets.length) {
        targetBad = true;
        notes.push('No target in your command — the scan needs <code>' + esc(r.targets.join(' ')) + '</code>.');
      } else if (prefs && prefs.strictTarget && !setEq(u.targets, r.targets)) {
        targetBad = true;
        notes.push('Target mismatch: you scanned <code>' + esc(u.targets.join(' ')) +
          '</code>, the scenario is <code>' + esc(r.targets.join(' ')) + '</code>.');
      }
    }

    var progBad = false;
    if (prefs && prefs.requireNmap && u.prog !== 'nmap' && u.raw) {
      progBad = true;
      notes.push('Start the command with <code>nmap</code>.');
    }

    var verdict;
    if (!u.raw.trim()) verdict = 'wrong';
    else if (missing === 0 && hardWrong === 0 && !targetBad) {
      verdict = (badExtra === 0 && softWrong === 0 && !progBad) ? 'correct' : 'partial';
    } else verdict = 'wrong';

    return {
      verdict: verdict, rows: rows, notes: notes, refRaw: refRaw,
      missing: missing, hardWrong: hardWrong, softWrong: softWrong,
      badExtra: badExtra, targetBad: targetBad, user: u, ref: r
    };
  }

  function score(res) {
    var base = res.verdict === 'correct' ? 1000 : res.verdict === 'partial' ? 500 : 0;
    return base - res.missing * 20 - res.hardWrong * 10 - res.softWrong * 3 - res.badExtra * 2;
  }

  function esc(s) {
    return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  }

  /* ---- recall questions: the answer is a single option ---- */
  function gradeRecall(input, q) {
    var want = [q.answer].concat(q.accept || []);
    var got = String(input || '').trim().replace(/\s+/g, ' ');
    var hit = want.some(function (w) {
      var a = String(w).trim();
      if (got === a) return true;
      /* tolerate = instead of a space, and canonical aliasing */
      if (got.replace('=', ' ') === a.replace('=', ' ')) return true;
      var ga = canon(got.split(' ')[0]), aa = canon(a.split(' ')[0]);
      return ga === aa && got.split(' ').length === 1 && a.split(' ').length === 1;
    });
    /* "-PS80", "-T4", "-p-" and "--script=default" should all satisfy a
     * question whose answer is the bare option. */
    if (!hit && q.answer.indexOf(' ') < 0 && got) {
      var pp = parse(got);
      if (pp.order.length === 1 && pp.targets.length === 0 &&
        pp.order[0] === canon(q.answer)) hit = true;
    }
    var meta = MAP[canon(q.answer.split(' ')[0])] || {};
    return {
      verdict: hit ? 'correct' : 'wrong',
      rows: [hit
        ? { st: 'ok', flag: q.answer, userVal: null }
        : { st: 'miss', flag: q.answer, refVal: null, youSaid: got }],
      notes: [], refRaw: q.answer, missing: hit ? 0 : 1, hardWrong: 0,
      softWrong: 0, badExtra: 0, targetBad: false, recall: true, meta: meta
    };
  }

  /* ---- short answers: reading something out of scan output ---- */
  function normShort(s) {
    return String(s == null ? '' : s).trim().toLowerCase()
      .replace(/^[\s"'`]+|[\s"'`.!,]+$/g, '')
      .replace(/\s+/g, ' ')
      .replace(/\s*\|\s*/g, '|')
      .replace(/^(the|a|an|it is|its|it's|port|its the)\s+/, '');
  }

  function gradeShort(input, q) {
    var got = normShort(input);
    var want = [q.answer].concat(q.accept || []).map(normShort);
    var hit = got !== '' && want.indexOf(got) >= 0;
    /* a numeric answer should survive a wordier reply: "3 hosts" for "3" */
    if (!hit && got) {
      want.forEach(function (w) {
        if (hit || !/^\d+$/.test(w)) return;
        var m = got.match(/\d+/);
        if (m && m[0] === w) hit = true;
      });
    }
    if (!hit && q.pattern) hit = new RegExp(q.pattern, 'i').test(String(input || '').trim());
    return {
      verdict: hit ? 'correct' : 'wrong',
      rows: [hit
        ? { st: 'ok', flag: q.answer, short: true }
        : { st: 'miss', flag: q.answer, short: true, youSaid: String(input || '').trim() }],
      notes: [], refRaw: q.answer, missing: hit ? 0 : 1, hardWrong: 0,
      softWrong: 0, badExtra: 0, targetBad: false, short: true
    };
  }

  /* ---- public entry point ---- */
  function grade(input, q, prefs) {
    if (q.type === 'short') return gradeShort(input, q);
    if (q.type === 'recall') return gradeRecall(input, q);
    var u = normalize(input);
    var refs = [q.answer].concat(q.accept || []);
    var best = null;
    refs.forEach(function (rr) {
      var res = compareOne(u, normalize(rr), q, rr, prefs || {});
      if (!best || score(res) > score(best)) best = res;
    });
    return best;
  }

  /* ---- hints ---- */
  function hint(q) {
    if (q.hint) return q.hint;
    if (q.type === 'short') {
      return q.output
        ? 'The answer is a word, name or number you can lift straight out of the output above.'
        : 'Just the fact — a single word, name or number, no command.';
    }
    if (q.type === 'recall') {
      var m = MAP[canon(String(q.answer).split(' ')[0])];
      return m ? 'Look in the <b>' + esc(m.cat) + '</b> group of options.'
        : 'It is a long option (two dashes).';
    }
    var p = parse(q.answer);
    var cats = [];
    p.order.forEach(function (f) {
      var m = MAP[canon(f)];
      var c = m ? m.cat : 'Other';
      if (cats.indexOf(c) < 0) cats.push(c);
    });
    var n = p.order.length;
    return 'You need <b>' + n + ' option' + (n === 1 ? '' : 's') + '</b>, from: ' +
      cats.map(function (c) { return '<b>' + esc(c) + '</b>'; }).join(', ') + '.';
  }

  global.GRADER = {
    tokenize: tokenize, parse: parse, normalize: normalize,
    grade: grade, hint: hint, esc: esc, toMs: toMs
  };
})(typeof window !== 'undefined' ? window : globalThis);
