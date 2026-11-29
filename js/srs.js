/* srs.js — spaced repetition, progress storage and session queue building.
 *
 * Scheduling is a trimmed SM-2: each question carries an ease factor and an
 * interval in days. Get it right and the interval stretches; get it wrong and
 * it resets to "due now" and comes back later in the same session.
 *
 * What comes first is decided by the exam band js/exam.js stamps on every
 * question (q.exam: 0 asked or taught, 1 around the course, 2 beyond
 * PenTest+). Every queue built here teaches band 0 before 1 before 2.
 */
(function (global) {
  'use strict';

  var KEY = 'nmapmaster.v1';
  var DAY = 86400000;
  var QS = global.BANK.QUESTIONS;
  var TOPICS = global.BANK.TOPICS;

  /* a card whose interval has reached a week has been remembered across
   * several days: it has stuck */
  var STUCK_IV = 7;
  /* how much of a Learn set goes to exam material that has come due again,
   * while there is still new exam material to learn */
  var LEARN_REVIEW_SHARE = 0.2;

  function band(q) { return q.exam == null ? 2 : q.exam; }
  function isExam(q) { return band(q) <= 1; }

  var BY_ID = {};
  QS.forEach(function (q) { BY_ID[q.id] = q; });

  /* The user-facing "format" of a question. `type` is how it is graded;
   * anything carrying scan output is an output-reading question whichever
   * way its answer happens to be checked. */
  /* Grouped by what you type. A command question is a command question even
   * when it shows output first ("here is the scan, write the follow-up"). */
  function fmtOf(q) {
    if (q.type === 'command') return 'command';
    if (q.output) return 'output';
    /* a flag, or a short fact with nothing to read: ports, states, defaults */
    return 'recall';
  }

  /* A question lives in its home section and may also appear in others
   * (`also`), e.g. a core SYN-scan question also counts as a PenTest+ basic. */
  function inTopic(q, k) {
    return q.topic === k || (!!q.also && q.also.indexOf(k) >= 0);
  }

  var DEFAULT_PREFS = {
    _v: 4,
    topics: [], /* empty = all */
    /* typing whole commands is the point of the app; recall and output
     * reading are one click away on the Learn screen */
    types: ['command'],
    diffs: [1, 2, 3, 4],
    len: 15,
    strictTarget: true,
    requireNmap: true,
    learnTopic: 'exam', /* last section picked for Learn ('' = all) */
    learnCount: 10      /* last set size picked for Learn (number or 'all') */
  };

  var state = null;

  function fresh() {
    return { v: 1, cards: {}, log: [], streak: 0, lastDay: null, prefs: clone(DEFAULT_PREFS) };
  }
  function clone(o) { return JSON.parse(JSON.stringify(o)); }

  function load() {
    state = fresh();
    try {
      var raw = global.localStorage ? global.localStorage.getItem(KEY) : null;
      if (raw) {
        var p = JSON.parse(raw);
        if (p && typeof p === 'object') {
          state.cards = p.cards || {};
          state.log = p.log || [];
          state.streak = p.streak || 0;
          state.lastDay = p.lastDay || null;
          applyPrefs(p.prefs || {});
        }
      }
    } catch (e) { /* private mode, blocked storage — carry on in memory */ }
    return state;
  }

  /* copy saved prefs over the defaults, then bring old ones up to date */
  function applyPrefs(pr) {
    for (var k in DEFAULT_PREFS) {
      state.prefs[k] = (k in pr) ? clone(pr[k]) : clone(DEFAULT_PREFS[k]);
    }
    var v = pr._v || 1;
    /* v3: full commands became the default. Switch over once; after that
     * whatever the user picks is kept. */
    if (v < 3) state.prefs.types = ['command'];
    /* v4: "PenTest+ basics" (key basics) used to be the exam section. That
     * section is now "PenTest+ exam" (key exam), built from the evidence, and
     * basics holds only the port and fundamentals questions written for it.
     * Anything that pointed at the old section follows it to the new one. */
    if (v < 4) {
      if (state.prefs.learnTopic === 'basics') state.prefs.learnTopic = 'exam';
      var ix = state.prefs.topics.indexOf('basics');
      if (ix >= 0 && state.prefs.topics.indexOf('exam') < 0) state.prefs.topics[ix] = 'exam';
    }
    state.prefs._v = DEFAULT_PREFS._v;
  }

  function save() {
    try {
      if (state.log.length > 250) state.log = state.log.slice(-250);
      if (global.localStorage) global.localStorage.setItem(KEY, JSON.stringify(state));
    } catch (e) { /* ignore */ }
  }

  function today() {
    var d = new Date();
    return d.getFullYear() + '-' + (d.getMonth() + 1) + '-' + d.getDate();
  }

  function touchDay() {
    var t = today();
    if (state.lastDay === t) return;
    var y = new Date(Date.now() - DAY);
    var yk = y.getFullYear() + '-' + (y.getMonth() + 1) + '-' + y.getDate();
    state.streak = (state.lastDay === yk) ? state.streak + 1 : 1;
    state.lastDay = t;
  }

  function card(id) {
    if (!state.cards[id]) {
      state.cards[id] = { e: 2.5, r: 0, l: 0, iv: 0, due: 0, seen: 0, ok: 0, last: '' };
    }
    return state.cards[id];
  }
  function has(id) { return !!state.cards[id]; }

  function qualityOf(verdict, usedHint, revealed) {
    if (revealed) return 1;
    if (verdict === 'correct') return usedHint ? 4 : 5;
    if (verdict === 'partial') return 3;
    return 1;
  }

  /* record one answer; returns the updated card */
  function review(id, verdict, opts) {
    opts = opts || {};
    touchDay();
    var c = card(id);
    var q = qualityOf(verdict, opts.usedHint, opts.revealed);
    c.seen++;
    if (verdict === 'correct') c.ok++;
    if (q >= 3) {
      c.r++;
      var d = 0.1 - (5 - q) * (0.08 + (5 - q) * 0.02);
      c.e = Math.max(1.3, Math.min(2.8, c.e + d));
      c.iv = c.r === 1 ? 1 : (c.r === 2 ? 3 : Math.round(c.iv * c.e));
      if (c.iv > 180) c.iv = 180;
    } else {
      c.l++; c.r = 0; c.iv = 0;
      c.e = Math.max(1.3, c.e - 0.2);
    }
    c.due = Date.now() + c.iv * DAY;
    c.last = verdict;
    state.log.push({ id: id, v: verdict, t: Date.now(), cmd: (opts.cmd || '').slice(0, 160) });
    save();
    return c;
  }

  /* ---------------- selection ---------------- */
  function inPrefs(q) {
    var p = state.prefs;
    if (p.topics.length && !p.topics.some(function (k) { return inTopic(q, k); })) return false;
    if (p.types.length && p.types.indexOf(fmtOf(q)) < 0) return false;
    if (p.diffs.length && p.diffs.indexOf(q.diff) < 0) return false;
    return true;
  }

  function pool(topic) {
    return QS.filter(function (q) {
      if (topic) return inTopic(q, topic);
      return inPrefs(q);
    });
  }

  function shuffle(a) {
    a = a.slice();
    for (var i = a.length - 1; i > 0; i--) {
      var j = Math.floor(Math.random() * (i + 1));
      var t = a[i]; a[i] = a[j]; a[j] = t;
    }
    return a;
  }

  /* ---------------- Learn sets ----------------
   * Learn picks its own section, so it ignores the "topics in rotation"
   * setting, but it still honours the format and difficulty filters. */
  function learnPool(topic) {
    var p = state.prefs;
    return QS.filter(function (q) {
      if (topic && !inTopic(q, topic)) return false;
      if (p.types.length && p.types.indexOf(fmtOf(q)) < 0) return false;
      if (p.diffs.length && p.diffs.indexOf(q.diff) < 0) return false;
      return true;
    });
  }

  /* Exam material first, and inside a band the easier question first. The
   * sort is stable, so shuffle before calling this to keep ties random. */
  function examFirst(list) {
    return list.sort(function (a, b) { return band(a) - band(b) || a.diff - b.diff; });
  }
  /* for cards that exist: exam material first, then whichever is due soonest */
  function examThenDue(list) {
    return list.sort(function (a, b) {
      return (isExam(a) ? 0 : 1) - (isExam(b) ? 0 : 1) ||
        state.cards[a.id].due - state.cards[b.id].due;
    });
  }

  /* A section sorted into what Learn should do with each question.
   *   fresh  never answered             due    answered, and due again
   *   later  answered, not due yet      skip*  the set you just finished */
  function learnBuckets(topic, exclude) {
    var ex = exclude || [], now = Date.now();
    var b = { fresh: [], due: [], later: [], skipOpen: [], skipDone: [] };
    shuffle(learnPool(topic)).forEach(function (q) {
      var c = state.cards[q.id];
      var open = !c || !c.seen || c.due <= now;
      if (ex.indexOf(q.id) >= 0) (open ? b.skipOpen : b.skipDone).push(q);
      else if (!c || !c.seen) b.fresh.push(q);
      else if (c.due <= now) b.due.push(q);
      else b.later.push(q);
    });
    examFirst(b.fresh);
    examFirst(b.skipOpen);
    examThenDue(b.due);
    examThenDue(b.later);
    return b;
  }

  /* The next n questions to learn from a section. Not a random draw: a random
   * draw keeps handing back what you already know, and it took about 25 sets
   * of 10 to show all 66 commands of the old exam section once. In order:
   *
   *   1. exam material that has come due again, up to a share of the set
   *   2. questions you have not met: exam material first, easier first
   *   3. the rest of the exam material that is due
   *   4. everything else that is new, then everything else that is due
   *   5. anything from the set you just finished (`exclude`) that you did
   *      not get as far as learning
   *
   * That can come to fewer than n when a section is nearly finished: the set
   * is short rather than padded with questions you answered minutes ago. Only
   * when there is nothing new and nothing due does it fall back to what is
   * due soonest, so the button always gives you something.
   *
   * Ties are shuffled, so the same set does not come up every time. */
  function pickLearnSet(topic, n, exclude) {
    n = Math.max(0, n | 0);
    var b = learnBuckets(topic, exclude);
    var freshExam = b.fresh.filter(isExam);
    var freshRest = b.fresh.filter(function (q) { return !isExam(q); });
    var dueExam = b.due.filter(isExam);
    var dueRest = b.due.filter(function (q) { return !isExam(q); });
    var share = freshExam.length
      ? Math.min(dueExam.length, Math.round(n * LEARN_REVIEW_SHARE))
      : dueExam.length;
    var set = dueExam.slice(0, share)
      .concat(freshExam, dueExam.slice(share), freshRest, dueRest, b.skipOpen);
    if (!set.length) set = b.later.concat(b.skipDone);
    return set.slice(0, n);
  }

  /* What the next Learn set from a section will be made of.
   *   size    how many questions you will get (can be under n near the end)
   *   fresh   never answered          review  due again
   *   again   neither: nothing new or due was left, so these are a re-run
   *   left    questions in the section you have still not met */
  function learnPreview(topic, n, exclude) {
    var now = Date.now();
    var set = pickLearnSet(topic, n, exclude);
    var out = { size: set.length, fresh: 0, review: 0, again: 0, beyond: 0, left: 0, leftExam: 0 };
    set.forEach(function (q) {
      var c = state.cards[q.id];
      if (!c || !c.seen) out.fresh++;
      else if (c.due <= now) out.review++;
      else out.again++;
      if (!isExam(q)) out.beyond++;
    });
    learnPool(topic).forEach(function (q) {
      var c = state.cards[q.id];
      if (c && c.seen) return;
      out.left++;
      if (isExam(q)) out.leftExam++;
    });
    return out;
  }

  function dueCount() {
    var now = Date.now(), n = 0;
    QS.forEach(function (q) {
      if (inPrefs(q) && has(q.id) && state.cards[q.id].due <= now) n++;
    });
    return n;
  }

  function mastery(id) {
    var c = state.cards[id];
    if (!c || c.r === 0) return 0;
    return Math.min(1, c.r / 5);
  }

  function topicStats() {
    var out = {};
    TOPICS.forEach(function (t) {
      out[t.k] = { k: t.k, n: t.n, total: 0, seen: 0, ok: 0, due: 0, mast: 0 };
    });
    var now = Date.now();
    QS.forEach(function (q) {
      /* counted in its home section and in every section it is also part of */
      [q.topic].concat(q.also || []).forEach(function (k) {
        var s = out[k];
        if (!s) return;
        s.total++;
        s.mast += mastery(q.id);
        var c = state.cards[q.id];
        if (c) {
          s.seen += c.seen; s.ok += c.ok;
          if (c.due <= now) s.due++;
        }
      });
    });
    TOPICS.forEach(function (t) {
      var s = out[t.k];
      s.mast = s.total ? s.mast / s.total : 0;
      s.acc = s.seen ? s.ok / s.seen : null;
    });
    return out;
  }

  /* mode: 'due' | 'weak' | 'new' | 'blitz' | topic key */
  function buildQueue(mode) {
    var len = Math.max(1, state.prefs.len | 0);
    var now = Date.now();
    var set, i;

    if (mode && mode.indexOf('topic:') === 0) {
      var tk = mode.slice(6);
      set = pool(tk);
      /* within a topic: overdue first, then unseen, then lowest mastery;
       * exam material ahead of the rest at each step */
      set.sort(function (a, b) {
        var ca = state.cards[a.id], cb = state.cards[b.id];
        var da = ca ? (ca.due <= now ? 0 : 2) : 1;
        var db = cb ? (cb.due <= now ? 0 : 2) : 1;
        if (da !== db) return da - db;
        if (band(a) !== band(b)) return band(a) - band(b);
        return mastery(a.id) - mastery(b.id);
      });
      return set.slice(0, len);
    }

    /* ten at random, from the exam material for as long as there is enough */
    if (mode === 'blitz') {
      var all = shuffle(pool());
      return all.filter(isExam)
        .concat(all.filter(function (q) { return !isExam(q); }))
        .slice(0, Math.min(10, len));
    }

    var p = pool();
    var due = [], nw = [], rest = [];
    p.forEach(function (q) {
      var c = state.cards[q.id];
      if (!c) nw.push(q);
      else if (c.due <= now) due.push(q);
      else rest.push(q);
    });
    /* exam material first; inside that, most overdue first */
    examThenDue(due);
    examThenDue(rest);
    nw = examFirst(shuffle(nw));

    if (mode === 'new') return nw.slice(0, len);

    if (mode === 'weak') {
      var ts = topicStats();
      var scored = p.map(function (q) {
        var c = state.cards[q.id];
        var acc = c && c.seen ? c.ok / c.seen : (ts[q.topic].acc == null ? 0.5 : ts[q.topic].acc);
        var pen = c ? c.l * 0.15 : 0;
        return { q: q, s: acc - pen + (c ? mastery(q.id) * 0.3 : 0.25) };
      });
      /* a weak spot in the exam material matters before one outside it */
      scored.sort(function (a, b) {
        return (isExam(a.q) ? 0 : 1) - (isExam(b.q) ? 0 : 1) || a.s - b.s;
      });
      return scored.slice(0, len).map(function (x) { return x.q; });
    }

    /* default 'due': reviews first, topped up with new material */
    set = due.slice(0, len);
    for (i = 0; set.length < len && i < nw.length; i++) set.push(nw[i]);
    for (i = 0; set.length < len && i < rest.length; i++) set.push(rest[i]);
    return set;
  }

  /* ---------------- exam readiness ----------------
   * Counts the exam material (bands 0 and 1) at the difficulty levels switched
   * on. `total`, `learned`, `stuck` and `due` cover the question types you
   * have switched on, because those are the questions your sets are made of;
   * `fmt` shows every type, so material you have switched off stays visible.
   *
   *   learned  answered fully right at least once
   *   stuck    interval of a week or more: remembered across several days
   */
  function examStatus() {
    var p = state.prefs, now = Date.now();
    function row(on) { return { total: 0, learned: 0, on: on }; }
    var out = {
      total: 0, learned: 0, stuck: 0, due: 0,
      core: { total: 0, learned: 0 },
      fmt: {
        command: row(p.types.indexOf('command') >= 0),
        recall: row(p.types.indexOf('recall') >= 0),
        output: row(p.types.indexOf('output') >= 0)
      },
      bank: { exam: 0, all: QS.length }
    };
    QS.forEach(function (q) {
      if (!isExam(q)) return;
      out.bank.exam++;
      if (p.diffs.length && p.diffs.indexOf(q.diff) < 0) return;
      var c = state.cards[q.id];
      var learned = !!(c && c.ok > 0);
      var f = out.fmt[fmtOf(q)];
      f.total++;
      if (learned) f.learned++;
      if (!f.on) return;
      out.total++;
      if (learned) out.learned++;
      if (band(q) === 0) { out.core.total++; if (learned) out.core.learned++; }
      if (c && c.iv >= STUCK_IV) out.stuck++;
      if (c && c.seen && c.due <= now) out.due++;
    });
    out.left = out.total - out.learned;
    out.hidden = 0;
    ['command', 'recall', 'output'].forEach(function (k) {
      if (!out.fmt[k].on) out.hidden += out.fmt[k].total;
    });
    return out;
  }

  function overall() {
    var p = pool();
    var m = 0, seen = 0, ok = 0, started = 0;
    p.forEach(function (q) {
      m += mastery(q.id);
      var c = state.cards[q.id];
      if (c) { seen += c.seen; ok += c.ok; started++; }
    });
    return {
      total: p.length, started: started, answered: seen, correct: ok,
      acc: seen ? ok / seen : null,
      mastery: p.length ? m / p.length : 0,
      due: dueCount(), streak: state.streak
    };
  }

  function buckets() {
    var b = { New: 0, Learning: 0, Young: 0, Mature: 0 };
    pool().forEach(function (q) {
      var c = state.cards[q.id];
      if (!c || c.seen === 0) b.New++;
      else if (c.iv < 3) b.Learning++;
      else if (c.iv < 21) b.Young++;
      else b.Mature++;
    });
    return b;
  }

  function weakest(n) {
    var out = [];
    pool().forEach(function (q) {
      var c = state.cards[q.id];
      if (c && c.seen >= 1 && c.ok < c.seen) {
        out.push({ q: q, c: c, rate: c.ok / c.seen });
      }
    });
    out.sort(function (a, b) {
      if (a.rate !== b.rate) return a.rate - b.rate;
      return b.c.l - a.c.l;
    });
    return out.slice(0, n || 8);
  }

  function reset() {
    var prefs = state.prefs;
    state = fresh();
    state.prefs = prefs;
    save();
  }

  global.SRS = {
    load: load, save: save, reset: reset,
    get state() { return state; },
    get prefs() { return state.prefs; },
    byId: BY_ID, questions: QS, topics: TOPICS, fmtOf: fmtOf, inTopic: inTopic,
    card: card, has: has, review: review, mastery: mastery,
    buildQueue: buildQueue, topicStats: topicStats, overall: overall,
    buckets: buckets, weakest: weakest, dueCount: dueCount, pool: pool,
    learnPool: learnPool, pickLearnSet: pickLearnSet, learnPreview: learnPreview, shuffle: shuffle,
    band: band, isExam: isExam, examStatus: examStatus,
    STUCK_IV: STUCK_IV, LEARN_REVIEW_SHARE: LEARN_REVIEW_SHARE,
    exportJson: function () { return JSON.stringify(state, null, 2); },
    importJson: function (txt) {
      var p = JSON.parse(txt);
      if (!p || typeof p !== 'object' || !p.cards) throw new Error('not a progress export');
      state.cards = p.cards;
      state.log = p.log || [];
      state.streak = p.streak || 0;
      state.lastDay = p.lastDay || null;
      if (p.prefs) applyPrefs(p.prefs);
      save();
    }
  };
})(typeof window !== 'undefined' ? window : globalThis);
