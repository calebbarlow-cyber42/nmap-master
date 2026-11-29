/* app.js — views, the review and learn loops, and all rendering.
 *
 * Two kinds of session share the drill screen:
 *   review  a fixed queue (spaced-repetition due cards, weak spots, blitz);
 *           a miss comes back once at the end.
 *   learn   a set of N random questions from one section, worked in rounds
 *           until every question has been answered correctly once.
 */
(function (global) {
  'use strict';

  var NMAP = global.NMAP, G = global.GRADER, S = global.SRS, BANK = global.BANK, EXAM = global.EXAM;
  var esc = G.esc;

  /* How hard a command is to get right. Level 4 used to be labelled "exam",
   * which read as "on the exam"; whether PenTest+ asks for something is the
   * exam band, shown on its own chip. */
  var DIFF = { 1: 'easy', 2: 'medium', 3: 'hard', 4: 'expert' };
  var FMT_NAME = { command: 'Type the command', recall: 'Recall', output: 'Read the output' };
  var TOPIC_NAME = {};
  BANK.TOPICS.forEach(function (t) { TOPIC_NAME[t.k] = t.n; });
  var VIEWS = ['home', 'learn', 'drill', 'stats', 'sheet', 'settings'];
  var COUNT_PRESETS = [5, 10, 20, 'all'];
  var LEARN_FORMATS = [
    { k: 'command', n: 'Type the command' },
    { k: 'recall', n: 'Recall: flags, ports, facts' },
    { k: 'output', n: 'Read the output' }
  ];

  /* After a card appears, ignore Enter for this long, so a held or doubled
   * key cannot blow past the feedback, a round summary or a fresh question. */
  var KEY_GUARD_MS = 450;

  function $(id) { return document.getElementById(id); }
  function pct(x) { return x == null ? '—' : Math.round(x * 100) + '%'; }
  function hide(id) { $(id).classList.add('hidden'); }
  function unhide(id) { $(id).classList.remove('hidden'); }
  function isShown(id) { return !$(id).classList.contains('hidden'); }
  function plain(html) { return String(html).replace(/<[^>]+>/g, ''); }
  function clip(s, n) { return s.length > n ? s.slice(0, n - 1) + '…' : s; }

  var sess = null;      /* current session */
  var cur = null;       /* current question */
  var curRes = null;    /* current grading result */
  var usedHint = false;
  var revealed = false;
  var snapshot = null;  /* card state before the last review, for the override button */
  var guardAt = 0;      /* when the last card appeared, for KEY_GUARD_MS */
  var learnSel = { topic: '', count: 10 };

  /* ------------------------------------------------------------------ */
  /* chrome                                                             */
  /* ------------------------------------------------------------------ */
  var toastTimer = null;
  function toast(msg) {
    var t = $('toast');
    t.textContent = msg;
    t.classList.remove('hidden');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { t.classList.add('hidden'); }, 2200);
  }

  function show(view) {
    if (view === 'drill' && !sess) view = 'home';
    VIEWS.forEach(function (v) {
      $('view-' + v).classList.toggle('active', v === view);
    });
    Array.prototype.forEach.call($('nav').children, function (b) {
      b.classList.toggle('active', b.dataset.view === view);
    });
    if (view === 'home') renderHome();
    if (view === 'learn') renderLearn();
    if (view === 'stats') renderStats();
    if (view === 'sheet') renderSheet();
    if (view === 'settings') renderSettings();
  }

  function renderBadges() {
    var o = S.overall();
    $('dueBadge').textContent = 'due ' + o.due;
    $('masteryBadge').textContent = pct(o.mastery) + ' mastered';
  }

  function statTiles(items) {
    return items.map(function (s) {
      return '<div class="stat ' + (s.c || '') + '"><div class="n">' + s.n +
        '</div><div class="l">' + esc(s.l) + '</div></div>';
    }).join('');
  }

  /* ------------------------------------------------------------------ */
  /* home                                                               */
  /* ------------------------------------------------------------------ */
  function renderHome() {
    var o = S.overall();
    $('homeStats').innerHTML = statTiles([
      { n: o.due, l: 'due now', c: o.due ? 'warn' : '' },
      { n: pct(o.mastery), l: 'mastery', c: 'good' },
      { n: o.acc == null ? '—' : pct(o.acc), l: 'accuracy', c: 'info' },
      { n: o.answered, l: 'answered' },
      { n: o.total - o.started, l: 'unseen' },
      { n: o.streak, l: 'day streak' }
    ]);

    var ts = S.topicStats();
    $('topicGrid').innerHTML = BANK.TOPICS.map(function (t) {
      var s = ts[t.k];
      return '<div class="topiccard" data-topic="' + t.k + '">' +
        '<div class="tname"><span>' + esc(t.n) + '</span>' +
        '<span class="dim">' + s.total + '</span></div>' +
        '<div class="tmeta">' + pct(s.mast) + ' mastered' +
        (s.acc == null ? '' : ' · ' + pct(s.acc) + ' acc') +
        (s.due ? ' · ' + s.due + ' due' : '') + '</div>' +
        '<div class="bar"><i style="width:' + Math.round(s.mast * 100) + '%"></i></div></div>';
    }).join('');

    Array.prototype.forEach.call($('topicGrid').children, function (el) {
      el.onclick = function () { openLearn(el.dataset.topic); };
    });
    renderExam('examPanel');
    renderBadges();
  }

  /* ------------------------------------------------------------------ */
  /* exam readiness                                                     */
  /* ------------------------------------------------------------------ */
  function plural(n, word) { return n + ' ' + word + (n === 1 ? '' : 's'); }

  /* How far through the PenTest+ material you are, in the question types you
   * have switched on, and what your settings leave out. */
  function renderExam(id) {
    var st = S.examStatus();
    var size = typeof S.prefs.learnCount === 'number' ? S.prefs.learnCount : 0;
    var html = '<div class="exam-top"><span class="exam-h">PenTest+ exam material</span>' +
      '<span class="exam-what">' + (st.total
        ? '<b>' + st.learned + '</b> of ' + st.total + ' answered right · <b>' + st.stuck + '</b> have stuck'
        : 'nothing matches your settings') + '</span></div>';

    html += '<div class="exam-bar"><i class="stuck" style="width:' +
      (st.total ? (st.stuck / st.total) * 100 : 0).toFixed(1) + '%"></i><i class="learned" style="width:' +
      (st.total ? (Math.max(0, st.learned - st.stuck) / st.total) * 100 : 0).toFixed(1) + '%"></i></div>';

    var line;
    if (!st.total) {
      line = 'No exam material matches your question types and difficulty. Widen them in Settings.';
    } else if (st.left) {
      line = '<b>' + st.left + '</b> still to learn';
      if (size) {
        /* a share of each set goes to reviews once there is something to review */
        var perSet = Math.max(1, size - Math.round(size * S.LEARN_REVIEW_SHARE));
        line += ', about <b>' + plural(Math.ceil(st.left / perSet), 'set') + '</b> of ' + size;
      }
      line += '. ' + (st.core.learned < st.core.total
        ? 'The core comes first: ' + st.core.learned + ' of ' + st.core.total + ' done.'
        : 'The core is done. What is left is the extra material around the course.');
    } else {
      var loose = st.total - st.stuck;
      line = 'Every one answered right at least once. ' + (loose
        ? '<b>' + loose + '</b> still need to stick: keep up with Review due.'
        : 'All of it has stuck.');
    }
    if (st.due) line += ' <span class="exam-due">' + st.due + ' due for review now.</span>';
    html += '<div class="exam-line">' + line + '</div>';

    html += '<div class="exam-fmts">' + ['command', 'recall', 'output'].map(function (k) {
      var f = st.fmt[k];
      return '<span class="exam-fmt' + (f.on ? '' : ' off') + '">' + FMT_NAME[k] +
        ' <b>' + f.learned + '</b>/' + f.total + (f.on ? '' : ' · off') + '</span>';
    }).join('') + '</div>';

    /* what the current question types leave out, and one click to bring it in */
    var off = ['output', 'recall'].filter(function (k) { return !st.fmt[k].on && st.fmt[k].total; });
    if (off.length) {
      var note = 'Switched off: ' + off.map(function (k) {
        return FMT_NAME[k] + ' (' + plural(st.fmt[k].total, 'exam question') + ')';
      }).join(', ') + '. ';
      if (off.indexOf('output') >= 0) {
        note += 'Your practice exam put Nmap output on screen and asked which script produced it. ' +
          'Typing commands does not practise that.';
      } else {
        note += 'Typing commands covers most of the switches. Ports, port states and other facts are only in Recall.';
      }
      html += '<div class="exam-note">' + note + '<span class="exam-btns">' + off.map(function (k) {
        return '<button class="btn tiny" data-fmt="' + k + '">Turn on ' + FMT_NAME[k] + '</button>';
      }).join('') + '</span></div>';
    }

    var el = $(id);
    el.innerHTML = html;
    Array.prototype.forEach.call(el.querySelectorAll('button[data-fmt]'), function (b) {
      b.onclick = function () {
        if (S.prefs.types.indexOf(b.dataset.fmt) < 0) S.prefs.types.push(b.dataset.fmt);
        S.save();
        toast(FMT_NAME[b.dataset.fmt] + ' is on. Change it any time on the Learn screen.');
        if (id === 'statsExam') renderStats(); else renderHome();
      };
    });
  }

  /* ------------------------------------------------------------------ */
  /* learn setup                                                        */
  /* ------------------------------------------------------------------ */
  function openLearn(topic) {
    learnSel.topic = (topic != null) ? topic : (S.prefs.learnTopic || '');
    learnSel.count = S.prefs.learnCount || 10;
    show('learn');
  }

  function learnAvail(topic) { return S.learnPool(topic).length; }

  function learnSize() {
    var avail = learnAvail(learnSel.topic);
    if (learnSel.count === 'all') return avail;
    return Math.max(0, Math.min(learnSel.count | 0, avail));
  }

  function renderLearn() {
    if (learnSel.topic && !learnAvail(learnSel.topic)) learnSel.topic = '';

    var picks = [{ k: '', n: 'All sections', c: learnAvail('') }].concat(
      BANK.TOPICS.map(function (t) { return { k: t.k, n: t.n, c: learnAvail(t.k) }; }));
    $('learnTopics').innerHTML = picks.map(function (p) {
      return '<button class="pick' + (p.k === learnSel.topic ? ' active' : '') +
        '" data-topic="' + p.k + '"' + (p.c ? '' : ' disabled') + '>' + esc(p.n) +
        ' <span class="cnt">' + p.c + '</span></button>';
    }).join('');
    Array.prototype.forEach.call($('learnTopics').children, function (b) {
      b.onclick = function () { learnSel.topic = b.dataset.topic; renderLearn(); };
    });

    /* Question types: the same setting as in Settings, surfaced here so a
     * commands-only set is one click away. Counts are for the chosen section. */
    var types = S.prefs.types;
    $('learnFormats').innerHTML = LEARN_FORMATS.map(function (f) {
      var n = BANK.QUESTIONS.filter(function (q) {
        return (!learnSel.topic || S.inTopic(q, learnSel.topic)) &&
          S.prefs.diffs.indexOf(q.diff) >= 0 && S.fmtOf(q) === f.k;
      }).length;
      return '<button class="pick' + (types.indexOf(f.k) >= 0 ? ' active' : '') +
        '" data-fmt="' + f.k + '">' + esc(f.n) + ' <span class="cnt">' + n + '</span></button>';
    }).join('');
    Array.prototype.forEach.call($('learnFormats').children, function (b) {
      b.onclick = function () {
        var k = b.dataset.fmt, ix = types.indexOf(k);
        if (ix >= 0) {
          if (types.length === 1) { toast('Keep at least one question type.'); return; }
          types.splice(ix, 1);
        } else types.push(k);
        S.save();
        renderBadges();
        renderLearn();
      };
    });

    var custom = COUNT_PRESETS.indexOf(learnSel.count) < 0;
    $('learnCounts').innerHTML = COUNT_PRESETS.map(function (c) {
      return '<button class="pick" data-count="' + c + '">' + (c === 'all' ? 'All' : c) + '</button>';
    }).join('') +
      '<label class="custom">or <input type="number" min="1" max="300" id="learnCustom" ' +
      'class="num" placeholder="custom"' + (custom ? ' value="' + learnSel.count + '"' : '') + '></label>';

    Array.prototype.forEach.call($('learnCounts').querySelectorAll('button'), function (b) {
      b.onclick = function () {
        var c = b.dataset.count;
        learnSel.count = c === 'all' ? 'all' : parseInt(c, 10);
        $('learnCustom').value = '';
        updateLearnMeta();
      };
    });
    var inp = $('learnCustom');
    inp.addEventListener('input', function () {
      var v = parseInt(inp.value, 10);
      if (v > 0) { learnSel.count = v; updateLearnMeta(); }
    });
    inp.addEventListener('keydown', function (e) {
      if (e.key === 'Enter') { e.preventDefault(); goLearn(); }
    });
    updateLearnMeta();
  }

  function updateLearnMeta() {
    Array.prototype.forEach.call($('learnCounts').querySelectorAll('button'), function (b) {
      var c = b.dataset.count === 'all' ? 'all' : parseInt(b.dataset.count, 10);
      b.classList.toggle('active', c === learnSel.count);
    });
    $('learnCustom').classList.toggle('active', COUNT_PRESETS.indexOf(learnSel.count) < 0);

    var avail = learnAvail(learnSel.topic);
    var n = learnSize();
    var name = learnSel.topic ? TOPIC_NAME[learnSel.topic] : 'all sections';
    var pv = S.learnPreview(learnSel.topic, n);
    var msg;
    if (!pv.size) {
      msg = 'Nothing in <b>' + esc(name) + '</b> matches your question types and difficulty.';
    } else {
      var parts = [];
      if (pv.fresh) parts.push(pv.fresh + ' new');
      if (pv.review) parts.push(pv.review + ' due for review');
      if (pv.again) parts.push(pv.again + ' you have already learned');
      msg = '<b>' + plural(pv.size, 'question') + '</b> from <b>' + esc(name) + '</b>: ' + parts.join(', ') + '.';
      if (pv.again === pv.size) {
        msg += ' Nothing new or due is left here, so these are the ones due back soonest.';
      } else if (pv.size < n) {
        msg += ' That is everything new or due here, so the set is short.';
      } else if (learnSel.count !== 'all' && learnSel.count > avail) {
        msg += ' Only ' + avail + ' match here.';
      } else if (pv.left > pv.fresh) {
        msg += ' ' + (pv.left - pv.fresh) + ' more new after this set.';
      }
      if (pv.beyond) {
        msg += ' ' + (pv.beyond === pv.size ? 'All' : pv.beyond) + ' of these go beyond PenTest+' +
          (pv.leftExam ? '.' : ': the exam material in this section is done.');
      }
    }
    msg += ' <span class="dim">Difficulty follows your</span> ' +
      '<button class="linkbtn" id="learnToSettings">settings</button><span class="dim">.</span>';
    $('learnAvail').innerHTML = msg;
    $('learnToSettings').onclick = function () { show('settings'); };
  }

  function goLearn() {
    var n = learnSize();
    if (!n) { toast('Nothing matches — widen formats or difficulty in Settings.'); return; }
    S.prefs.learnTopic = learnSel.topic;
    S.prefs.learnCount = learnSel.count;
    S.save();
    startLearn(learnSel.topic, n);
  }

  /* ------------------------------------------------------------------ */
  /* starting sessions                                                  */
  /* ------------------------------------------------------------------ */
  function start(mode) {
    var queue = S.buildQueue(mode);
    if (!queue.length) {
      toast('Nothing matches those settings — widen the filters.');
      show('settings');
      return;
    }
    sess = { kind: 'review', queue: queue, i: 0, results: [], requeued: {}, mode: mode };
    show('drill');
    nextQuestion();
  }

  /* opts.items: drill exactly these (Repeat this set)
   * opts.exclude: prefer questions outside these ids (Learn N more) */
  function startLearn(topic, count, opts) {
    opts = opts || {};
    var items = opts.items ? opts.items.slice() : S.pickLearnSet(topic, count, opts.exclude);
    if (!items.length) { toast('Nothing to learn there with your current settings.'); return; }
    sess = {
      /* count is the size that was asked for: a set can come back shorter
       * when a section is nearly finished, and "Learn N more" should still
       * ask for the full size */
      kind: 'learn', topic: topic, count: Math.max(count | 0, items.length), items: items,
      learned: {}, attempts: {}, round: 1, roundLearned: [],
      queue: S.shuffle(items), i: 0, results: []
    };
    show('drill');
    nextQuestion();
  }

  function again() {
    if (!sess) return show('home');
    if (sess.kind === 'learn') {
      startLearn(sess.topic, sess.count, { exclude: sess.items.map(function (q) { return q.id; }) });
    } else start(sess.mode);
  }

  function learnedCount() {
    return sess.items.filter(function (q) { return sess.learned[q.id]; }).length;
  }

  /* ------------------------------------------------------------------ */
  /* the question loop                                                  */
  /* ------------------------------------------------------------------ */
  function nextQuestion() {
    if (sess.i >= sess.queue.length) return sess.kind === 'learn' ? endRound() : finish();
    cur = sess.queue[sess.i];
    curRes = null; usedHint = false; revealed = false; snapshot = null;

    unhide('qCard');
    hide('fbCard'); hide('doneCard'); hide('roundCard'); hide('hintBox');

    if (cur.output) {
      $('qOutput').textContent = cur.output;
      unhide('outCard');
    } else hide('outCard');

    var c = S.state.cards[cur.id];
    var isNew = !c || c.seen === 0;
    var fmtChip = cur.output ? 'read the output'
      : cur.type === 'recall' ? 'flag recall'
        : cur.type === 'short' ? 'quick recall' : 'type the command';
    var tries = sess.kind === 'learn' ? (sess.attempts[cur.id] || 0) : 0;
    var bandInfo = EXAM.BANDS[cur.exam];
    $('qChips').innerHTML =
      '<span class="chip b' + cur.exam + '" title="' + esc(bandInfo.what) + '">' + esc(bandInfo.chip) + '</span>' +
      '<span class="chip t">' + esc(TOPIC_NAME[cur.topic] || cur.topic) + '</span>' +
      '<span class="chip d' + cur.diff + '">' + DIFF[cur.diff] + '</span>' +
      '<span class="chip">' + fmtChip + '</span>' +
      (tries ? '<span class="chip d3">attempt ' + (tries + 1) + '</span>' : '') +
      (isNew ? '<span class="chip new">new</span>'
        : '<span class="chip">seen ' + c.seen + ' · ' + (c.iv ? c.iv + 'd' : 'relearn') + '</span>');

    var tail = cur.type === 'recall' ? ' <span class="dim">(just the flag)</span>'
      : cur.type === 'short' ? ' <span class="dim">(a word, name or number)</span>' : '';
    $('qPrompt').innerHTML = cur.prompt + tail;

    var inp = $('answerInput');
    inp.value = '';
    inp.placeholder = cur.type === 'recall' ? '-sS'
      : cur.type === 'short' ? 'your answer...' : 'nmap ...';
    $('ps1').textContent = cur.type === 'recall' ? 'flag'
      : cur.type === 'short' ? '>' : '$';

    updateProgress();
    guardAt = Date.now();
    inp.focus();
  }

  function updateProgress() {
    if (sess.kind === 'learn') {
      var total = sess.items.length, done = learnedCount();
      $('sessFill').style.width = Math.round((done / total) * 100) + '%';
      $('sessCount').textContent = done + ' / ' + total + ' learned';
      $('sessScore').textContent = sess.i >= sess.queue.length
        ? 'round ' + sess.round + ' done'
        : 'round ' + sess.round + ' · question ' + (sess.i + 1) + ' of ' + sess.queue.length;
      renderPips();
      return;
    }
    hide('pips');
    var n = sess.queue.length;
    $('sessFill').style.width = Math.round((sess.i / n) * 100) + '%';
    $('sessCount').textContent = (sess.i + (curRes ? 1 : 0)) + ' / ' + n;
    var ok = sess.results.filter(function (r) { return r.verdict === 'correct'; }).length;
    $('sessScore').textContent = ok + ' correct';
  }

  /* one pip per question in the set: green once learned, amber once tried */
  function renderPips() {
    var el = $('pips');
    var inQuestion = cur && (isShown('qCard') || isShown('fbCard'));
    el.innerHTML = sess.items.map(function (q) {
      var cls = 'pip';
      if (sess.learned[q.id]) cls += ' done';
      else if (sess.attempts[q.id]) cls += ' tried';
      if (inQuestion && q.id === cur.id) cls += ' cur';
      return '<span class="' + cls + '"></span>';
    }).join('');
    unhide('pips');
  }

  /* Enter in the answer box: grade it, or give up if it is completely empty */
  function enterOnQuestion(e) {
    if (curRes) return;
    var val = $('answerInput').value;
    if (val === '') {
      /* a held Enter from the previous card must not give this one up */
      if ((e && e.repeat) || Date.now() - guardAt < KEY_GUARD_MS) return;
      reveal();
      return;
    }
    check();
  }

  function check() {
    if (curRes) return;
    var val = $('answerInput').value;
    if (!val.trim()) {
      toast(val ? 'Only spaces there — clear the box and press Enter to give up.'
        : 'Type an answer — or press Enter on an empty box to give up.');
      return;
    }
    submit(val, false);
  }

  function reveal() {
    if (curRes) return;
    revealed = true;
    submit($('answerInput').value, true);
  }

  function submit(val, didReveal) {
    curRes = G.grade(val, cur, S.prefs);
    if (didReveal) curRes.verdict = 'wrong';
    var c = S.state.cards[cur.id];
    snapshot = c ? JSON.parse(JSON.stringify(c)) : null;
    S.review(cur.id, curRes.verdict, { usedHint: usedHint, revealed: didReveal, cmd: val });
    sess.results.push({ q: cur, verdict: curRes.verdict, cmd: val });

    if (sess.kind === 'learn') {
      sess.attempts[cur.id] = (sess.attempts[cur.id] || 0) + 1;
      if (curRes.verdict === 'correct') markLearned(cur);
    } else if (curRes.verdict !== 'correct' && !sess.requeued[cur.id]) {
      /* review: a miss comes back once more before the session ends */
      sess.requeued[cur.id] = true;
      sess.queue.push(cur);
    }
    renderFeedback(val);
    renderBadges();
  }

  function markLearned(q) {
    if (sess.learned[q.id]) return;
    sess.learned[q.id] = true;
    sess.roundLearned.push(q);
  }

  function flagLabel(flag, val) {
    var meta = NMAP.MAP[flag] || {};
    var v = val;
    /* countable switches render as -v / -vv rather than "-v 2" */
    if (meta.arg === 'cnt') {
      var n = Math.max(1, parseInt(v, 10) || 1);
      return esc(flag + new Array(n).join(flag.charAt(1)));
    }
    if (v === '*') v = meta.meta || '<value>';
    return esc(flag + (v != null ? ' ' + v : ''));
  }

  function rowHtml(r) {
    var meta = NMAP.MAP[r.flag] || {};
    var ic, txt, cls = r.st;

    /* short answers have no flag metadata behind them */
    if (r.short) {
      if (r.st === 'ok') {
        return '<div class="drow ok"><span class="ic">✓</span>' +
          '<span class="fl">' + esc(r.flag) + '</span>' +
          '<span class="tx">Read correctly.</span></div>';
      }
      return '<div class="drow miss"><span class="ic">✗</span>' +
        '<span class="fl">' + esc(r.flag) + '</span>' +
        '<span class="tx">You said <code>' + esc(r.youSaid || '(nothing)') +
        '</code>. The answer is <code>' + esc(r.flag) + '</code>.</span></div>';
    }

    if (r.st === 'ok') {
      ic = '✓';
      txt = meta.desc || 'correct';
    } else if (r.st === 'miss') {
      ic = '✗';
      if (r.youSaid != null) {
        txt = '<b>Missing.</b> You typed <code>' + esc(r.youSaid || '(nothing)') + '</code>. ' + (meta.desc || '');
      } else if (r.sub) {
        txt = '<b>You used <code>' + esc(r.sub) + '</code> instead.</b> ' + (meta.desc || '');
      } else {
        txt = '<b>Missing.</b> ' + (meta.desc || '');
      }
      if (r.via) txt += ' <span class="dim">(part of ' + esc(r.via) + ')</span>';
    } else if (r.st === 'wrong') {
      ic = '≠';
      txt = 'You said <code>' + esc(r.userVal) + '</code>, the scenario needs <code>' +
        esc(r.refVal) + '</code>. ' + (meta.desc || '');
    } else if (r.st === 'extra') {
      ic = '+';
      txt = r.unknown ? '<b>Not a real nmap option.</b> Check the spelling and the case.'
        : r.bad ? '<b>This contradicts the scenario.</b> ' + (meta.desc || '')
          : '<b>Not needed here.</b> ' + (meta.desc || '');
    } else {
      ic = '·';
      txt = '<span class="dim">Harmless extra.</span> ' + (meta.desc || '');
    }
    return '<div class="drow ' + cls + '"><span class="ic">' + ic + '</span>' +
      '<span class="fl">' + flagLabel(r.flag, r.userVal != null ? r.userVal : r.refVal) + '</span>' +
      '<span class="tx">' + txt + '</span></div>';
  }

  function renderFeedback(val) {
    var r = curRes;
    var v = $('fbVerdict');
    if (r.verdict === 'correct') {
      v.className = 'verdict ok';
      v.innerHTML = '✓ correct' + (usedHint ? ' <small>with a hint</small>' : '');
    } else if (r.verdict === 'partial') {
      v.className = 'verdict partial';
      v.innerHTML = '~ works, but not clean <small>everything required is there, with surplus</small>';
    } else {
      v.className = 'verdict bad';
      v.innerHTML = revealed ? '✗ revealed' : '✗ not quite';
    }

    var ln = $('fbLearn');
    if (sess.kind === 'learn') {
      var done = learnedCount(), total = sess.items.length;
      if (r.verdict === 'correct') {
        ln.className = 'learnnote ok';
        ln.textContent = 'Learned — ' + done + ' of ' + total + ' locked in.';
      } else if (r.verdict === 'partial') {
        ln.className = 'learnnote';
        ln.textContent = 'Close, but it needs to be clean to count. It comes back next round.';
      } else {
        ln.className = 'learnnote';
        ln.textContent = 'Not learned yet — it comes back next round.';
      }
    } else ln.className = 'learnnote hidden';

    var order = { miss: 0, wrong: 1, extra: 2, ok: 3, bonus: 4 };
    var rows = r.rows.slice().sort(function (a, b) { return order[a.st] - order[b.st]; });
    var html = rows.map(rowHtml).join('');
    if (r.notes && r.notes.length) {
      html += r.notes.map(function (n) {
        return '<div class="drow miss"><span class="ic">!</span><span class="fl">target</span>' +
          '<span class="tx">' + n + '</span></div>';
      }).join('');
    }
    /* short and recall rows already quote what was typed */
    if (r.verdict !== 'correct' && !r.short && !r.recall && val && val.trim()) {
      html += '<div class="drow"><span class="ic dim">$</span><span class="fl dim">you typed</span>' +
        '<span class="tx"><code>' + esc(val.trim()) + '</code></span></div>';
    }
    $('fbDiff').innerHTML = html;

    $('fbPrompt').innerHTML = cur.prompt;
    $('fbAnswer').textContent = cur.answer;
    $('fbAlts').innerHTML = (cur.accept && cur.accept.length)
      ? 'also accepted: ' + cur.accept.map(function (a) { return esc(a); }).join('  │  ')
      : '';
    $('fbExplain').innerHTML = cur.explain || '';
    /* why this question is, or is not, exam material: the evidence itself */
    $('fbWhy').className = 'why b' + cur.exam;
    $('fbWhy').textContent = EXAM.why(cur);

    hide('qCard');
    unhide('fbCard');
    $('btnOverride').classList.toggle('hidden', r.verdict === 'correct');
    updateProgress();
    guardAt = Date.now();
    $('btnNext').focus();
  }

  function next() {
    if (!curRes) return;
    sess.i++;
    curRes = null;
    nextQuestion();
  }

  function override() {
    if (!curRes || curRes.verdict === 'correct') return;
    /* undo the review we just recorded, then record it as correct */
    if (snapshot) S.state.cards[cur.id] = snapshot;
    else delete S.state.cards[cur.id];
    S.state.log.pop();
    S.review(cur.id, 'correct', { usedHint: usedHint, cmd: $('answerInput').value });
    sess.results[sess.results.length - 1].verdict = 'correct';
    if (sess.kind === 'learn') {
      markLearned(cur);
    } else {
      var ix = sess.queue.lastIndexOf(cur);
      if (sess.requeued[cur.id] && ix > sess.i) {
        sess.queue.splice(ix, 1);
        sess.requeued[cur.id] = false;
      }
    }
    curRes.verdict = 'correct';
    renderFeedback($('answerInput').value);
    renderBadges();
    toast('Counted as correct.');
  }

  function hint() {
    if (curRes || !cur || !isShown('qCard')) return;
    usedHint = true;
    $('hintBox').innerHTML = G.hint(cur);
    unhide('hintBox');
    $('answerInput').focus();
  }

  /* ------------------------------------------------------------------ */
  /* learn rounds                                                       */
  /* ------------------------------------------------------------------ */
  function learnedRow(q, ctx, ok) {
    return '<div class="rev ' + (ok ? 'ok' : 'bad') + '"><span class="ic">' + (ok ? '✓' : '✗') + '</span>' +
      '<span class="ans">' + esc(q.answer) + '</span>' +
      '<span class="ctx">' + esc(ctx) + '</span></div>';
  }

  function endRound() {
    var total = sess.items.length, done = learnedCount();
    if (done >= total) return finishLearn(false);

    hide('qCard'); hide('fbCard'); hide('outCard'); hide('doneCard');
    var asked = sess.queue.length, got = sess.roundLearned.length;
    $('roundTitle').textContent = 'Round ' + sess.round + ' complete';
    $('roundStats').innerHTML = statTiles([
      { n: done + '/' + total, l: 'learned', c: 'good' },
      { n: got + '/' + asked, l: 'right this round', c: 'info' },
      { n: total - done, l: 'still to learn', c: 'warn' }
    ]);
    $('roundList').innerHTML = got
      ? '<div class="sublabel">Locked in this round</div>' + sess.roundLearned.map(function (q) {
        return learnedRow(q, clip(plain(q.prompt), 90), true);
      }).join('') + '<p class="sub" style="margin-top:.9rem">Next round: the ' + (total - done) +
        ' you have not got yet, reshuffled.</p>'
      : '<p class="sub">Nothing locked in this round. Read the explanations again — the next round is the same ' +
        (total - done) + ', reshuffled.</p>';
    unhide('roundCard');

    sess.lastAsked = sess.queue[sess.queue.length - 1];
    cur = null;
    updateProgress();
    guardAt = Date.now();
    $('btnRoundNext').focus();
  }

  function nextRound() {
    var remaining = sess.items.filter(function (q) { return !sess.learned[q.id]; });
    var q = S.shuffle(remaining);
    /* never open a round with the question that just closed the last one */
    if (q.length > 1 && q[0] === sess.lastAsked) q.push(q.shift());
    sess.round++;
    sess.queue = q;
    sess.i = 0;
    sess.roundLearned = [];
    nextQuestion();
  }

  function finishLearn(stopped) {
    hide('qCard'); hide('fbCard'); hide('outCard'); hide('roundCard');
    unhide('doneCard');
    cur = null; curRes = null;

    var total = sess.items.length, done = learnedCount();
    var firstTry = sess.items.filter(function (q) {
      return sess.learned[q.id] && sess.attempts[q.id] === 1;
    }).length;

    $('doneTitle').textContent = (stopped && done < total)
      ? 'Stopped — ' + done + ' of ' + total + ' learned'
      : 'Set learned — all ' + total + ' correct';
    $('doneStats').innerHTML = statTiles([
      { n: done + '/' + total, l: 'learned', c: 'good' },
      { n: sess.round, l: sess.round === 1 ? 'round' : 'rounds', c: 'info' },
      { n: sess.results.length, l: 'answers given' },
      { n: pct(total ? firstTry / total : 0), l: 'right first time', c: 'warn' }
    ]);

    /* hardest first: that is what is worth a second look */
    var list = sess.items.slice().sort(function (a, b) {
      return (sess.attempts[b.id] || 0) - (sess.attempts[a.id] || 0);
    });
    $('doneReview').innerHTML = list.map(function (q) {
      var n = sess.attempts[q.id] || 0;
      var ok = !!sess.learned[q.id];
      var ctx = !ok ? (n ? 'not learned yet · ' + n + ' tries' : 'not reached')
        : n === 1 ? 'first try' : 'took ' + n + ' tries';
      return learnedRow(q, ctx, ok);
    }).join('');

    /* say what the button will bring before it is pressed */
    var pv = S.learnPreview(sess.topic, sess.count, sess.items.map(function (q) { return q.id; }));
    var nextUp = [];
    if (pv.fresh) nextUp.push(pv.fresh + ' new');
    if (pv.review) nextUp.push(pv.review + ' due for review');
    $('doneNext').textContent = pv.again === pv.size
      ? 'Nothing new or due is left in this section. Another set would repeat what you have already learned; a different section, or Review due later, is a better use of the time.'
      : 'Next set: ' + nextUp.join(', ') + '.' +
        (pv.left > pv.fresh ? ' ' + (pv.left - pv.fresh) + ' more new after that.' : '');
    unhide('doneNext');
    $('btnAgain').innerHTML = (pv.again === pv.size ? 'Repeat ' + pv.size + ' learned'
      : 'Learn ' + pv.size + ' more') + ' &nbsp;<kbd>&crarr;</kbd>';
    unhide('btnRepeat');
    $('sessFill').style.width = Math.round((done / total) * 100) + '%';
    $('sessScore').textContent = 'round ' + sess.round;
    renderPips();
    renderBadges();
    guardAt = Date.now();
    $('btnAgain').focus();
  }

  /* ------------------------------------------------------------------ */
  /* review session end                                                 */
  /* ------------------------------------------------------------------ */
  function finish() {
    hide('qCard'); hide('fbCard'); hide('outCard'); hide('roundCard');
    unhide('doneCard');
    cur = null;
    $('sessFill').style.width = '100%';
    $('doneTitle').textContent = 'Session complete';
    $('btnAgain').innerHTML = 'Another session &nbsp;<kbd>&crarr;</kbd>';
    hide('btnRepeat');
    hide('doneNext');

    var ok = sess.results.filter(function (r) { return r.verdict === 'correct'; }).length;
    var pa = sess.results.filter(function (r) { return r.verdict === 'partial'; }).length;
    $('doneStats').innerHTML = statTiles([
      { n: ok + '/' + sess.results.length, l: 'correct', c: 'good' },
      { n: pa, l: 'partial', c: 'warn' },
      { n: sess.results.length - ok - pa, l: 'missed' },
      { n: pct(S.overall().mastery), l: 'mastery', c: 'info' }
    ]);

    $('doneReview').innerHTML = sess.results.map(function (r) {
      var cls = r.verdict === 'correct' ? 'ok' : r.verdict === 'partial' ? 'partial' : 'bad';
      var ic = r.verdict === 'correct' ? '✓' : r.verdict === 'partial' ? '~' : '✗';
      return '<div class="rev ' + cls + '"><span class="ic">' + ic + '</span>' +
        '<span>' + esc(r.q.answer) + '</span>' +
        '<span class="cmd">' + esc(r.cmd || '') + '</span></div>';
    }).join('');
    renderBadges();
    guardAt = Date.now();
    $('btnAgain').focus();
  }

  function endSession() {
    if (!sess || !sess.results.length) { sess = null; show('home'); return; }
    if (sess.kind === 'learn') finishLearn(true);
    else finish();
  }

  /* ------------------------------------------------------------------ */
  /* stats                                                              */
  /* ------------------------------------------------------------------ */
  function renderStats() {
    var o = S.overall();
    $('statsTop').innerHTML = statTiles([
      { n: pct(o.mastery), l: 'mastery', c: 'good' },
      { n: o.acc == null ? '—' : pct(o.acc), l: 'accuracy', c: 'info' },
      { n: o.answered, l: 'answered' },
      { n: o.started + '/' + o.total, l: 'questions seen' },
      { n: o.due, l: 'due now', c: o.due ? 'warn' : '' },
      { n: o.streak, l: 'day streak' }
    ]);
    renderExam('statsExam');

    var ts = S.topicStats();
    $('statsTopics').innerHTML = BANK.TOPICS.map(function (t) {
      var s = ts[t.k];
      return '<div class="trow"><span class="nm">' + esc(t.n) + '</span>' +
        '<span class="bar"><i style="width:' + Math.round(s.mast * 100) + '%"></i></span>' +
        '<span class="vl">' + pct(s.mast) + (s.acc == null ? '' : ' · ' + pct(s.acc)) + '</span></div>';
    }).join('');

    var b = S.buckets();
    $('statsBuckets').innerHTML = '<div class="buckets">' + statTiles([
      { n: b.New, l: 'new' },
      { n: b.Learning, l: 'learning', c: 'warn' },
      { n: b.Young, l: 'young', c: 'info' },
      { n: b.Mature, l: 'mature', c: 'good' }
    ]) + '</div>';

    var w = S.weakest(8);
    $('statsWeak').innerHTML = w.length ? w.map(function (x) {
      return '<div class="trow"><span class="nm">' + esc(x.q.answer) + '</span>' +
        '<span class="dim" style="font-size:.8rem">' + esc(TOPIC_NAME[x.q.topic]) + '</span>' +
        '<span class="vl">' + x.c.ok + '/' + x.c.seen + ' · ' + x.c.l + ' lapse' +
        (x.c.l === 1 ? '' : 's') + '</span></div>';
    }).join('') : '<p class="sub">Nothing yet. Answer a few questions and your problem areas will show up here.</p>';

    var log = S.state.log.slice(-20).reverse();
    $('statsRecent').innerHTML = log.length ? log.map(function (e) {
      var q = S.byId[e.id];
      var cls = e.v === 'correct' ? 'ok' : e.v === 'partial' ? 'partial' : 'bad';
      var ic = e.v === 'correct' ? '✓' : e.v === 'partial' ? '~' : '✗';
      return '<div class="rev ' + cls + '"><span class="ic">' + ic + '</span>' +
        '<span>' + esc(q ? q.answer : e.id) + '</span>' +
        '<span class="cmd">' + esc(e.cmd || '') + '</span></div>';
    }).join('') : '<p class="sub">No attempts recorded yet.</p>';
  }

  /* ------------------------------------------------------------------ */
  /* cheat sheet                                                        */
  /* ------------------------------------------------------------------ */
  function renderSheet() {
    var term = ($('sheetSearch').value || '').toLowerCase();
    var html = '';
    NMAP.CATS.forEach(function (cat) {
      var rows = NMAP.FLAGS.filter(function (f) {
        if (f.cat !== cat) return false;
        if (!term) return true;
        return (f.f + ' ' + (f.meta || '') + ' ' + f.desc).toLowerCase().indexOf(term) >= 0;
      });
      if (!rows.length) return;
      html += '<div class="shcat">' + esc(cat) + '</div>';
      html += rows.map(function (f) {
        var b = EXAM.flagBand(f.f);
        return '<div class="shrow"><span class="f">' + esc(f.f) +
          (f.meta ? ' <em>' + esc(f.meta) + '</em>' : '') + '</span>' +
          '<span class="d">' + (b < 2 ? '<span class="shband b' + b + '">' + esc(EXAM.BANDS[b].chip) + '</span>' : '') +
          esc(f.desc) + '</span></div>';
      }).join('');
    });
    $('sheetBody').innerHTML = html ||
      '<p class="sub">No option matches that.</p>';
  }

  /* ------------------------------------------------------------------ */
  /* settings                                                           */
  /* ------------------------------------------------------------------ */
  function checkbox(group, value, label, checked) {
    return '<label class="check"><input type="checkbox" data-g="' + group +
      '" value="' + esc(String(value)) + '"' + (checked ? ' checked' : '') + '> ' +
      esc(label) + '</label>';
  }

  function renderSettings() {
    var p = S.prefs;
    var counts = {};
    BANK.TOPICS.forEach(function (t) {
      counts[t.k] = BANK.QUESTIONS.filter(function (q) { return S.inTopic(q, t.k); }).length;
    });

    $('setTopics').innerHTML = BANK.TOPICS.map(function (t) {
      return checkbox('topic', t.k, t.n + ' (' + (counts[t.k] || 0) + ')',
        !p.topics.length || p.topics.indexOf(t.k) >= 0);
    }).join('');

    function nFmt(f) {
      return BANK.QUESTIONS.filter(function (q) { return S.fmtOf(q) === f; }).length;
    }
    $('setTypes').innerHTML =
      checkbox('type', 'command', 'Scenario → type the command (' + nFmt('command') + ')', p.types.indexOf('command') >= 0) +
      checkbox('type', 'recall', 'Recall drills — flags, ports, concepts (' + nFmt('recall') + ')', p.types.indexOf('recall') >= 0) +
      checkbox('type', 'output', 'Read the scan output (' + nFmt('output') + ')', p.types.indexOf('output') >= 0);

    $('setDiff').innerHTML = [1, 2, 3, 4].map(function (d) {
      var n = BANK.QUESTIONS.filter(function (q) { return q.diff === d; }).length;
      return checkbox('diff', d, DIFF[d] + ' (' + n + ')', p.diffs.indexOf(d) >= 0);
    }).join('');

    $('setLen').value = p.len;
    $('setStrictTarget').checked = !!p.strictTarget;
    $('setRequireNmap').checked = !!p.requireNmap;

    Array.prototype.forEach.call(
      $('view-settings').querySelectorAll('input[type=checkbox][data-g]'),
      function (el) { el.onchange = collectPrefs; });
  }

  function collectPrefs() {
    var p = S.prefs;
    function vals(g) {
      return Array.prototype.filter.call(
        $('view-settings').querySelectorAll('input[data-g=' + g + ']'),
        function (e) { return e.checked; }).map(function (e) { return e.value; });
    }
    var topics = vals('topic');
    p.topics = (topics.length === BANK.TOPICS.length) ? [] : topics;
    p.types = vals('type');
    p.diffs = vals('diff').map(Number);
    if (!p.types.length) { p.types = ['command']; toast('At least one format is needed.'); renderSettings(); }
    if (!p.diffs.length) { p.diffs = [1, 2, 3, 4]; toast('At least one difficulty is needed.'); renderSettings(); }
    S.save();
    renderBadges();
  }

  /* ------------------------------------------------------------------ */
  /* wiring                                                             */
  /* ------------------------------------------------------------------ */
  function init() {
    S.load();

    Array.prototype.forEach.call($('nav').children, function (b) {
      b.onclick = function () {
        if (b.dataset.view === 'learn') openLearn(); else show(b.dataset.view);
      };
    });

    $('btnStartLearn').onclick = function () { openLearn(); };
    $('btnStartDue').onclick = function () { start('due'); };
    $('btnStartWeak').onclick = function () { start('weak'); };
    $('btnStartNew').onclick = function () { start('new'); };
    $('btnStartBlitz').onclick = function () { start('blitz'); };
    $('btnLearnGo').onclick = goLearn;

    $('btnCheck').onclick = check;
    $('btnHint').onclick = hint;
    $('btnReveal').onclick = reveal;
    $('btnNext').onclick = next;
    $('btnOverride').onclick = override;
    $('btnRoundNext').onclick = nextRound;
    $('btnEndSession').onclick = endSession;
    $('btnAgain').onclick = again;
    $('btnRepeat').onclick = function () {
      if (sess && sess.kind === 'learn') startLearn(sess.topic, sess.count, { items: sess.items });
    };
    $('btnHome').onclick = function () { sess = null; show('home'); };

    $('answerInput').addEventListener('keydown', function (e) {
      if (e.key === 'Enter') { e.preventDefault(); enterOnQuestion(e); }
    });

    $('sheetSearch').addEventListener('input', renderSheet);

    $('setLen').addEventListener('change', function () {
      var v = parseInt($('setLen').value, 10);
      S.prefs.len = isNaN(v) ? 15 : Math.max(1, Math.min(100, v));
      $('setLen').value = S.prefs.len;
      S.save();
    });
    $('setStrictTarget').addEventListener('change', function () {
      S.prefs.strictTarget = $('setStrictTarget').checked; S.save();
    });
    $('setRequireNmap').addEventListener('change', function () {
      S.prefs.requireNmap = $('setRequireNmap').checked; S.save();
    });

    $('btnExport').onclick = function () {
      var box = $('ioBox');
      box.classList.remove('hidden');
      box.value = S.exportJson();
      box.select();
      toast('Copy this somewhere safe.');
    };
    $('btnImport').onclick = function () {
      var box = $('ioBox');
      if (box.classList.contains('hidden') || !box.value.trim()) {
        box.classList.remove('hidden');
        box.value = '';
        box.placeholder = 'Paste a progress export here, then press Import again.';
        box.focus();
        return;
      }
      try {
        S.importJson(box.value);
        toast('Progress imported.');
        box.classList.add('hidden');
        renderSettings(); renderBadges();
      } catch (e) { toast('That is not a valid export.'); }
    };
    $('btnReset').onclick = function () {
      if (!confirm('Delete all progress? Scheduling, accuracy and streak will be wiped. This cannot be undone.')) return;
      S.reset();
      toast('Progress reset.');
      renderBadges(); renderStats();
    };

    document.addEventListener('keydown', function (e) {
      var tag = (document.activeElement && document.activeElement.tagName) || '';
      var typing = tag === 'INPUT' || tag === 'TEXTAREA';
      var inDrill = $('view-drill').classList.contains('active');

      if (e.key === 'h' && (e.ctrlKey || e.metaKey) && inDrill) {
        e.preventDefault(); hint(); return;
      }
      if (e.key !== 'Enter' || typing) return;

      if (inDrill) {
        e.preventDefault();
        var onCard = curRes || isShown('roundCard') || isShown('doneCard');
        if (onCard && Date.now() - guardAt < KEY_GUARD_MS) return;
        if (isShown('doneCard')) again();
        else if (isShown('roundCard')) nextRound();
        else if (curRes) next();
        else enterOnQuestion(e);
      } else if ($('view-home').classList.contains('active')) {
        e.preventDefault(); openLearn();
      } else if ($('view-learn').classList.contains('active')) {
        e.preventDefault(); goLearn();
      }
    });

    show('home');
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else init();
})(typeof window !== 'undefined' ? window : globalThis);
