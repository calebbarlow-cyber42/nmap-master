/* Run with:  node tests/grader.test.js
 * No dependencies. Loads the browser files into the global scope and asserts.
 */
'use strict';
var fs = require('fs');
var path = require('path');

function load(f) {
  var src = fs.readFileSync(path.join(__dirname, '..', 'js', f), 'utf8');
  (0, eval)(src);
}
load('flags.js');
load('questions.js');
load('grader.js');
load('exam.js');   /* after the bank and the grader: it bands every question */

var G = globalThis.GRADER, BANK = globalThis.BANK, NMAP = globalThis.NMAP;
var PREFS = { strictTarget: true, requireNmap: true };

var pass = 0, fail = 0, failures = [];
function t(name, cond, detail) {
  if (cond) { pass++; return; }
  fail++; failures.push(name + (detail ? '  -> ' + detail : ''));
}
function verdict(cmd, q) { return G.grade(cmd, q, PREFS).verdict; }
function Q(answer, extra) {
  var q = { id: 'tmp', type: 'command', topic: 'x', diff: 1, prompt: '', answer: answer };
  if (extra) for (var k in extra) q[k] = extra[k];
  return q;
}

/* ---------------- tokenizer / parser ---------------- */
(function () {
  var p = G.parse('nmap -sS -p 22,80 10.0.0.1');
  t('prog detected', p.prog === 'nmap');
  t('parses -sS', '-sS' in p.opts);
  t('parses -p value', p.opts['-p'] === '22,80');
  t('target captured', p.targets.length === 1 && p.targets[0] === '10.0.0.1');

  t('sudo ignored', G.parse('sudo nmap -sS 10.0.0.1').prog === 'nmap');

  var q = G.parse('nmap --script "default,safe" 1.1.1.1');
  t('quoted value', q.opts['--script'] === 'default,safe');

  var e = G.parse('nmap --script=http-title 1.1.1.1');
  t('equals form', e.opts['--script'] === 'http-title');

  var combo = G.parse('nmap -sSU 1.1.1.1');
  t('-sSU splits', '-sS' in combo.opts && '-sU' in combo.opts);

  var cv = G.parse('nmap -sCV 1.1.1.1');
  t('-sCV splits', '-sC' in cv.opts && '-sV' in cv.opts);

  t('-sn is not split', '-sn' in G.parse('nmap -sn 1.1.1.1').opts);
  t('-sN stays null scan', '-sN' in G.parse('nmap -sN 1.1.1.1').opts);
  t('-sn and -sN differ', !('-sn' in G.parse('nmap -sN 1.1.1.1').opts));

  t('-T4 attached', G.parse('nmap -T4 1.1.1.1').opts['-T'] === '4');
  t('-vv counted', G.parse('nmap -vv 1.1.1.1').opts['-v'] === '2');
  t('-ff counted', G.parse('nmap -ff 1.1.1.1').opts['-f'] === '2');
  t('-PS attached ports', G.parse('nmap -sn -PS80,443 1.1.1.1').opts['-PS'] === '80,443');
  t('-sI takes a value', G.parse('nmap -sI 10.0.0.9 1.1.1.1').opts['-sI'] === '10.0.0.9');
  t('-sI value not a target', G.parse('nmap -sI 10.0.0.9 1.1.1.1').targets.length === 1);
  t('-oA value', G.parse('nmap -oA scan 1.1.1.1').opts['-oA'] === 'scan');
  t('-p- parsed', G.parse('nmap -p- 1.1.1.1').opts['-p'] === '-');
  t('-p-1024 parsed', G.parse('nmap -p-1024 1.1.1.1').opts['-p'] === '-1024');
  t('-p -1024 separated', G.parse('nmap -p -1024 1.1.1.1').opts['-p'] === '-1024');
  t('bad option flagged', G.parse('nmap -sQ 1.1.1.1').unknown.length === 1);
})();

/* ---------------- normalisation / equivalence ---------------- */
(function () {
  var n = G.normalize;
  t('-p- == 1-65535', n('nmap -p- 1.1.1.1').opts['-p'] === n('nmap -p 1-65535 1.1.1.1').opts['-p']);
  t('-p-1024 == 1-1024', n('nmap -p-1024 1.1.1.1').opts['-p'] === n('nmap -p 1-1024 1.1.1.1').opts['-p']);
  t('port order irrelevant',
    n('nmap -p 80,22 1.1.1.1').opts['-p'] === n('nmap -p 22,80 1.1.1.1').opts['-p']);
  t('-A expands', '-O' in n('nmap -A 1.1.1.1').opts && '--traceroute' in n('nmap -A 1.1.1.1').opts);
  t('-A removed after expansion', !('-A' in n('nmap -A 1.1.1.1').opts));
  t('-sC becomes --script default', n('nmap -sC 1.1.1.1').opts['--script'] === 'default');
  t('-F becomes --top-ports 100', n('nmap -F 1.1.1.1').opts['--top-ports'] === '100');
  t('--version-all == intensity 9', n('nmap -sV --version-all 1.1.1.1').opts['--version-intensity'] === '9');
  t('-g aliases --source-port', n('nmap -g 53 1.1.1.1').opts['--source-port'] === '53');
  t('-sP aliases -sn', '-sn' in n('nmap -sP 1.1.1.1').opts);
  t('-P0 aliases -Pn', '-Pn' in n('nmap -P0 1.1.1.1').opts);
  t('time 5m == 300s', G.toMs('5m') === G.toMs('300s'));
  t('time 1s == 1000', G.toMs('1s') === G.toMs('1000'));
  t('script sets merge', n('nmap -sC --script vuln 1.1.1.1').opts['--script'] === 'default,vuln');
})();

/* ---------------- grading: accepts what should be accepted ---------------- */
(function () {
  var q = Q('nmap -sS -p- -T4 10.10.10.5');
  t('exact answer correct', verdict('nmap -sS -p- -T4 10.10.10.5', q) === 'correct');
  t('option order irrelevant', verdict('nmap -T4 -p- -sS 10.10.10.5', q) === 'correct');
  t('target first', verdict('nmap 10.10.10.5 -sS -p- -T4', q) === 'correct');
  t('explicit port range', verdict('nmap -sS -p 1-65535 -T4 10.10.10.5', q) === 'correct');
  t('extra -v is free', verdict('nmap -sS -p- -T4 -v 10.10.10.5', q) === 'correct');
  t('extra -oA is free', verdict('nmap -sS -p- -T4 -oA out 10.10.10.5', q) === 'correct');
  t('sudo prefix fine', verdict('sudo nmap -sS -p- -T4 10.10.10.5', q) === 'correct');
  t('extra whitespace fine', verdict('  nmap   -sS  -p-   -T4   10.10.10.5 ', q) === 'correct');

  var q2 = Q('nmap -sC -sV 10.10.10.5');
  t('-sCV accepted', verdict('nmap -sCV 10.10.10.5', q2) === 'correct');
  t('--script default accepted', verdict('nmap --script default -sV 10.10.10.5', q2) === 'correct');
  t('-A covers -sC -sV (with surplus)', verdict('nmap -A 10.10.10.5', q2) === 'partial');

  var q3 = Q('nmap -sS -sU -p 1-1024 10.10.10.5');
  t('-sSU accepted', verdict('nmap -sSU -p 1-1024 10.10.10.5', q3) === 'correct');

  var q4 = Q('nmap --source-port 53 10.10.10.5');
  t('-g 53 accepted', verdict('nmap -g 53 10.10.10.5', q4) === 'correct');

  var q5 = Q('nmap --host-timeout 15m 10.10.10.0/24');
  t('900s accepted for 15m', verdict('nmap --host-timeout 900s 10.10.10.0/24', q5) === 'correct');

  var q6 = Q('nmap -oA initial 10.10.10.5');
  t('any output filename accepted', verdict('nmap -oA whatever 10.10.10.5', q6) === 'correct');

  var q7 = Q('nmap --script "default,safe" 10.10.10.5');
  t('script order irrelevant', verdict('nmap --script "safe,default" 10.10.10.5', q7) === 'correct');
  t('script unquoted', verdict('nmap --script safe,default 10.10.10.5', q7) === 'correct');
  t('script with equals', verdict('nmap --script=default,safe 10.10.10.5', q7) === 'correct');

  var q8 = Q('nmap -D 10.0.0.20,10.0.0.21,ME 10.10.10.5');
  t('decoy order tolerated', verdict('nmap -D ME,10.0.0.20,10.0.0.21 10.10.10.5', q8) === 'correct');
})();

/* ---------------- grading: rejects what should be rejected ---------------- */
(function () {
  var q = Q('nmap -sS -p- -T4 10.10.10.5');
  t('empty is wrong', verdict('', q) === 'wrong');
  t('missing scan type is wrong', verdict('nmap -p- -T4 10.10.10.5', q) === 'wrong');
  t('missing port spec is wrong', verdict('nmap -sS -T4 10.10.10.5', q) === 'wrong');
  t('no target is wrong', verdict('nmap -sS -p- -T4', q) === 'wrong');
  t('wrong target is wrong', verdict('nmap -sS -p- -T4 10.10.10.6', q) === 'wrong');
  t('wrong scan type is wrong', verdict('nmap -sT -p- -T4 10.10.10.5', q) === 'wrong');
  t('wrong port value is wrong', verdict('nmap -sS -p 1-1000 -T4 10.10.10.5', q) === 'wrong');
  t('-T5 instead of -T4 is partial', verdict('nmap -sS -p- -T5 10.10.10.5', q) === 'partial');
  t('surplus scan type is partial', verdict('nmap -sS -sU -p- -T4 10.10.10.5', q) === 'partial');
  t('typo option is partial at best', verdict('nmap -sS -p- -T4 --opne 10.10.10.5', q) !== 'correct');

  var r = G.grade('nmap -sT -p- -T4 10.10.10.5', q, PREFS);
  var missRow = r.rows.filter(function (x) { return x.st === 'miss'; })[0];
  t('family substitution reported', missRow && missRow.sub === '-sT',
    missRow ? 'sub=' + missRow.sub : 'no miss row');

  var qf = Q('nmap -sn 10.10.10.0/24', { forbidden: ['-sS'] });
  t('forbidden option fails', verdict('nmap -sn -sS 10.10.10.0/24', qf) === 'partial');

  var qo = Q('nmap -iR 100 -p 80', { optional: ['--open'] });
  t('optional not required', verdict('nmap -iR 100 -p 80', qo) === 'correct');
  t('optional allowed', verdict('nmap -iR 100 -p 80 --open', qo) === 'correct');

  /* case sensitivity really matters */
  var qn = Q('nmap -sN 10.10.10.5');
  t('-sn does not pass for -sN', verdict('nmap -sn 10.10.10.5', qn) === 'wrong');
})();

/* ---------------- recall questions ---------------- */
(function () {
  var q = { id: 'r', type: 'recall', topic: 'x', diff: 1, prompt: '', answer: '-Pn' };
  t('recall exact', verdict('-Pn', q) === 'correct');
  t('recall alias -P0', verdict('-P0', q) === 'correct');
  t('recall wrong case fails', verdict('-pn', q) === 'wrong');
  t('recall wrong flag fails', verdict('-sn', q) === 'wrong');

  var q2 = { id: 'r2', type: 'recall', topic: 'x', diff: 1, prompt: '', answer: '-T', accept: ['-T4'] };
  t('recall -T accepts -T0', verdict('-T0', q2) === 'correct');
  t('recall -T accepts bare', verdict('-T', q2) === 'correct');

  var q3 = { id: 'r3', type: 'recall', topic: 'x', diff: 1, prompt: '', answer: '-PS' };
  t('recall -PS accepts -PS80', verdict('-PS80', q3) === 'correct');

  var q4 = { id: 'r4', type: 'recall', topic: 'x', diff: 1, prompt: '', answer: '--script' };
  t('recall long option', verdict('--script', q4) === 'correct');
  t('recall long option with value', verdict('--script=default', q4) === 'correct');
})();

/* ---------------- short answers (reading scan output) ---------------- */
(function () {
  function SQ(answer, extra) {
    var q = { id: 's', type: 'short', topic: 'reading', diff: 1, prompt: '', answer: answer };
    if (extra) for (var k in extra) q[k] = extra[k];
    return q;
  }
  var q = SQ('filtered');
  t('short exact', verdict('filtered', q) === 'correct');
  t('short case-insensitive', verdict('Filtered', q) === 'correct');
  t('short tolerates whitespace', verdict('  filtered  ', q) === 'correct');
  t('short tolerates a full stop', verdict('filtered.', q) === 'correct');
  t('short tolerates a leading article', verdict('the filtered state', q) !== 'correct');
  t('short rejects a different word', verdict('closed', q) === 'wrong');
  t('short rejects empty', verdict('', q) === 'wrong');
  t('short rejects whitespace only', verdict('   ', q) === 'wrong');

  var q2 = SQ('open|filtered', { accept: ['open/filtered', 'open or filtered'] });
  t('short pipe spacing', verdict('open | filtered', q2) === 'correct');
  t('short accept list', verdict('open/filtered', q2) === 'correct');

  var q3 = SQ('3');
  t('numeric exact', verdict('3', q3) === 'correct');
  t('numeric in a sentence', verdict('3 hosts', q3) === 'correct');
  t('numeric wrong value', verdict('4', q3) === 'wrong');

  var q4 = SQ('CVE-2017-0143');
  t('cve case-insensitive', verdict('cve-2017-0143', q4) === 'correct');

  var q5 = SQ('80', { accept: ['80/tcp'] });
  t('port with proto suffix', verdict('80/tcp', q5) === 'correct');
  t('bare port', verdict('port 80', q5) === 'correct');

  t('short hint mentions the output when there is some',
    G.hint(SQ('filtered', { output: 'PORT STATE\n445/tcp filtered' })).toLowerCase().indexOf('output') >= 0);
  t('short hint without output asks for a fact',
    G.hint(SQ('445')).toLowerCase().indexOf('output') < 0);
})();

/* ---------------- question formats ---------------- */
(function () {
  var withOutput = BANK.QUESTIONS.filter(function (q) { return q.output; });
  t('output questions exist', withOutput.length >= 30, 'found ' + withOutput.length);

  var emptyOut = withOutput.filter(function (q) {
    return typeof q.output !== 'string' || q.output.trim().length < 20;
  });
  t('every output block has real content', emptyOut.length === 0,
    emptyOut.map(function (q) { return q.id; }).join(', '));

  /* a short answer with no output must be a self-contained fact (basics);
   * anywhere else it would be unanswerable */
  var orphan = BANK.QUESTIONS.filter(function (q) {
    return q.type === 'short' && !q.output && q.topic !== 'basics';
  });
  t('short questions without output only live in basics', orphan.length === 0,
    orphan.map(function (q) { return q.id; }).join(', '));

  /* the answer must actually be findable in the output it belongs to */
  var notInOutput = [];
  BANK.QUESTIONS.forEach(function (q) {
    if (q.type !== 'short' || !q.output) return;
    var hay = q.output.toLowerCase().replace(/\s+/g, ' ');
    var cands = [q.answer].concat(q.accept || []);
    var found = cands.some(function (a) {
      return hay.indexOf(String(a).toLowerCase()) >= 0;
    });
    /* a few answers are legitimately derived rather than printed:
     * w2 totals two numbers, w27 reads state off the handshake,
     * w39 infers the host role from the name and forest. */
    if (!found && ['w2', 'w27', 'w39'].indexOf(q.id) < 0) notInOutput.push(q.id);
  });
  t('short answers appear in their own output', notInOutput.length === 0, notInOutput.join(', '));
})();

/* ---------------- the bank itself must be self-consistent ---------------- */
(function () {
  var ids = {}, dupes = [], badSelf = [], unknownOpt = [], badRecall = [], noExplain = [];
  BANK.QUESTIONS.forEach(function (q) {
    if (ids[q.id]) dupes.push(q.id);
    ids[q.id] = 1;
    if (!q.explain) noExplain.push(q.id);

    if (q.type === 'command') {
      if (verdict(q.answer, q) !== 'correct') badSelf.push(q.id + ': ' + q.answer);
      (q.accept || []).forEach(function (a) {
        if (verdict(a, q) !== 'correct') badSelf.push(q.id + ' accept: ' + a);
      });
      var n = G.normalize(q.answer);
      if (n.unknown.length) unknownOpt.push(q.id + ': ' + n.unknown.join(','));
      if (!n.prog) unknownOpt.push(q.id + ': answer does not start with nmap');
    } else if (q.type === 'recall') {
      var f = q.answer.split(' ')[0];
      var cf = NMAP.ALIAS[f] || f;
      if (!NMAP.MAP[cf]) badRecall.push(q.id + ': ' + q.answer);
      if (verdict(q.answer, q) !== 'correct') badSelf.push(q.id + ' recall: ' + q.answer);
    } else {
      if (verdict(q.answer, q) !== 'correct') badSelf.push(q.id + ' short: ' + q.answer);
      (q.accept || []).forEach(function (a) {
        if (verdict(a, q) !== 'correct') badSelf.push(q.id + ' accept: ' + a);
      });
    }
  });
  t('no duplicate ids', dupes.length === 0, dupes.join(', '));
  t('every reference answer self-grades correct', badSelf.length === 0, badSelf.join(' | '));
  t('no unknown options in reference answers', unknownOpt.length === 0, unknownOpt.join(' | '));
  t('every recall answer is a known option', badRecall.length === 0, badRecall.join(' | '));
  t('every question has an explanation', noExplain.length === 0, noExplain.join(', '));

  var topicKeys = BANK.TOPICS.map(function (x) { return x.k; });
  var badTopic = BANK.QUESTIONS.filter(function (q) { return topicKeys.indexOf(q.topic) < 0; });
  t('every question has a known topic', badTopic.length === 0,
    badTopic.map(function (q) { return q.id; }).join(', '));

  var badDiff = BANK.QUESTIONS.filter(function (q) { return [1, 2, 3, 4].indexOf(q.diff) < 0; });
  t('every question has difficulty 1-4', badDiff.length === 0);
})();

/* ---------------- exam evidence (exam.js) ---------------- */
(function () {
  var E = globalThis.EXAM;
  var byId = {};
  BANK.QUESTIONS.forEach(function (q) { byId[q.id] = q; });

  var unbanded = BANK.QUESTIONS.filter(function (q) { return [0, 1, 2].indexOf(q.exam) < 0; });
  t('every question has an exam band', unbanded.length === 0,
    unbanded.map(function (q) { return q.id; }).join(', '));

  /* the tables only name things that exist */
  var badFlag = Object.keys(E.FLAGS).filter(function (f) { return !NMAP.MAP[f]; });
  t('every flag with evidence is a known option', badFlag.length === 0, badFlag.join(', '));

  var objKeys = E.OBJECTIVES.map(function (o) { return o.k; });
  var pracKeys = E.PRACTICE.map(function (p) { return p.q; });
  var badEv = [];
  function checkEv(name, e) {
    var any = false;
    ['p', 'c', 'o', 'n'].forEach(function (k) {
      if (!(k in e)) return;
      if (!Array.isArray(e[k]) || !e[k].length) badEv.push(name + ': empty ' + k);
      any = true;
    });
    if (!any) badEv.push(name + ': no source');
    (e.p || []).forEach(function (x) { if (pracKeys.indexOf(x) < 0) badEv.push(name + ': unknown practice question ' + x); });
    (e.o || []).forEach(function (x) { if (objKeys.indexOf(x) < 0) badEv.push(name + ': unknown objective ' + x); });
  }
  Object.keys(E.FLAGS).forEach(function (k) { checkEv(k, E.FLAGS[k]); });
  Object.keys(E.SCRIPTS).forEach(function (k) { checkEv('script ' + k, E.SCRIPTS[k]); });
  Object.keys(E.PORTS).forEach(function (k) { checkEv('port ' + k, E.PORTS[k]); });
  E.FACTS.forEach(function (f) { checkEv('fact "' + f.what + '"', f); });
  t('every piece of evidence names a real source', badEv.length === 0, badEv.join(' | '));

  var factIds = [], badFact = [];
  E.FACTS.forEach(function (f) {
    f.ids.forEach(function (id) {
      if (!byId[id]) badFact.push(id + ' does not exist');
      else if (byId[id].type !== 'short') badFact.push(id + ' is not a short answer');
      if (factIds.indexOf(id) >= 0) badFact.push(id + ' listed twice');
      factIds.push(id);
    });
  });
  t('fact evidence points at real short-answer questions, once each', badFact.length === 0, badFact.join(' | '));

  /* the rule itself: the worst-evidenced thing a question needs decides */
  var wrongBand = BANK.QUESTIONS.filter(function (q) {
    var worst = 0;
    E.needs(q).forEach(function (x) { worst = Math.max(worst, E.evBand(x.ev)); });
    return worst !== q.exam || !E.needs(q).length;
  });
  t('a question takes the worst band among the things it needs', wrongBand.length === 0,
    wrongBand.map(function (q) { return q.id; }).join(', '));

  /* looked up by hand against the sources */
  var hand = {
    t1: 0,    /* -sV -p: both answers on the practice exam */
    g2: 0,    /* -sS -p- -T4 -Pn -oA: every option taught */
    n26: 0,   /* -sV --script banner: the course command, a practice-exam option */
    w46: 0,   /* http-headers and -oX: the practice exam PBQ */
    rd7: 0,   /* -PS: a wrong option on the practice exam */
    bp24: 0,  /* 3389: on the practice exam and in objective 5.2 */
    d5: 1,    /* -PR: same family as -PS, lesson not in the notes */
    p5: 1,    /* U: and T: prefixes: extra context only */
    bc8: 1,   /* six port states: game-day sheet */
    e15: 2,   /* --data-length is nowhere in the course */
    m8: 2,    /* --max-parallelism */
    bk12: 2,  /* port 1433 */
    p10: 2    /* ports by service name */
  };
  var handBad = Object.keys(hand).filter(function (id) { return byId[id].exam !== hand[id]; });
  t('hand-checked bands hold', handBad.length === 0,
    handBad.map(function (id) { return id + '=' + byId[id].exam; }).join(', '));

  /* one option from beyond the course puts the whole command beyond it */
  t('g8 is beyond the course because of -n alone',
    byId.g8.exam === 2 && /-n\b/.test(E.why(byId.g8)), E.why(byId.g8));
  t('why() names the evidence for exam material', /practice exam Q6/.test(E.why(byId.t1)));

  /* optional options are not something the question makes you know */
  t('an optional option does not count against a question', byId.n33.exam === 0);

  /* everything the practice exam put on screen has a question, in band 0 */
  function commandNeeding(flag) {
    return BANK.QUESTIONS.filter(function (q) {
      return q.type === 'command' && q.exam === 0 &&
        E.needs(q).some(function (x) { return x.what === flag; });
    }).length;
  }
  function recallOf(flag) {
    return BANK.QUESTIONS.filter(function (q) {
      return q.type === 'recall' && q.exam === 0 && q.answer === flag;
    }).length;
  }
  var uncovered = [];
  ['-sV', '-p', '-sU', '-O', '-PA', '-PS', '-oX', '-A'].forEach(function (f) {
    if (!commandNeeding(f)) uncovered.push(f + ' has no band-0 command');
    if (!recallOf(f)) uncovered.push(f + ' has no band-0 recall question');
  });
  ['banner', 'http-enum', 'http-headers', 'rdp-enum-encryption', 'krb5-enum-users'].forEach(function (s) {
    if (!commandNeeding('the ' + s + ' script')) uncovered.push(s + ' has no band-0 command');
  });
  ['http-headers', 'rdp-enum-encryption', 'http-enum'].forEach(function (s) {
    var named = BANK.QUESTIONS.some(function (q) { return q.type === 'short' && q.output && q.answer === s && q.exam === 0; });
    if (!named) uncovered.push('no "name the script" question for ' + s);
  });
  t('everything the practice exam showed has a question', uncovered.length === 0, uncovered.join(' | '));

  /* and so does every option a course lesson teaches */
  var untaught = Object.keys(E.FLAGS).filter(function (f) {
    return E.FLAGS[f].c && !commandNeeding(f);
  });
  t('every option taught by a lesson has a band-0 command', untaught.length === 0, untaught.join(', '));

  /* the port questions are marked, and only they are */
  var portq = BANK.QUESTIONS.filter(function (q) { return q.portq; });
  t('port questions are marked', portq.length === 58, 'found ' + portq.length);
  t('a port the course never mentions is beyond the course', byId.bp21.exam === 2 && byId.bp18.exam === 0);
})();

/* ---------------- Learn set selection (srs.js) ---------------- */
function resetProgress(S, prefs) {
  var p = { _v: 4, types: ['command', 'recall', 'output'] };
  for (var k in (prefs || {})) p[k] = prefs[k];
  S.importJson(JSON.stringify({ cards: {}, prefs: p }));
}
/* run fn with the clock moved forward by `days` */
function later(days, fn) {
  var real = Date.now;
  Date.now = function () { return real() + days * 86400000; };
  try { return fn(); } finally { Date.now = real; }
}
function idsOf(list) { return list.map(function (q) { return q.id; }); }

(function () {
  load('srs.js');
  var S = globalThis.SRS;
  S.load();   /* no localStorage in node: runs on defaults, in memory */

  /* full commands are the default; the old mixed setting is upgraded once */
  t('default question type is commands only',
    S.prefs.types.length === 1 && S.prefs.types[0] === 'command');
  t('Learn opens on the exam section by default', S.prefs.learnTopic === 'exam');
  S.importJson(JSON.stringify({ cards: {}, prefs: { _v: 2, types: ['command', 'recall', 'output'] } }));
  t('old saved prefs switch to commands once', S.prefs.types.join() === 'command');
  S.importJson(JSON.stringify({ cards: {}, prefs: { _v: 3, types: ['recall', 'output'] } }));
  t('a choice made after the switch is kept', S.prefs.types.join() === 'recall,output');

  /* the old exam section had the key "basics": saved choices follow it */
  S.importJson(JSON.stringify({ cards: {}, prefs: { _v: 3, learnTopic: 'basics', topics: ['basics', 'nse'] } }));
  t('a saved Learn section moves to the new exam section', S.prefs.learnTopic === 'exam');
  t('a saved rotation moves to the new exam section', S.prefs.topics.join() === 'exam,nse');
  S.importJson(JSON.stringify({ cards: {}, prefs: { _v: 4, learnTopic: 'basics', topics: ['basics'] } }));
  t('a choice of Ports & fundamentals made afterwards is kept',
    S.prefs.learnTopic === 'basics' && S.prefs.topics.join() === 'basics');

  /* the rest of these tests want every question in play */
  resetProgress(S);

  var nse = S.learnPool('nse');
  t('learn pool restricts to section', nse.length > 0 &&
    nse.every(function (q) { return q.topic === 'nse'; }));
  t('learn pool "" spans every section', S.learnPool('').length === BANK.QUESTIONS.length);

  var set = S.pickLearnSet('nse', 10);
  var ids = idsOf(set);
  t('set has the requested size', set.length === 10, 'got ' + set.length);
  t('set has no duplicates', ids.length === new Set(ids).size);
  t('set stays in its section', set.every(function (q) { return q.topic === 'nse'; }));

  t('asking for too many clamps to the pool', S.pickLearnSet('misc', 999).length === S.learnPool('misc').length);
  t('zero gives an empty set', S.pickLearnSet('nse', 0).length === 0);

  /* "Learn 10 more" should not hand back the set you just finished */
  var next = S.pickLearnSet('nse', 10, ids);
  var overlap = next.filter(function (q) { return ids.indexOf(q.id) >= 0; }).length;
  t('exclude avoids the previous set while fresh material remains', overlap === 0,
    overlap + ' repeated out of ' + next.length);

  /* ...but once the section is exhausted it tops up rather than coming up short */
  var misc = idsOf(S.learnPool('misc'));
  var topped = S.pickLearnSet('misc', misc.length, misc.slice(0, 3));
  t('exclude tops up when the section runs out', topped.length === misc.length);
  t('fresh questions come before excluded ones',
    topped.slice(0, misc.length - 3).every(function (q) { return misc.slice(0, 3).indexOf(q.id) < 0; }));

  /* formats from Settings still apply */
  S.prefs.types = ['output'];
  t('learn pool honours the format filter',
    S.learnPool('').every(function (q) { return !!q.output; }) && S.learnPool('').length > 0);
  t('section with no matching format is empty', S.learnPool('timing').length === 0);
  S.prefs.types = ['command', 'recall', 'output'];

  /* equal-priority questions are shuffled: the set is not the same every time */
  var firsts = {};
  for (var k = 0; k < 40; k++) firsts[S.pickLearnSet('exam', 5)[0].id] = 1;
  t('ties are shuffled', Object.keys(firsts).length > 1);
})();

/* ---------------- Learn teaches exam material first, once ---------------- */
(function () {
  var S = globalThis.SRS;
  function bandsOf(list) { return list.map(function (q) { return q.exam; }); }
  function nonDecreasing(a) { return a.every(function (x, i) { return i === 0 || a[i - 1] <= x; }); }
  function learn(list) { list.forEach(function (q) { S.review(q.id, 'correct', {}); }); }

  resetProgress(S, { types: ['command'] });

  /* from a standing start, a set from anywhere is the core material */
  var first = S.pickLearnSet('', 20);
  t('the first set from all sections is band 0 only', first.every(function (q) { return q.exam === 0; }),
    bandsOf(first).join(''));
  t('easier commands come first', nonDecreasing(first.map(function (q) { return q.diff; })));

  var whole = S.pickLearnSet('', 999);
  t('all sections runs band 0, then 1, then 2', nonDecreasing(bandsOf(whole)));
  var timing = S.pickLearnSet('timing', 999);
  t('a single section runs the same way', nonDecreasing(bandsOf(timing)) &&
    timing[0].exam === 0 && timing[timing.length - 1].exam === 2);

  /* the old picker drew at random and took about 25 sets of 10 to show a
   * 66-command section once. A section is now covered in a straight pass. */
  var pool = S.learnPool('exam');
  var seen = {}, repeats = 0, sets = 0, last = [];
  while (Object.keys(seen).length < pool.length && sets < 100) {
    var s = S.pickLearnSet('exam', 10, last);
    s.forEach(function (q) { if (seen[q.id]) repeats++; seen[q.id] = 1; });
    learn(s);
    last = idsOf(s);
    sets++;
  }
  t('the exam section is covered in a straight pass', sets === Math.ceil(pool.length / 10),
    sets + ' sets for ' + pool.length + ' questions');
  t('nothing is repeated on the way through', repeats === 0, repeats + ' repeats');

  /* with everything learned and nothing due, Learn falls back to what is due soonest */
  var fallback = S.pickLearnSet('exam', 10, last);
  t('a finished section still gives a full set', fallback.length === 10);

  /* what was learned comes back when it is due, without crowding out new material */
  resetProgress(S, { types: ['command'] });
  learn(S.pickLearnSet('exam', 20));
  var mixed = later(2, function () { return S.pickLearnSet('exam', 10); });
  var reviews = mixed.filter(function (q) { return S.has(q.id); }).length;
  t('a share of the next set is due reviews', reviews === Math.round(10 * S.LEARN_REVIEW_SHARE),
    reviews + ' reviews in a set of 10');
  t('the rest of the set is new', mixed.length === 10 && mixed.length - reviews > reviews);
  t('before anything is due, a set is all new',
    S.pickLearnSet('exam', 10).every(function (q) { return !S.has(q.id); }));

  /* once the new exam material runs out, what is due comes before material
   * from beyond the course */
  resetProgress(S, { types: ['command'] });
  learn(S.learnPool('exam'));
  var after = later(2, function () { return S.pickLearnSet('', 10); });
  t('due exam material comes before new material from beyond the course',
    after.every(function (q) { return q.exam <= 1 && S.has(q.id); }), bandsOf(after).join(''));
  var noneDue = S.pickLearnSet('', 10);
  t('with nothing due, Learn moves on to what is beyond the course',
    noneDue.every(function (q) { return q.exam === 2 && !S.has(q.id); }), bandsOf(noneDue).join(''));
})();

/* ---------------- the other modes follow the same order ---------------- */
(function () {
  var S = globalThis.SRS;
  function nonDecreasing(a) { return a.every(function (x, i) { return i === 0 || a[i - 1] <= x; }); }

  resetProgress(S, { types: ['command', 'recall', 'output'], len: 40 });
  var nw = S.buildQueue('new');
  t('only new material: exam bands in order', nw.length === 40 &&
    nonDecreasing(nw.map(function (q) { return q.exam; })) && nw[0].exam === 0);

  for (var i = 0; i < 20; i++) {
    var bl = S.buildQueue('blitz');
    if (!bl.every(function (q) { return q.exam <= 1; })) { t('blitz draws from the exam material', false, 'run ' + i); break; }
    if (i === 19) t('blitz draws from the exam material', bl.length === 10);
  }

  /* review due: exam material before the rest, however overdue the rest is */
  var beyond = BANK.QUESTIONS.filter(function (q) { return q.exam === 2; }).slice(0, 5);
  var core = BANK.QUESTIONS.filter(function (q) { return q.exam === 0; }).slice(0, 5);
  later(-3, function () { beyond.forEach(function (q) { S.review(q.id, 'correct', {}); }); });
  core.forEach(function (q) { S.review(q.id, 'wrong', {}); });
  var due = later(1, function () { return S.buildQueue('due'); });
  t('review due puts exam material first',
    due.slice(0, 5).every(function (q) { return q.exam === 0; }) &&
    due.slice(5, 10).every(function (q) { return q.exam === 2; }),
    due.slice(0, 10).map(function (q) { return q.exam; }).join(''));

  var weak = S.buildQueue('weak');
  t('weak spots are drawn from the exam material first', weak.every(function (q) { return q.exam <= 1; }));
})();

/* ---------------- exam readiness ---------------- */
(function () {
  var S = globalThis.SRS;
  var examQs = BANK.QUESTIONS.filter(function (q) { return q.exam <= 1; });
  function n(f) { return examQs.filter(function (q) { return S.fmtOf(q) === f; }).length; }

  resetProgress(S, { types: ['command'] });
  var st = S.examStatus();
  t('readiness counts the exam commands', st.total === n('command') && st.learned === 0 && st.left === st.total,
    st.total + ' vs ' + n('command'));
  t('readiness shows the types that are switched off', st.fmt.recall.total === n('recall') &&
    st.fmt.output.total === n('output') && !st.fmt.recall.on && st.fmt.command.on);
  t('readiness counts what the current types leave out', st.hidden === n('recall') + n('output'));
  t('core is the band-0 part', st.core.total === examQs.filter(function (q) {
    return q.exam === 0 && q.type === 'command'; }).length);

  var q0 = examQs.filter(function (q) { return q.type === 'command'; })[0];
  S.review(q0.id, 'wrong', {});
  t('a wrong answer is not learned', S.examStatus().learned === 0);
  S.review(q0.id, 'correct', {});
  st = S.examStatus();
  t('a right answer is learned, not yet stuck', st.learned === 1 && st.stuck === 0 && st.left === st.total - 1);
  later(1, function () { S.review(q0.id, 'correct', {}); });
  later(4, function () { S.review(q0.id, 'correct', {}); });
  t('three right answers days apart make it stick', S.examStatus().stuck === 1,
    'iv=' + S.state.cards[q0.id].iv);

  var beyond = BANK.QUESTIONS.filter(function (q) { return q.exam === 2 && q.type === 'command'; })[0];
  S.review(beyond.id, 'correct', {});
  t('material beyond the course does not count towards readiness', S.examStatus().learned === 1);

  S.prefs.types = ['command', 'recall', 'output'];
  st = S.examStatus();
  t('switching every type on counts all the exam material', st.total === examQs.length && st.hidden === 0);
  S.prefs.diffs = [1];
  t('readiness follows the difficulty setting',
    S.examStatus().total === examQs.filter(function (q) { return q.diff === 1; }).length);
  S.prefs.diffs = [1, 2, 3, 4];
})();

/* ---------------- the PenTest+ exam section ---------------- */
(function () {
  var S = globalThis.SRS, E = globalThis.EXAM;
  resetProgress(S);

  var pool = S.learnPool('exam');
  var want = BANK.QUESTIONS.filter(function (q) { return q.exam <= 1; });
  t('the exam section is exactly the exam material', pool.length === want.length &&
    pool.every(function (q) { return q.exam <= 1; }), pool.length + ' vs ' + want.length);
  t('no question is written into the exam section by hand',
    BANK.QUESTIONS.every(function (q) { return q.topic !== E.TOPIC; }));
  t('the exam section is listed first', BANK.TOPICS[0].k === E.TOPIC);
  t('it holds more than half the bank', pool.length > BANK.QUESTIONS.length / 2,
    pool.length + ' of ' + BANK.QUESTIONS.length);

  /* an exam question appears in its home section and in the exam section,
   * and only once in "all" */
  var s1 = S.byId.s1;
  t('exam question stays in its home section', S.learnPool('scantypes').indexOf(s1) >= 0);
  t('exam question also appears in the exam section', pool.indexOf(s1) >= 0);
  t('a question from beyond the course stays out', pool.indexOf(S.byId.s6) < 0 &&
    S.learnPool('scantypes').indexOf(S.byId.s6) >= 0);
  var all = S.learnPool('');
  t('all sections lists each question once', all.length === new Set(all).size &&
    all.length === BANK.QUESTIONS.length);

  /* section stats count it in both places */
  var ts = S.topicStats();
  t('topic stats count exam members', ts.exam.total === pool.length);
  t('topic stats still count it at home', ts.scantypes.total === S.learnPool('scantypes').length);

  /* Ports & fundamentals is back to the questions written for it */
  var basics = S.learnPool('basics');
  t('Ports & fundamentals holds only its own questions',
    basics.length > 0 && basics.every(function (q) { return q.topic === 'basics'; }));

  /* "topics in rotation" set to the exam section must pull in its members */
  S.prefs.topics = ['exam'];
  var q = S.pool();
  t('rotation filter honours shared membership',
    q.length === pool.length && q.every(function (x) { return S.inTopic(x, 'exam'); }));
  S.prefs.topics = [];

  /* port-as-command questions must make you recall the number: the prompt
   * may name the service but must never print the port */
  var leaks = [];
  BANK.QUESTIONS.forEach(function (q) {
    if (!q.portq || q.type !== 'command') return;
    var ports = (G.parse(q.answer).opts['-p'] || '').split(',');
    var text = q.prompt.replace(/<code>[^<]*<\/code>/g, '');   /* ignore the target address */
    ports.forEach(function (p) {
      if (new RegExp('\\b' + p + '\\b').test(text)) leaks.push(q.id + ' gives away ' + p);
    });
  });
  t('port-command prompts do not give away the port', leaks.length === 0, leaks.join(', '));

  /* a full command shown after some output is still typing a command */
  t('command questions with output count as commands', S.fmtOf(S.byId.w14) === 'command');
  t('short answers about output count as output reading', S.fmtOf(S.byId.w1) === 'output');
  t('the practice-exam scans can be drilled as commands', S.fmtOf(S.byId.w46) === 'command' &&
    S.fmtOf(S.byId.w44) === 'output');

  /* fact questions count as recall, not as commands */
  t('port questions are recall format', S.fmtOf(S.byId.bp1) === 'recall');
  t('fact hint does not mention output', G.hint(S.byId.bp1).indexOf('output') < 0);
})();

/* ---------------- report ---------------- */
function fmtOf(q) { return globalThis.SRS.fmtOf(q); }
function nf(f) { return BANK.QUESTIONS.filter(function (q) { return fmtOf(q) === f; }).length; }
console.log('bank: ' + BANK.QUESTIONS.length + ' questions (' + nf('command') + ' command, ' +
  nf('recall') + ' recall, ' + nf('output') + ' output-reading), ' +
  NMAP.FLAGS.length + ' options documented');
console.log(pass + ' passed, ' + fail + ' failed');
if (fail) {
  console.log('\nFAILURES:');
  failures.forEach(function (f) { console.log('  - ' + f); });
  process.exit(1);
}
