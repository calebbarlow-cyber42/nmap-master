/* exam.js — what PenTest+ (PT0-003) asks about Nmap, and where that comes from.
 *
 * Every question gets a band from the options, NSE scripts and port numbers
 * its reference answer needs:
 *
 *   0  asked or taught    on the practice exam, taught by a course lesson, or
 *                         the exam objectives name the technique and this is
 *                         Nmap's switch for it
 *   1  around the course  only in the extra context of the course notes, the
 *                         game-day sheets or the Quizlet sets, or the course
 *                         teaches the technique without showing the switch
 *   2  beyond PenTest+    nowhere in the course material: real Nmap, kept for
 *                         CPTS and real engagements
 *
 * A question takes the WORST band among the things it needs, so one option
 * from beyond the course puts the whole command beyond the course.
 *
 * Bands 0 and 1 together are "exam material": they make up the "PenTest+ exam"
 * section, and every mode teaches band 0 first, then 1, then 2.
 *
 * Sources, strongest first (the keys used in the tables below):
 *   p  practice exam    CertMaster untimed practice exam of 2026-11-07, by
 *                       question number. Covers answers, wrong options and PBQs.
 *   c  course lesson    CertMaster Perform (PenTest+ V3) lesson numbers, taken
 *                       from the lesson text in the course notes
 *   o  objective        CompTIA PenTest+ PT0-003 Exam Objectives v3.0
 *   n  notes only       "extra context (not from the course)" in the notes, a
 *                       game-day sheet, a Quizlet set, or a technique the
 *                       course teaches without the Nmap switch
 *
 * Nothing here is a guess about what is likely: if an option is not listed, it
 * is band 2. To promote one, add the evidence. See README, "What gets taught
 * first".
 */
(function (global) {
  'use strict';

  var G = global.GRADER, NMAP = global.NMAP, BANK = global.BANK;

  var BANDS = [
    { k: 0, n: 'asked or taught', chip: 'PenTest+ core', what: 'on the practice exam, taught by a course lesson, or named by the exam objectives' },
    { k: 1, n: 'around the course', chip: 'PenTest+ extra', what: 'in the extra context of the course notes, the game-day sheets or the Quizlet sets' },
    { k: 2, n: 'beyond PenTest+', chip: 'beyond PenTest+', what: 'not in the course material: real Nmap, for CPTS and real engagements' }
  ];

  /* The objectives Nmap serves, as printed in the official document. */
  var OBJECTIVES = [
    { k: '2.1', n: 'Apply information gathering techniques', what: 'TCP/UDP scanning, banner grabbing' },
    { k: '2.2', n: 'Apply enumeration techniques', what: 'OS fingerprinting, service discovery, protocol enumeration, host discovery, DNS, directory, share, local user and WAF enumeration' },
    { k: '2.3', n: 'Modify scripts for reconnaissance and enumeration', what: 'Nmap inside Bash, Python and PowerShell loops' },
    { k: '2.4', n: 'Use the appropriate tools for reconnaissance and enumeration', what: 'Nmap, Nmap Scripting Engine (NSE)' },
    { k: '3.1', n: 'Conduct vulnerability discovery', what: 'network scans: TCP/UDP scan, stealth scans; ICS assessment' },
    { k: '3.2', n: 'Analyze output from reconnaissance, scanning and enumeration', what: 'scan completeness, troubleshooting scan configurations' },
    { k: '4.2', n: 'Perform network attacks using the appropriate tools', what: 'Nmap, NSE' },
    { k: '5.2', n: 'Move laterally throughout the environment', what: 'service discovery: SMB, RDP/VNC, SSH, LDAP, RPC, FTP, Telnet, HTTP/HTTPS, WinRM' }
  ];

  /* How the practice exam used Nmap. This is the best evidence there is for
   * the shape of the real questions: none of them asked for a command typed
   * from scratch. */
  var PRACTICE = [
    { q: 'Q3', kind: 'PBQ: read the output', result: '8 of 9',
      what: 'Two Nmap scans on screen: name the NSE script that produced each (http-headers, rdp-enum-encryption), identify the service, choose the option that saves XML (-oX).' },
    { q: 'Q6', kind: 'which switch', result: 'correct',
      what: 'Which switch fingerprints a service and its version? -sV. Wrong options: -PA, -sU, -PS.' },
    { q: 'Q19', kind: 'which switch', result: 'correct',
      what: 'Which switch scans specific ports? -p. Wrong options: -sV, -O, -sU.' },
    { q: 'Q14', kind: 'Nmap in the scenario', result: 'missed',
      what: 'A tester has used Nmap with the http-enum script; pick the next tools (WPScan, forced browsing, SpiderFoot).' },
    { q: 'Q15', kind: 'Nmap as a wrong option', result: 'correct',
      what: 'krb5-enum-users offered for username enumeration; theHarvester was right, because the task was OSINT.' },
    { q: 'Q42', kind: 'Nmap as a wrong option', result: 'correct',
      what: 'nmap -sV --script=banner offered for one web server; curl -I was the best answer.' },
    { q: 'Q59', kind: 'Nmap as a wrong option', result: 'missed',
      what: 'nmap -A offered for finding hidden web directories; Dirb with a wordlist was right.' }
  ];

  /* ---------------- options ---------------- */
  var FLAGS = {
    /* scan types */
    '-sS': { c: ['3.2.7', '4.1.6'], o: ['3.1'] },
    '-sT': { c: ['3.1.7', '3.2.1', '3.2.7'], o: ['3.1'] },
    '-sU': { p: ['Q6', 'Q19'], c: ['3.1.7', '3.2.1'], o: ['2.1', '3.1'] },
    '-sA': { c: ['3.1.7', '3.2.1'] },
    '-sX': { c: ['3.1.7', '3.2.1', '3.2.7', '7.1.10'], o: ['3.1'] },
    '-sF': { c: ['3.2.7'], o: ['3.1'] },
    '-sN': { c: ['3.2.7'], o: ['3.1'] },
    '-sO': { c: ['3.2.6'], o: ['2.2'] },
    '-sI': { n: ['game-day sheet: Port States'] },

    /* host discovery. Lesson 3.2.2 Host Discovery is not in the notes; the
     * practice exam shows it teaches -PS and -PA. The three probes below sit
     * in the same family and are kept one band down until the lesson is seen. */
    '-sn': { o: ['2.2'], n: ['1.4.1', '3.1.13', '5.2.1', 'Quizlet set 4'] },
    '-Pn': { o: ['2.2', '3.2'], n: ['game-day sheet: Default Scan Types', 'Quizlet set 4'] },
    '-PS': { p: ['Q6'] },
    '-PA': { p: ['Q6'] },
    '-PE': { n: ['same family as -PS and -PA; lesson 3.2.2 is not in the notes'] },
    '-PU': { n: ['same family as -PS and -PA; lesson 3.2.2 is not in the notes'] },
    '-PR': { n: ['same family as -PS and -PA; lesson 3.2.2 is not in the notes'] },

    /* targets and ports */
    '-iL': { n: ['3.1.13'] },
    '-6': { n: ['3.2.6'] },
    '-p': { p: ['Q19'], c: ['3.2.1', '1.4.2'] },
    '-F': { n: ['game-day sheet: Default Scan Types'] },
    '--top-ports': { n: ['3.2.1', '3.2.7'] },
    '-r': { n: ['3.2.7'] },

    /* service and OS detection */
    '-sV': { p: ['Q6', 'Q19', 'Q42'], c: ['3.2.1', '3.2.5', '3.2.7', '3.2.9'], o: ['2.2'] },
    '-O': { p: ['Q19'], c: ['3.2.9'], o: ['2.2'] },
    '-A': { p: ['Q59'], c: ['3.2.7'] },
    '--version-intensity': { n: ['3.2.7'] },
    '--version-all': { n: ['3.2.7'] },
    '--osscan-guess': { n: ['3.2.9'] },
    '--osscan-limit': { n: ['3.2.9'] },
    '--traceroute': { n: ['3.2.7'] },

    /* NSE */
    '-sC': { o: ['2.4', '4.2'], n: ['3.2.3', 'Quizlet set 2'] },
    '--script': { p: ['Q3', 'Q14', 'Q15', 'Q42'], c: ['3.2.3'], o: ['2.4', '4.2'] },
    '--script-args': { c: ['3.2.3'] },
    '--script-help': { n: ['3.2.3'] },
    '--script-updatedb': { n: ['3.2.3'] },

    /* timing */
    '-T': { c: ['3.1.7', '3.2.1', '1.4.2'] },
    '--host-timeout': { c: ['3.1.7', '3.2.1'] },
    '--min-rate': { n: ['3.2.1', '3.2.7'] },
    '--max-rate': { n: ['3.2.1'] },
    '--max-retries': { n: ['3.2.1'] },
    '--scan-delay': { n: ['3.2.1', '3.2.7'] },

    /* evasion: lesson 7.1.10 teaches the techniques with Scapy and hping3,
     * not with these switches */
    '-f': { n: ['3.2.7', '7.1.10 (fragmentation)'] },
    '-D': { n: ['3.2.7'] },
    '--source-port': { n: ['7.1.10 (source-port manipulation)'] },
    '--ttl': { n: ['7.1.10 (TTL manipulation)'] },
    '--ip-options': { n: ['7.1.10 (source routing)'] },
    '--randomize-hosts': { n: ['3.2.7'] },

    /* output */
    '-oN': { c: ['3.3.4'] },
    '-oX': { p: ['Q3'], c: ['3.3.4'] },
    '-oG': { c: ['3.3.4', '5.2.3'] },
    '-oS': { c: ['3.3.4'] },
    '-oA': { c: ['3.3.4'] },
    '-v': { c: ['3.2.9'] },
    '--open': { c: ['1.4.2'] },
    '--resume': { n: ['3.3.4'] }
  };

  /* ---------------- NSE scripts and categories ---------------- */
  var SCRIPTS = {
    'default': { o: ['2.4'], n: ['3.2.3'] },
    'vuln': { c: ['3.2.3'] },
    'malware': { c: ['3.2.3'] },
    'discovery': { c: ['3.2.3'] },
    'safe': { n: ['3.2.3'] },
    'intrusive': { n: ['3.2.3'] },
    'banner': { p: ['Q42'], c: ['3.2.5'] },
    'http-enum': { p: ['Q14'], c: ['3.4.10'], o: ['2.2'] },
    'http-headers': { p: ['Q3'] },
    'rdp-enum-encryption': { p: ['Q3'] },
    'krb5-enum-users': { p: ['Q15'] },
    'smb-enum-shares': { c: ['3.4.6'], o: ['2.2'] },
    'dns-random-srcport': { c: ['3.2.3'] },
    'http-title': { c: ['3.2.3'] },
    'ssh-hostkey': { c: ['3.2.3'] },
    'targets-sniffer': { c: ['3.2.3'] },
    'dns-brute': { c: ['3.2.8'], o: ['2.2'] },
    'dns-zone-transfer': { c: ['3.2.8'], o: ['2.2'] },
    'dns-nsec-enum': { c: ['3.2.8'], o: ['2.2'] },
    'modbus-discover': { c: ['3.4.9'], o: ['3.1'] },
    's7-enumerate': { c: ['3.4.9'], o: ['3.1'] },
    's7-info': { n: ['3.4.9'] },
    'http-waf-detect': { n: ['3.4.7'] },
    'http-waf-fingerprint': { n: ['3.4.7'] },
    'smb-os-discovery': { n: ['3.2.3'] },
    'smb-enum-users': { n: ['3.2.3'] },
    'smb-protocols': { n: ['4.1.14'] },
    'smb-vuln-ms17-010': { n: ['4.2.1 and 5.1 (MS17-010, EternalBlue)'] },
    'ssh-brute': { n: ['3.2.3'] },
    'ftp-anon': { n: ['3.2.3'] },
    'vulners': { n: ['3.2.3'] },
    'ssl-cert': { n: ['3.1.9'] },
    'ssl-enum-ciphers': { n: ['5.1'] }
  };
  /* "ftp-*": the quoted wildcard is the course's own example */
  var WILDCARD = { c: ['3.2.3'] };
  /* "vuln and not dos", "default and safe": boolean expressions */
  var EXPRESSION = { n: ['3.2.3'] };

  /* ---------------- port numbers ----------------
   * Only for the questions that make you recall the number (q.portq). */
  var PORTS = {
    21: { c: ['3.2.7'], o: ['5.2'] },
    22: { o: ['5.2'] },
    23: { o: ['5.2'] },
    25: { c: ['3.2.1', '3.2.3'] },
    53: { c: ['3.2.1', '3.2.8'] },
    69: { n: ['3.2.1'] },
    80: { c: ['3.4.10'], o: ['5.2'] },
    88: { n: ['Kerberos: krb5-enum-users was on the practice exam (Q15)'] },
    110: { c: ['3.2.1', '3.2.3'] },
    123: { n: ['3.2.1'] },
    135: { c: ['3.2.3', '3.2.9'], o: ['5.2'] },
    139: { c: ['3.4.6', '3.2.3'] },
    161: { n: ['3.1.7', '3.2.1', 'Quizlet set 4'] },
    389: { o: ['5.2'] },
    443: { c: ['3.2.1', '3.4.10'], o: ['5.2'] },
    445: { c: ['3.4.6'], o: ['5.2'] },
    502: { n: ['3.4.9'] },
    2049: { c: ['3.4.6'] },
    3306: { n: ['3.2.5'] },
    3389: { p: ['Q3'], o: ['5.2'] },
    5900: { o: ['5.2'] },
    5985: { o: ['5.2'], n: ['7.3.2'] }
  };

  /* ---------------- facts ----------------
   * Short answers that are not an option: what a reply means, a default, a
   * name, something read out of scan output. Grouped by what you have to know. */
  var FACTS = [
    { what: 'what a TCP reply means: SYN/ACK open, RST closed, silence filtered',
      ids: ['w1', 'w29', 'bc1', 'bc2', 'bc3', 'bc4', 'bc10', 'bc11'], c: ['3.2.7', '3.1.7'] },
    { what: 'what a UDP reply means',
      ids: ['w9', 'w10', 'bc5', 'bc6', 'bc28'], c: ['3.1.7', '3.2.1'] },
    { what: 'the ACK scan reports filtered or unfiltered, never open',
      ids: ['w8'], c: ['3.1.7', '3.2.1'] },
    { what: 'FIN, NULL and Xmas scans',
      ids: ['bc20', 'bc37'], c: ['3.2.7', '3.1.7'] },
    { what: 'counting live hosts in a sweep',
      ids: ['w12'], c: ['1.4.1', '5.2.1'], o: ['2.2'] },
    { what: 'reading OS detection output',
      ids: ['w21', 'w23'], c: ['3.2.9'] },
    { what: 'reading the SERVICE and VERSION columns',
      ids: ['w30', 'w40', 'w45', 'w48'], p: ['Q3'], c: ['3.2.5', '3.2.7'] },
    { what: 'naming the NSE script from its output',
      ids: ['w44', 'w47', 'w50'], p: ['Q3', 'Q14'] },
    { what: 'reading http-enum results',
      ids: ['w35'], p: ['Q14'], c: ['3.4.10'] },
    { what: 'reading greppable output',
      ids: ['w25'], c: ['3.3.4', '5.2.3'] },
    { what: 'timing templates by purpose',
      ids: ['bc14', 'bc34', 'bc35', 'bc36'], c: ['3.1.7', '3.2.1'] },
    { what: 'XML is the format other tools import',
      ids: ['bc23'], p: ['Q3'], c: ['3.3.4'] },
    { what: 'how NSE is organised: Lua, .nse files, the scripts folder, categories, newtargets',
      ids: ['bc24', 'bc25', 'bc29', 'bc30', 'bc31', 'bc32'], c: ['3.2.3'] },
    { what: 'ICS scripts',
      ids: ['bc33'], c: ['3.4.9'] },

    { what: 'the six port states, and which scan reports the rare ones',
      ids: ['bc7', 'bc8'], n: ['game-day sheet: Port States'] },
    { what: 'the default is the top 1,000 ports',
      ids: ['w2', 'bc9'], n: ['3.2.1'] },
    { what: 'timing template names',
      ids: ['bc15', 'bc16', 'bc17'], n: ['3.1.7', 'game-day sheet: Timing Templates'] },
    { what: 'what -sC runs',
      ids: ['bc19'], n: ['3.2.3'] },
    { what: 'FIN, NULL and Xmas scans against Windows',
      ids: ['bc21'], n: ['3.2.7', '7.1.10'] },
    { what: 'the three files -oA writes',
      ids: ['bc22'], n: ['3.3.4'] },
    { what: 'TTL as an operating-system tell',
      ids: ['w6'], n: ['3.2.9'] },
    { what: 'a trailing ? means nmap is not sure of the service',
      ids: ['w32'], n: ['3.2.5'] },
    { what: 'reading a traceroute',
      ids: ['w34'], n: ['3.2.7'] },
    { what: 'reading a packet trace',
      ids: ['w27'], n: ['3.2.7'] },
    { what: 'reading ftp-anon results',
      ids: ['w36', 'w37', 'w52'], n: ['3.2.3'] },
    { what: 'reading smb-os-discovery results',
      ids: ['w38', 'w39', 'w51'], n: ['3.2.3'] },
    { what: 'MS17-010 (EternalBlue)',
      ids: ['w17', 'w18'], n: ['4.2.1', '5.1'] },
    { what: 'reading ssl-enum-ciphers results',
      ids: ['w19', 'w20'], n: ['5.1'] }
  ];
  var FACT_OF = {};
  FACTS.forEach(function (f) { f.ids.forEach(function (id) { FACT_OF[id] = f; }); });

  /* ---------------- banding ---------------- */
  function evBand(e) { return !e ? 2 : (e.p || e.c || e.o) ? 0 : 1; }

  function canon(f) { return NMAP.ALIAS[f] || f; }

  function scriptNeeds(val) {
    var v = String(val || '').toLowerCase().replace(/^["']|["']$/g, '');
    if (/\s(and|or)\s|(^|\s)not\s/.test(v)) return [{ what: 'a script expression ("' + v + '")', ev: EXPRESSION }];
    return v.split(',').map(function (s) { return s.trim(); }).filter(Boolean).map(function (name) {
      if (name.indexOf('*') >= 0) return { what: 'the script wildcard "' + name + '"', ev: WILDCARD };
      return { what: 'the ' + name + ' script', ev: SCRIPTS[name] };
    });
  }

  function portNeeds(val) {
    return String(val || '').split(',').map(function (p) {
      var n = parseInt(String(p).replace(/^[UT]:/i, ''), 10);
      return isNaN(n) ? null : { what: 'port ' + n, ev: PORTS[n] };
    }).filter(Boolean);
  }

  /* everything a question makes you know, each with its evidence */
  function needs(q) {
    var out = [];
    if (q.type === 'command') {
      var p = G.parse(q.answer);
      var optional = (q.optional || []).map(canon);
      p.order.forEach(function (flag) {
        if (optional.indexOf(flag) >= 0) return;
        out.push({ what: flag, ev: FLAGS[flag] });
        var val = p.opts[flag];
        if (flag === '--script') out = out.concat(scriptNeeds(val));
        if (flag === '-p' && val != null) {
          if (/[UT]:/i.test(val)) out.push({ what: 'U: and T: port prefixes', ev: { n: ['3.2.1'] } });
          else if (/[a-z]/i.test(val)) out.push({ what: 'ports by service name', ev: null });
          if (/(^|,)-\d|\d-(,|$)/.test(val)) out.push({ what: 'open-ended port ranges', ev: null });
          if (q.portq) out = out.concat(portNeeds(val));
        }
      });
      return out;
    }
    if (q.type === 'recall') {
      var f = canon(String(q.answer).split(' ')[0]);
      return [{ what: f, ev: FLAGS[f] }];
    }
    if (q.portq) {
      var m = /^\d+$/.test(q.answer) ? q.answer : (/\b(\d{2,5})\b/.exec(q.prompt) || [])[1];
      return portNeeds(m);
    }
    var fact = FACT_OF[q.id];
    return [{ what: fact ? fact.what : 'this fact', ev: fact || null }];
  }

  function band(q) {
    var b = 0;
    needs(q).forEach(function (x) { b = Math.max(b, evBand(x.ev)); });
    return b;
  }

  /* one line for the feedback card: why this question sits where it does */
  function srcText(e) {
    var parts = [];
    if (e.p) parts.push('practice exam ' + e.p.join(', '));
    if (e.c) parts.push('lesson' + (e.c.length > 1 ? 's ' : ' ') + e.c.join(', '));
    if (e.o) parts.push('objective' + (e.o.length > 1 ? 's ' : ' ') + e.o.join(', '));
    if (!parts.length && e.n) parts.push('notes only: ' + e.n.join(', '));
    return parts.join(' · ');
  }

  function why(q) {
    var list = needs(q), b = band(q);
    var worst = list.filter(function (x) { return evBand(x.ev) === b; });
    if (b === 2) {
      return 'Beyond PenTest+: ' + worst.map(function (x) { return x.what; }).join(', ') +
        (worst.length === 1 ? ' is' : ' are') + ' not in the course material.';
    }
    /* say what holds it in its band, strongest evidence first */
    worst.sort(function (x, y) {
      function rank(e) { return e.p ? 0 : e.c ? 1 : e.o ? 2 : 3; }
      return rank(x.ev) - rank(y.ev);
    });
    var seen = {}, bits = [];
    worst.forEach(function (x) {
      if (seen[x.what] || bits.length >= 3) return;
      seen[x.what] = 1;
      bits.push(x.what + ' (' + srcText(x.ev) + ')');
    });
    return (b === 0 ? 'PenTest+ core: ' : 'PenTest+ extra: ') + bits.join('; ') + '.';
  }

  /* ---------------- stamp the bank ---------------- */
  var EXAM_TOPIC = 'exam';
  BANK.QUESTIONS.forEach(function (q) {
    q.exam = band(q);
    /* the PenTest+ exam section is exactly the exam material, wherever it lives */
    if (q.exam <= 1) q.also = (q.also || []).concat([EXAM_TOPIC]);
  });

  function flagBand(f) { return evBand(FLAGS[canon(f)]); }

  global.EXAM = {
    BANDS: BANDS, OBJECTIVES: OBJECTIVES, PRACTICE: PRACTICE,
    FLAGS: FLAGS, SCRIPTS: SCRIPTS, PORTS: PORTS, FACTS: FACTS,
    TOPIC: EXAM_TOPIC,
    evBand: evBand, needs: needs, band: band, why: why, flagBand: flagBand,
    isExam: function (q) { return q.exam <= 1; }
  };
})(typeof window !== 'undefined' ? window : globalThis);
