/* questions.js — the drill bank.
 *
 * type     'command' = scenario, you type the whole nmap command
 *          'recall'  = you type the single option that does the job
 * diff     1 easy .. 4 expert. How hard the command is to get right; it says
 *          nothing about whether PenTest+ asks for it. That is the exam band,
 *          which js/exam.js works out from the options the answer needs.
 * answer   the reference command
 * accept   alternative commands that are equally right (the grader already
 *          handles alias/order/equivalence, so this is only for genuinely
 *          different approaches)
 * optional options present in `answer` that are not graded
 * forbidden options that make the answer wrong for this scenario
 *
 * Adding your own: append to QUESTIONS with a unique id and reload the page.
 */
(function (global) {
  'use strict';

  var TOPICS = [
    /* Not a home section: no question is written into it. js/exam.js fills it
     * with every question whose answer needs only what PenTest+ asks for. */
    { k: 'exam', n: 'PenTest+ exam' },
    { k: 'basics', n: 'Ports & fundamentals' },
    { k: 'discovery', n: 'Host discovery' },
    { k: 'scantypes', n: 'Scan types' },
    { k: 'ports', n: 'Port selection' },
    { k: 'detection', n: 'Service & OS detection' },
    { k: 'nse', n: 'NSE scripts' },
    { k: 'timing', n: 'Timing & performance' },
    { k: 'evasion', n: 'Firewall / IDS evasion' },
    { k: 'output', n: 'Output & verbosity' },
    { k: 'misc', n: 'Targets & misc' },
    { k: 'methodology', n: 'Full-engagement combos' },
    { k: 'reading', n: 'Reading scan output' }
  ];

  function C(id, topic, diff, prompt, answer, explain, extra) {
    var q = { id: id, type: 'command', topic: topic, diff: diff, prompt: prompt, answer: answer, explain: explain };
    if (extra) for (var k in extra) q[k] = extra[k];
    return q;
  }
  function R(id, topic, diff, prompt, answer, explain, extra) {
    var q = { id: id, type: 'recall', topic: topic, diff: diff, prompt: prompt, answer: answer, explain: explain };
    if (extra) for (var k in extra) q[k] = extra[k];
    return q;
  }
  /* short answer: a word, name or number read out of scan output */
  function S(id, topic, diff, prompt, answer, explain, extra) {
    var q = { id: id, type: 'short', topic: topic, diff: diff, prompt: prompt, answer: answer, explain: explain };
    if (extra) for (var k in extra) q[k] = extra[k];
    return q;
  }
  function lines() { return Array.prototype.slice.call(arguments).join('\n'); }

  /* Scan output shared by several questions, so one block can be read from
   * more than one angle. Written as real nmap output, not paraphrased. */
  var OUT = {};

  OUT.syn = lines(
    'Nmap scan report for 10.10.10.5',
    'Host is up (0.021s latency).',
    'Not shown: 997 closed tcp ports (reset)',
    'PORT    STATE    SERVICE',
    '22/tcp  open     ssh',
    '80/tcp  open     http',
    '445/tcp filtered microsoft-ds',
    '',
    'Nmap done: 1 IP address (1 host up) scanned in 4.82 seconds');

  OUT.reason = lines(
    'Nmap scan report for 10.10.10.5',
    'Host is up, received echo-reply ttl 63 (0.019s latency).',
    'PORT   STATE    SERVICE REASON',
    '22/tcp open     ssh     syn-ack ttl 64',
    '25/tcp filtered smtp    admin-prohibited from 10.10.10.1',
    '80/tcp filtered http    no-response');

  OUT.ack = lines(
    'Nmap scan report for 10.10.10.5',
    'Host is up (0.020s latency).',
    'PORT    STATE      SERVICE',
    '22/tcp  unfiltered ssh',
    '80/tcp  unfiltered http',
    '443/tcp filtered   https');

  OUT.udp = lines(
    'Nmap scan report for 10.10.10.5',
    'Host is up (0.021s latency).',
    'PORT    STATE         SERVICE',
    '53/udp  open          domain',
    '161/udp open|filtered snmp',
    '500/udp closed        isakmp');

  OUT.sweep = lines(
    'Nmap scan report for 10.10.10.1',
    'Host is up (0.00042s latency).',
    'MAC Address: 00:50:56:C0:00:08 (VMware)',
    'Nmap scan report for 10.10.10.5',
    'Host is up (0.00038s latency).',
    'MAC Address: 00:0C:29:4B:1A:77 (VMware)',
    'Nmap scan report for 10.10.10.20',
    'Host is up (0.00051s latency).',
    'MAC Address: 00:0C:29:9E:3F:11 (VMware)',
    'Nmap done: 256 IP addresses (3 hosts up) scanned in 2.84 seconds');

  OUT.versions = lines(
    'Nmap scan report for 10.10.10.5',
    'PORT    STATE SERVICE     VERSION',
    '21/tcp  open  ftp         vsftpd 2.3.4',
    '22/tcp  open  ssh         OpenSSH 4.7p1 Debian 8ubuntu1 (protocol 2.0)',
    '139/tcp open  netbios-ssn Samba smbd 3.X - 4.X (workgroup: WORKGROUP)',
    '445/tcp open  netbios-ssn Samba smbd 3.X - 4.X (workgroup: WORKGROUP)',
    'Service Info: OS: Unix');

  OUT.ms17 = lines(
    'PORT    STATE SERVICE',
    '445/tcp open  microsoft-ds',
    '',
    'Host script results:',
    '| smb-vuln-ms17-010:',
    '|   VULNERABLE:',
    '|   Remote Code Execution vulnerability in Microsoft SMBv1 servers (ms17-010)',
    '|     State: VULNERABLE',
    '|     IDs:  CVE:CVE-2017-0143',
    '|     Risk factor: HIGH');

  OUT.ssl = lines(
    'PORT    STATE SERVICE',
    '443/tcp open  https',
    '| ssl-enum-ciphers:',
    '|   TLSv1.0:',
    '|     ciphers:',
    '|       TLS_RSA_WITH_3DES_EDE_CBC_SHA (rsa 2048) - C',
    '|     cipher preference: server',
    '|   TLSv1.2:',
    '|     ciphers:',
    '|       TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (secp256r1) - A',
    '|     cipher preference: server',
    '|_  least strength: C');

  OUT.osguess = lines(
    'Warning: OSScan results may be unreliable because we could not find',
    'at least 1 open and 1 closed port',
    'Device type: general purpose|firewall',
    'Running (JUST GUESSING): Linux 3.X|4.X (88%)',
    'No exact OS matches for host (test conditions non-ideal).',
    'Network Distance: 2 hops');

  OUT.grep = lines(
    '# Nmap 7.94 scan initiated Fri Mar 14 10:22:01 2025 as: nmap -oG scan.gnmap 10.10.10.5',
    'Host: 10.10.10.5 ()\tStatus: Up',
    'Host: 10.10.10.5 ()\tPorts: 22/open/tcp//ssh///, 80/open/tcp//http///, 443/closed/tcp//https///');

  OUT.trace = lines(
    'SENT (0.0421s) TCP 10.10.14.3:46521 > 10.10.10.5:22 S ttl=52 id=29172 iplen=44 seq=1726388434',
    'RCVD (0.0634s) TCP 10.10.10.5:22 > 10.10.14.3:46521 SA ttl=64 id=0 iplen=44 seq=1163412384',
    'SENT (0.0635s) TCP 10.10.14.3:46521 > 10.10.10.5:22 R ttl=52 id=29173 iplen=40');

  OUT.down = lines(
    'Starting Nmap 7.94 ( https://nmap.org ) at 2025-03-14 10:22 UTC',
    'Note: Host seems down. If it is really up, but blocking our ping probes, try -Pn',
    'Nmap done: 1 IP address (0 hosts up) scanned in 3.08 seconds');

  OUT.wall = lines(
    'Nmap scan report for 10.10.10.5',
    'Host is up (0.023s latency).',
    'Not shown: 65532 filtered tcp ports (no-response)',
    'PORT     STATE SERVICE',
    '22/tcp   open  ssh',
    '80/tcp   open  http',
    '3389/tcp open  ms-wbt-server');

  OUT.allfilt = lines(
    'Nmap scan report for 10.10.10.5',
    'Host is up (0.021s latency).',
    'All 1000 scanned ports on 10.10.10.5 are in ignored states.',
    'Not shown: 1000 filtered tcp ports (no-response)');

  OUT.winrm = lines(
    'Nmap scan report for 10.10.10.5',
    'PORT     STATE SERVICE       VERSION',
    '5985/tcp open  wsman',
    '8443/tcp open  ssl/https-alt?');

  OUT.traceroute = lines(
    'TRACEROUTE (using port 443/tcp)',
    'HOP RTT      ADDRESS',
    '1   0.98 ms  10.10.14.1',
    '2   21.43 ms 10.10.10.5');

  OUT.httpenum = lines(
    'PORT   STATE SERVICE',
    '80/tcp open  http',
    '| http-enum:',
    '|   /admin/: Possible admin folder',
    '|   /backup/: Backup folder w/ directory listing',
    '|_  /login.php: Possible admin folder');

  OUT.ftpanon = lines(
    'PORT   STATE SERVICE VERSION',
    '21/tcp open  ftp     vsftpd 3.0.3',
    '| ftp-anon: Anonymous FTP login allowed (FTP code 230)',
    '|_-rw-r--r--    1 0        0           10261 Mar 14  2025 backup.sql');

  OUT.smbos = lines(
    'Host script results:',
    '| smb-os-discovery:',
    '|   OS: Windows Server 2016 Standard 14393 (Windows Server 2016 Standard 6.3)',
    '|   Computer name: DC01',
    '|   NetBIOS computer name: DC01',
    '|   Domain name: corp.local',
    '|   Forest name: corp.local',
    '|_  System time: 2025-03-14T10:24:11+00:00');

  OUT.squid = lines(
    'PORT     STATE SERVICE    VERSION',
    '8080/tcp open  http-proxy Squid http proxy 4.10',
    '|_http-server-header: squid/4.10');

  OUT.retries = lines(
    'Warning: 10.10.10.5 giving up on port because retransmission cap hit (1).');

  OUT.hosttimeout = lines(
    'Skipping host 10.10.10.77 due to host timeout');

  /* The next two are the scans from the practice exam's Nmap question: the
   * job there was to name the script, identify the service and pick the
   * option that saves the result. */
  OUT.httphdr = lines(
    'Nmap scan report for 192.168.2.15',
    'Host is up (0.045s latency).',
    'PORT    STATE SERVICE  VERSION',
    '22/tcp  open  ssh      OpenSSH 8.2p1 Ubuntu 4ubuntu0.5 (Ubuntu Linux; protocol 2.0)',
    '80/tcp  open  http     Apache httpd 2.4.41 ((Ubuntu))',
    '| http-headers:',
    '|   Date: Sun, 15 Sep 2024 12:34:56 GMT',
    '|   Server: Apache/2.4.41 (Ubuntu)',
    '|   Content-Length: 612',
    '|   Content-Type: text/html',
    '|   Connection: close',
    '|_  (Request type: HEAD)',
    '443/tcp open  ssl/http Apache httpd 2.4.41 ((Ubuntu))');

  OUT.rdpenc = lines(
    'Nmap scan report for 192.168.2.20',
    'Host is up (0.032s latency).',
    'PORT     STATE SERVICE       VERSION',
    '3389/tcp open  ms-wbt-server Microsoft Terminal Services',
    '| rdp-enum-encryption:',
    '|   Security layer',
    '|     CredSSP (NLA): SUCCESS',
    '|     CredSSP with Early User Auth: SUCCESS',
    '|   RDP Encryption level: Client Compatible',
    '|     40-bit RC4: SUCCESS',
    '|     56-bit RC4: SUCCESS',
    '|     128-bit RC4: SUCCESS',
    '|_    FIPS 140-1: SUCCESS');

  OUT.proto = lines(
    'Nmap scan report for 10.10.10.5',
    'Host is up (0.020s latency).',
    'Not shown: 252 closed n/a protocols (proto-unreach)',
    'PROTOCOL STATE         SERVICE',
    '1        open          icmp',
    '6        open          tcp',
    '17       open|filtered udp',
    '47       open|filtered gre');

  var QUESTIONS = [

    /* ================= HOST DISCOVERY ================= */
    C('d1', 'discovery', 1,
      'You have been handed the in-scope range <code>10.10.10.0/24</code>. Before you touch a single port, produce a list of the hosts that are actually alive.',
      'nmap -sn 10.10.10.0/24',
      '<code>-sn</code> is host discovery with the port scan switched off. It was <code>-sP</code> before nmap 5 and that spelling still works. Without <code>-sn</code> nmap would also scan the top 1000 ports on every live host.'),

    C('d2', 'discovery', 2,
      'Scope validation: you want to see every address in <code>10.10.10.0/24</code> and its reverse-DNS name, without sending one packet to the targets themselves.',
      'nmap -sL 10.10.10.0/24',
      'The list scan <code>-sL</code> only does DNS lookups and prints what it would scan. Nothing is sent to the hosts, which makes it the right way to sanity-check a scope document (or to spot that /24 was really meant to be a /25).'),

    C('d3', 'discovery', 1,
      'Host <code>10.10.10.5</code> is alive, but it silently drops ICMP, so nmap calls it down and skips it. Scan it anyway.',
      'nmap -Pn 10.10.10.5',
      '<code>-Pn</code> skips host discovery entirely and treats every target as up. On modern, firewalled networks this is the single most common reason a scan appears to find "nothing". Old spellings <code>-P0</code> and <code>-PN</code> still work.'),

    C('d4', 'discovery', 1,
      'Your 400 in-scope addresses are listed one per line in <code>targets.txt</code>. Scan them all with default settings.',
      'nmap -iL targets.txt',
      '<code>-iL</code> reads targets from a file. It accepts hostnames, single IPs, CIDR ranges and octet ranges, and comments starting with <code>#</code>.'),

    C('d5', 'discovery', 2,
      'You are plugged into the <code>192.168.1.0/24</code> office LAN. Run the fastest and most reliable live-host sweep available on a local segment, with no port scan.',
      'nmap -sn -PR 192.168.1.0/24',
      'On a local ethernet segment ARP cannot be firewalled off — a host that answers ARP is up, full stop. <code>-PR</code> forces ARP ping. Nmap already does this automatically on-link, so the explicit flag matters mostly when you want to be certain, or in exam answers.'),

    C('d6', 'discovery', 2,
      'ICMP is filtered at the border but 80 and 443 are reachable. Find the live hosts in <code>10.10.10.0/24</code> using TCP SYN probes to those two ports — and still no port scan.',
      'nmap -sn -PS80,443 10.10.10.0/24',
      '<code>-PS</code> sends a bare SYN for discovery; a SYN/ACK or a RST both prove the host exists. The port list attaches directly to the flag with no space: <code>-PS80,443</code>.'),

    C('d7', 'discovery', 3,
      'A stateless ACL drops inbound SYNs but lets ACKs through. Use that to discover live hosts in <code>10.10.10.0/24</code> on port 80, with no port scan.',
      'nmap -sn -PA80 10.10.10.0/24',
      '<code>-PA</code> sends an ACK with no prior handshake. A real stack answers RST, which proves the host is up. Stateful firewalls drop unsolicited ACKs, so <code>-PS</code> and <code>-PA</code> are worth trying as a pair.'),

    C('d8', 'discovery', 3,
      'Try all three ICMP discovery probe types — echo, timestamp and address mask — against <code>10.10.10.0/24</code>, with no port scan.',
      'nmap -sn -PE -PP -PM 10.10.10.0/24',
      '<code>-PE</code> is the familiar echo request. <code>-PP</code> (timestamp) and <code>-PM</code> (address mask) are often forgotten in firewall rules written only to block pings, which makes them useful when echo is dropped.'),

    C('d9', 'discovery', 2,
      'Discover live hosts in <code>10.10.10.0/24</code> with a UDP probe to port 53, no port scan.',
      'nmap -sn -PU53 10.10.10.0/24',
      '<code>-PU</code> sends a UDP packet; an ICMP port-unreachable coming back proves the host is alive. Aiming at a closed port is deliberate — a listening service might not reply at all.'),

    C('d10', 'discovery', 2,
      'Scan <code>10.10.10.0/24</code> but leave the gateway <code>10.10.10.1</code> and <code>10.10.10.254</code> untouched — they are explicitly out of scope.',
      'nmap 10.10.10.0/24 --exclude 10.10.10.1,10.10.10.254',
      '<code>--exclude</code> takes a comma-separated list of hosts, ranges or CIDR blocks. Scanning out-of-scope hosts is the fastest way to end an engagement badly, so build the habit.'),

    C('d11', 'discovery', 2,
      'The client sent an out-of-scope list in <code>oos.txt</code>. Scan <code>10.10.10.0/24</code> while honouring that exclusion file.',
      'nmap 10.10.10.0/24 --excludefile oos.txt',
      '<code>--excludefile</code> is the file form of <code>--exclude</code>. Note the asymmetry worth memorising: targets in come from <code>-iL</code>, exclusions come from <code>--excludefile</code>.'),

    C('d12', 'discovery', 2,
      'Your /24 sweep is crawling because nmap does a reverse lookup on every address. Repeat the ping sweep of <code>10.10.10.0/24</code> with DNS resolution switched off.',
      'nmap -sn -n 10.10.10.0/24',
      '<code>-n</code> disables all DNS resolution and is often the single biggest speed win on a large sweep. Its opposite, <code>-R</code>, forces reverse lookups even on hosts that appear down.'),

    C('d13', 'discovery', 3,
      'You are on the local segment, but you want to test whether the hosts answer IP-level probes rather than letting nmap short-circuit to ARP. Ping-sweep <code>192.168.1.0/24</code> with ARP discovery disabled.',
      'nmap -sn --disable-arp-ping 192.168.1.0/24',
      'Nmap silently prefers ARP on-link because it is faster and more reliable. <code>--disable-arp-ping</code> forces the IP-layer probes instead, which is how you test what a host-based firewall actually does with ICMP.'),

    C('d14', 'discovery', 3,
      'Find 100 random hosts on the internet with port 80 open.',
      'nmap -iR 100 -p 80',
      '<code>-iR</code> generates random public addresses instead of taking a target list — <code>-iR 0</code> never stops. Only ever point this at systems you are authorised to touch.',
      { optional: ['--open'] }),

    C('d15', 'discovery', 3,
      'Discover live hosts in <code>10.10.10.0/24</code> using SCTP INIT probes to port 80, no port scan.',
      'nmap -sn -PY80 10.10.10.0/24',
      '<code>-PY</code> is the SCTP INIT ping. SCTP shows up in telecom and some clustering stacks, and firewall rules rarely account for it.'),

    C('d16', 'discovery', 4,
      'Use an IP protocol ping with ICMP (1) and IGMP (2) to find live hosts in <code>10.10.10.0/24</code>, no port scan.',
      'nmap -sn -PO1,2 10.10.10.0/24',
      '<code>-PO</code> takes IP protocol numbers, not ports, and defaults to 1,2,4. Do not confuse it with <code>-O</code> (OS detection) or <code>-oA</code> (output).'),

    C('d17', 'discovery', 2,
      'Reverse DNS must go through the client internal resolvers <code>10.10.10.2</code> and <code>10.10.10.3</code>. Ping-sweep <code>10.10.10.0/24</code> that way.',
      'nmap -sn --dns-servers 10.10.10.2,10.10.10.3 10.10.10.0/24',
      '<code>--dns-servers</code> overrides the resolvers used by nmap parallel resolver. Pointing at the client own DNS often yields far richer internal hostnames than your resolver would.'),

    C('d18', 'discovery', 3,
      'Trace the network path to <code>10.10.10.5</code> as part of a default scan, without turning on the whole aggressive bundle.',
      'nmap --traceroute 10.10.10.5',
      '<code>--traceroute</code> is one of the four things <code>-A</code> switches on, and it can be used alone. Nmap traces backwards from a high TTL, which is usually faster and more accurate than classic traceroute.',
      { forbidden: ['-A'] }),

    /* ================= SCAN TYPES ================= */
    C('s1', 'scantypes', 1,
      'Run the classic stealthy half-open scan against the default 1000 ports of <code>10.10.10.5</code>. You have root.',
      'nmap -sS 10.10.10.5',
      '<code>-sS</code> sends a SYN, reads the reply and sends a RST instead of completing the handshake. It needs raw sockets, so root or Administrator, and it is nmap default whenever it has them.'),

    C('s2', 'scantypes', 2,
      'You are on a pivot box as an unprivileged user with no raw-socket access. Scan the default ports of <code>10.10.10.5</code>.',
      'nmap -sT 10.10.10.5',
      '<code>-sT</code> uses the OS connect() call, so it needs no privileges — and completes the handshake, which lands in every application log. It is the automatic fallback when nmap cannot use raw sockets.'),

    C('s3', 'scantypes', 2,
      'SYN-scan every one of the 65535 TCP ports on <code>10.10.10.5</code>.',
      'nmap -sS -p- 10.10.10.5',
      '<code>-p-</code> is shorthand for <code>-p 1-65535</code>. The default is only the top 1000 ports, so services parked high (3389 is in the 1000, 5985 and 8443 often are not) are missed unless you ask for everything.'),

    C('s4', 'scantypes', 2,
      'Check the 20 most common UDP ports on <code>10.10.10.5</code>.',
      'nmap -sU --top-ports 20 10.10.10.5',
      'UDP scanning is slow because closed ports are proven only by ICMP port-unreachable, which hosts rate-limit. Restricting to the top ports is the standard compromise — DNS, SNMP, TFTP, NTP, NetBIOS and IKE all live there.'),

    C('s5', 'scantypes', 3,
      'You need to map the firewall rule set in front of <code>10.10.10.5</code>: which ports are filtered and which are not. Open versus closed is not the question.',
      'nmap -sA 10.10.10.5',
      'The ACK scan never reports a port open. A RST back means unfiltered, silence or an ICMP admin-prohibited means filtered. That makes it a firewall-mapping tool, and a classic exam distractor against <code>-sS</code>.'),

    C('s6', 'scantypes', 4,
      'The ACK scan reported everything as unfiltered. Try the variant that reads the RST window size and may still tell open from closed on <code>10.10.10.5</code>.',
      'nmap -sW 10.10.10.5',
      '<code>-sW</code> is the ACK scan that inspects the TCP window field in the RST. A few stacks use a non-zero window for open ports, which leaks the state. Where it works it is quietly excellent; on most modern stacks it does not.'),

    C('s7', 'scantypes', 3,
      'Send bare FIN packets to the ports of <code>10.10.10.5</code> to slip past a filter that only inspects SYNs.',
      'nmap -sF 10.10.10.5',
      '<code>-sF</code>, <code>-sN</code> and <code>-sX</code> are the three RFC 793 stealth scans: closed ports must answer RST and open ports must stay silent. They evade naive SYN-only rules but produce nothing useful against Windows, which RSTs everything.'),

    C('s8', 'scantypes', 3,
      'Scan <code>10.10.10.5</code> with FIN, PSH and URG all set at once.',
      'nmap -sX 10.10.10.5',
      'The Xmas scan lights up FIN+PSH+URG. Same RFC 793 logic as <code>-sF</code> and <code>-sN</code>, same blind spot on Windows, and the same tell-tale signature in any decent IDS.'),

    C('s9', 'scantypes', 3,
      'Scan <code>10.10.10.5</code> with a TCP packet that carries no flags at all.',
      'nmap -sN 10.10.10.5',
      'The NULL scan sends a header with every flag clear. Watch the case: <code>-sN</code> is the NULL scan, <code>-sn</code> is a ping sweep. Nmap options are case-sensitive and this pair is a favourite exam trap.'),

    C('s10', 'scantypes', 4,
      'Try the FIN/ACK probe scan against the BSD-derived host <code>10.10.10.5</code>.',
      'nmap -sM 10.10.10.5',
      'The Maimon scan sends FIN/ACK. Per RFC a RST should come back either way, but several BSD-derived stacks drop the packet when the port is open, which gives the scan its value.'),

    C('s11', 'scantypes', 4,
      'Hand-craft the probe so that it carries SYN and FIN together against <code>10.10.10.5</code>.',
      'nmap --scanflags SYNFIN 10.10.10.5',
      '<code>--scanflags</code> takes any combination of URG, ACK, PSH, RST, SYN and FIN (or a number). It is how you build a probe no signature expects — and how you reproduce the scan types by hand.'),

    C('s12', 'scantypes', 4,
      '<code>10.10.10.9</code> is an idle printer with a predictable IP ID sequence. Scan <code>10.10.10.5</code> through it so your address never appears in the target logs.',
      'nmap -sI 10.10.10.9 10.10.10.5',
      'The idle scan infers port state purely from the increments in the zombie IP ID counter, so no packet ever goes from you to the target. It needs a genuinely idle host with a predictable, global IP ID — find one with the <code>ipidseq</code> NSE script.'),

    C('s13', 'scantypes', 2,
      'Find out which IP protocols — not ports — <code>10.10.10.5</code> responds to.',
      'nmap -sO 10.10.10.5',
      '<code>-sO</code> walks the IP protocol numbers instead of ports and tells you whether TCP, UDP, ICMP, GRE, ESP, AH and friends are handled. Useful for spotting tunnel endpoints and VPN gear.'),

    C('s14', 'scantypes', 3,
      'Scan ports 1-1024 on <code>10.10.10.5</code> over both TCP (SYN) and UDP in a single command.',
      'nmap -sS -sU -p 1-1024 10.10.10.5',
      'Scan-type letters can be combined after one <code>-s</code>: <code>-sSU</code> means exactly the same as <code>-sS -sU</code>. The same trick gives you <code>-sCV</code> for default scripts plus version detection.',
      { accept: ['nmap -sSU -p 1-1024 10.10.10.5'] }),

    C('s15', 'scantypes', 4,
      'The target <code>10.10.10.5</code> runs SCTP services. Do the SCTP equivalent of a SYN scan.',
      'nmap -sY 10.10.10.5',
      '<code>-sY</code> sends an SCTP INIT and watches for INIT-ACK (open) or ABORT (closed). It is the direct analogue of <code>-sS</code>.'),

    C('s16', 'scantypes', 4,
      'Use the stealthier SCTP scan that cannot tell open from filtered against <code>10.10.10.5</code>.',
      'nmap -sZ 10.10.10.5',
      '<code>-sZ</code> sends an SCTP COOKIE-ECHO. Open ports stay silent, so open and filtered are indistinguishable — the trade you accept for slipping past filters that only watch for INIT chunks.'),

    C('s17', 'scantypes', 4,
      'There is an ancient FTP server at <code>10.10.10.3</code> that still honours the PORT command. Use it to scan <code>10.10.10.5</code>.',
      'nmap -b 10.10.10.3 10.10.10.5',
      '<code>-b</code> is the FTP bounce scan: the FTP server does the connecting, so the scan appears to come from it. Almost everything has been patched since the 1990s, but it is still exam material and the full syntax is <code>-b user:pass@host:port</code>.'),

    C('s18', 'scantypes', 2,
      'No ports at all — you only want to know whether <code>10.10.10.5</code> is up.',
      'nmap -sn 10.10.10.5',
      'Against a single host <code>-sn</code> sends an ICMP echo, a TCP SYN to 443, a TCP ACK to 80 and an ICMP timestamp — considerably more thorough than a plain ping.'),

    C('s19', 'scantypes', 2,
      'Before you choose your next scans you want to know whether the firewall in front of <code>10.10.10.5</code> is stateful. Run the scan that tells you.',
      'nmap -sA 10.10.10.5',
      'The course gives the ACK scan three jobs: bypass firewall rulesets, find which ports are filtered, and tell whether a firewall is stateful. A stateless filter lets the unexpected ACK through and the host answers RST (unfiltered); a stateful one drops it (filtered).'),

    /* ================= PORT SELECTION ================= */
    C('p1', 'ports', 1,
      'Scan only ports 22, 80 and 443 on <code>10.10.10.5</code>.',
      'nmap -p 22,80,443 10.10.10.5',
      '<code>-p</code> takes a comma-separated list, ranges, or both. The value may be attached (<code>-p22,80,443</code>) or separated; nmap accepts either.'),

    C('p2', 'ports', 1,
      'Scan the privileged port range 1-1024 on <code>10.10.10.5</code>.',
      'nmap -p 1-1024 10.10.10.5',
      'Ranges use a hyphen. Leave an endpoint off and nmap fills it in: <code>-p-1024</code> means 1-1024 and <code>-p1024-</code> means 1024-65535.'),

    C('p3', 'ports', 1,
      'Cut the default scan down to the top 100 ports on <code>10.10.10.5</code>.',
      'nmap -F 10.10.10.5',
      '<code>-F</code> is fast mode: the top 100 ports instead of the default top 1000. It is exactly equivalent to <code>--top-ports 100</code>.'),

    C('p4', 'ports', 2,
      'Scan the 200 statistically most-likely-open ports on <code>10.10.10.5</code>.',
      'nmap --top-ports 200 10.10.10.5',
      '<code>--top-ports</code> uses the frequency data in nmap-services, gathered from real internet scans. It is a far better use of 200 ports than <code>-p 1-200</code>.'),

    C('p5', 'ports', 3,
      'On <code>10.10.10.5</code> scan UDP port 53 plus TCP ports 21-25 and 80 — one command, both scan types enabled.',
      'nmap -sU -sS -p U:53,T:21-25,80 10.10.10.5',
      'Prefix port groups with <code>U:</code> and <code>T:</code> to mix protocols in one <code>-p</code>. The matching scan types must both be on, or nmap ignores half of your port list.',
      { accept: ['nmap -sSU -p U:53,T:21-25,80 10.10.10.5'] }),

    C('p6', 'ports', 2,
      'Scan ports 1-100 on <code>10.10.10.5</code> in strict numerical order instead of nmap usual shuffle.',
      'nmap -p 1-100 -r 10.10.10.5',
      'Nmap randomises port order by default to be less predictable. <code>-r</code> turns that off, which matters when you are reading a packet capture alongside the scan or debugging a filter.'),

    C('p7', 'ports', 3,
      'Scan all ports on <code>10.10.10.5</code> except 22 — the client jump host alerts on SSH connection attempts.',
      'nmap -p- --exclude-ports 22 10.10.10.5',
      '<code>--exclude-ports</code> subtracts from whatever <code>-p</code> selected. Cleaner and less error-prone than hand-writing <code>-p 1-21,23-65535</code>.'),

    C('p8', 'ports', 2,
      'Scan every port from 1 up to 1024 on <code>10.10.10.5</code> using the open-ended shorthand, without writing the 1.',
      'nmap -p-1024 10.10.10.5',
      'An omitted endpoint defaults to the limit: <code>-p-1024</code> is 1-1024. The bare <code>-p-</code> you use so often is just this rule applied at both ends.'),

    C('p9', 'ports', 4,
      'Scan every port that nmap frequency data rates more common than 0.05 on <code>10.10.10.5</code>.',
      'nmap --port-ratio 0.05 10.10.10.5',
      '<code>--port-ratio</code> is the other half of <code>--top-ports</code>: instead of "give me N ports" you say "give me everything above this frequency".'),

    C('p10', 'ports', 2,
      'Scan the ports named <code>http</code> and <code>ssh</code> in nmap-services on <code>10.10.10.5</code>.',
      'nmap -p http,ssh 10.10.10.5',
      '<code>-p</code> accepts service names from nmap-services, and wildcards too — <code>-p "http*"</code> catches http, https, http-alt and more.'),

    C('p11', 'ports', 2,
      'Full 65535-port SYN scan of <code>10.10.10.5</code>, printing only the ports that come back open.',
      'nmap -sS -p- --open 10.10.10.5',
      '<code>--open</code> hides closed and filtered ports. On a full-range scan that is the difference between a readable result and 65000 lines of noise.'),

    C('p12', 'ports', 2,
      'Scan every port of <code>192.168.1.10</code> at timing level 4 and list only the open ones.',
      'nmap -p- --open -T4 192.168.1.10',
      'This is the scan inside the course Bash loop, where it is written <code>-p 1-65535</code>; <code>-p-</code> means the same. <code>--open</code> keeps the output short enough to pipe into <code>grep</code> and <code>awk</code>.'),

    /* ================= DETECTION ================= */
    C('t1', 'detection', 1,
      'Fingerprint the software and version behind ports 22 and 80 on <code>10.10.10.5</code>.',
      'nmap -sV -p 22,80 10.10.10.5',
      '<code>-sV</code> opens each port and matches the responses against nmap-service-probes. This is where you get "OpenSSH 8.2p1 Ubuntu 4ubuntu0.5" instead of just "ssh" — the version string that drives the whole exploit search.'),

    C('t2', 'detection', 1,
      'Guess the operating system of <code>10.10.10.5</code>.',
      'nmap -O 10.10.10.5',
      '<code>-O</code> fingerprints the TCP/IP stack. It works best with at least one open and one closed port to compare, and it needs raw sockets.'),

    C('t3', 'detection', 1,
      'You are authorised to be loud. Get OS, versions, default scripts and a traceroute against <code>10.10.10.5</code> with one switch.',
      'nmap -A 10.10.10.5',
      '<code>-A</code> is exactly <code>-O -sV -sC --traceroute</code>. Memorise that expansion: naming the four components is a standard exam question, and knowing it stops you adding <code>-sV</code> redundantly.'),

    C('t4', 'detection', 2,
      'Version detection is giving up too easily on port 8080 of <code>10.10.10.5</code>. Re-run it with every available probe.',
      'nmap -sV --version-all -p 8080 10.10.10.5',
      '<code>--version-all</code> is <code>--version-intensity 9</code> — try everything, however rare. Slow, but it is what cracks an unusual service on a non-standard port.',
      { accept: ['nmap -sV --version-intensity 9 -p 8080 10.10.10.5'] }),

    C('t5', 'detection', 2,
      'You are short on time across a large range. Version-scan <code>10.10.10.0/24</code> with the lightest probe set.',
      'nmap -sV --version-light 10.10.10.0/24',
      '<code>--version-light</code> is <code>--version-intensity 2</code>. It catches the easy banners quickly and skips the obscure probes — the right trade on a wide sweep where you will revisit the interesting hosts anyway.'),

    C('t6', 'detection', 3,
      'Set version-detection intensity explicitly to 4 on <code>10.10.10.5</code>.',
      'nmap -sV --version-intensity 4 10.10.10.5',
      'The scale runs 0 to 9 and defaults to 7. Each probe carries a rarity value and the intensity sets the cut-off, so the knob is "how rare a service am I willing to spend time on".'),

    C('t7', 'detection', 3,
      'OS-fingerprint all of <code>10.10.10.0/24</code>, but do not waste time on hosts that lack at least one open and one closed port.',
      'nmap -O --osscan-limit 10.10.10.0/24',
      'Fingerprinting needs a closed port for comparison; without one the result is mostly guesswork. <code>--osscan-limit</code> skips those hosts and can cut a wide OS scan dramatically.'),

    C('t8', 'detection', 3,
      'No exact fingerprint match came back for <code>10.10.10.5</code>. Make nmap commit to its best guesses.',
      'nmap -O --osscan-guess 10.10.10.5',
      '<code>--osscan-guess</code> (also spelled <code>--fuzzy</code>) prints near matches with percentages instead of a bare "no exact match". Treat the output as a lead, not a fact.'),

    C('t9', 'detection', 3,
      'Watch the actual probes and responses nmap version detection exchanges with port 443 of <code>10.10.10.5</code>.',
      'nmap -sV --version-trace -p 443 10.10.10.5',
      '<code>--version-trace</code> shows each probe sent and the bytes returned. It is the fastest way to understand why a service was misidentified — and a genuinely good way to learn the protocols.'),

    C('t10', 'detection', 2,
      'Service versions plus the default script set against every port of <code>10.10.10.5</code>, with aggressive timing.',
      'nmap -sV -sC -p- -T4 10.10.10.5',
      '<code>-sC -sV</code> is the workhorse follow-up scan. It can be written <code>-sCV</code>, and version detection is what most default scripts need in order to fire at all.',
      { accept: ['nmap -sCV -p- -T4 10.10.10.5'] }),

    C('t11', 'detection', 3,
      'OS detection on <code>10.10.10.5</code>, giving up after 2 fingerprinting attempts.',
      'nmap -O --max-os-tries 2 10.10.10.5',
      'Nmap retries OS detection up to 5 times by default. <code>--max-os-tries 2</code> trims that when you are scanning broadly and would rather have coverage than certainty.'),

    C('t12', 'detection', 2,
      'One scan of <code>10.23.88.180</code>: service versions on every port, an OS fingerprint, and progress shown while it runs.',
      'nmap -sV -p- -O -v 10.23.88.180',
      'The command from the course lesson on OS fingerprinting. <code>-sV</code> is service discovery, <code>-p-</code> is every port, <code>-O</code> is the OS fingerprint and <code>-v</code> is verbose. <code>-A</code> would add default scripts and a traceroute, which nobody asked for.'),

    /* ================= NSE ================= */
    C('n1', 'nse', 1,
      'Run nmap default script set against <code>10.10.10.5</code>.',
      'nmap -sC 10.10.10.5',
      '<code>-sC</code> is identical to <code>--script=default</code>: safe, fast, broadly useful scripts. It is where SMB OS details, HTTP titles, SSH host keys and anonymous FTP turn up without you asking.',
      { accept: ['nmap --script default 10.10.10.5'] }),

    C('n2', 'nse', 1,
      'Default scripts plus version detection on <code>10.10.10.5</code> — the standard first proper look.',
      'nmap -sC -sV 10.10.10.5',
      'The combination most pentesters type reflexively, often shortened to <code>-sCV</code>. Many default scripts key off the service version, so the two really do belong together.',
      { accept: ['nmap -sCV 10.10.10.5'] }),

    C('n3', 'nse', 2,
      'Check <code>10.10.10.5</code> for known vulnerabilities using the NSE vulnerability category.',
      'nmap --script vuln 10.10.10.5',
      'The <code>vuln</code> category runs every vulnerability-check script. It is noisy and some members are genuinely intrusive, so it belongs in an authorised window — not as your opening move.'),

    C('n4', 'nse', 2,
      'Pull the SMB-advertised OS and hostname from <code>10.10.10.5</code> on port 445.',
      'nmap -p 445 --script smb-os-discovery 10.10.10.5',
      '<code>smb-os-discovery</code> returns the OS, build, NetBIOS and domain name. On Windows networks it is frequently more accurate than <code>-O</code>, because the host volunteers the information.'),

    C('n5', 'nse', 2,
      'List the SMB shares exposed by <code>10.10.10.5</code>.',
      'nmap -p 445 --script smb-enum-shares 10.10.10.5',
      '<code>smb-enum-shares</code> lists shares and the anonymous access level. Pair it with <code>smb-enum-users</code>; both accept credentials via <code>--script-args smbusername=,smbpassword=</code>.'),

    C('n6', 'nse', 3,
      'Test port 445 of <code>10.10.10.5</code> specifically for EternalBlue (MS17-010).',
      'nmap -p 445 --script smb-vuln-ms17-010 10.10.10.5',
      'A named script is far faster and quieter than the whole <code>vuln</code> category. Nmap ships a family of <code>smb-vuln-*</code> scripts; ms17-010 is the one that matters most often.'),

    C('n7', 'nse', 3,
      'Check whether the HTTPS service on <code>10.10.10.5:443</code> is vulnerable to Heartbleed.',
      'nmap -p 443 --script ssl-heartbleed 10.10.10.5',
      '<code>ssl-heartbleed</code> tests CVE-2014-0160. Note the naming convention: the transport prefix is <code>ssl-</code>, not <code>tls-</code>.'),

    C('n8', 'nse', 2,
      'Enumerate the TLS ciphers and grade the configuration on <code>10.10.10.5:443</code>.',
      'nmap -p 443 --script ssl-enum-ciphers 10.10.10.5',
      '<code>ssl-enum-ciphers</code> lists every protocol version and cipher suite with an A-to-F grade. It is the one-command answer to most "weak TLS" findings in a report.'),

    C('n9', 'nse', 2,
      'See whether the FTP service on <code>10.10.10.5</code> allows anonymous login.',
      'nmap -p 21 --script ftp-anon 10.10.10.5',
      '<code>ftp-anon</code> tries an anonymous login and lists the root directory. It is in the default category, so <code>-sC</code> would have found it too — but naming it is faster and quieter.'),

    C('n10', 'nse', 3,
      'Run every HTTP NSE script against <code>10.10.10.5:80</code> using a wildcard.',
      'nmap -p 80 --script "http-*" 10.10.10.5',
      'Script names accept <code>*</code> wildcards. Quote the pattern so your shell does not expand it first. Be aware this pulls in intrusive and brute-force scripts as well as the harmless ones.'),

    C('n11', 'nse', 3,
      'Run the default and safe script categories together against <code>10.10.10.5</code>.',
      'nmap --script "default,safe" 10.10.10.5',
      'A comma-separated list is a union. The categories worth knowing by name: default, safe, intrusive, vuln, auth, brute, discovery, exploit, dos, malware, version, broadcast, external.'),

    C('n12', 'nse', 4,
      'Brute-force the HTTP login on <code>10.10.10.5:80</code> with NSE, feeding it <code>users.txt</code> and <code>pass.txt</code>.',
      'nmap -p 80 --script http-brute --script-args userdb=users.txt,passdb=pass.txt 10.10.10.5',
      '<code>--script-args</code> passes key=value pairs, comma-separated. <code>userdb</code> and <code>passdb</code> are the shared conventions across the whole <code>brute</code> family.'),

    C('n13', 'nse', 3,
      'Enumerate web content and directories on <code>10.10.10.5:8080</code> with NSE.',
      'nmap -p 8080 --script http-enum 10.10.10.5',
      '<code>http-enum</code> walks a list of interesting paths — admin panels, backup files, known app directories. A useful first pass before you reach for a dedicated directory brute-forcer.'),

    C('n14', 'nse', 3,
      'You just dropped a new <code>.nse</code> file into the scripts directory. Make nmap index it.',
      'nmap --script-updatedb',
      '<code>--script-updatedb</code> rebuilds <code>script.db</code>, which is what makes category selectors find your new script. Without it the file exists but <code>--script vuln</code> will never pick it up.'),

    C('n15', 'nse', 2,
      'Find out what the <code>smb-enum-users</code> script actually does, without running a scan.',
      'nmap --script-help smb-enum-users',
      '<code>--script-help</code> prints the description, categories, arguments and usage, then exits. It accepts categories and wildcards too, so <code>--script-help "smb-*"</code> gives you the whole family.'),

    C('n16', 'nse', 4,
      'Attempt a DNS zone transfer for <code>example.com</code> from the name server <code>10.10.10.2</code>.',
      'nmap -p 53 --script dns-zone-transfer --script-args dns-zone-transfer.domain=example.com 10.10.10.2',
      'Script arguments are namespaced by script name when they could collide. A successful AXFR hands you the entire internal DNS zone, which is the single richest piece of recon on a misconfigured network.'),

    C('n17', 'nse', 3,
      'Grab the raw service banners from every open port on <code>10.10.10.5</code> using NSE.',
      'nmap --script banner 10.10.10.5',
      '<code>banner</code> simply connects and prints whatever the service says first. Where <code>-sV</code> interprets, <code>banner</code> shows you the literal bytes — handy when version detection guesses wrong.'),

    C('n18', 'nse', 4,
      'Find a host in <code>10.10.10.0/24</code> with a predictable IP ID sequence so you can use it as an idle-scan zombie.',
      'nmap -p 80 --script ipidseq 10.10.10.0/24',
      '<code>ipidseq</code> classifies the IP ID generator as Incremental, Broken little-endian incremental, All zeros or Randomized. Only the incremental ones work as <code>-sI</code> zombies.'),

    C('n19', 'nse', 3,
      'Check the RDP service on <code>10.10.10.5:3389</code> for NTLM information such as domain, hostname and OS build.',
      'nmap -p 3389 --script rdp-ntlm-info 10.10.10.5',
      '<code>rdp-ntlm-info</code> leaks the AD domain name, FQDN and exact Windows build from an unauthenticated RDP handshake. One of the highest-value single scripts on a Windows estate.'),

    C('n20', 'nse', 3,
      'Enumerate valid SMTP users on <code>10.10.10.5:25</code> with NSE.',
      'nmap -p 25 --script smtp-enum-users 10.10.10.5',
      '<code>smtp-enum-users</code> abuses VRFY, EXPN and RCPT TO to confirm which mailboxes exist. Pair it with <code>smtp-commands</code> to see what the server will admit to supporting.'),

    C('n21', 'nse', 3,
      'Guess SNMP community strings on <code>10.10.10.5</code> (UDP 161).',
      'nmap -sU -p 161 --script snmp-brute 10.10.10.5',
      'SNMP is UDP, so <code>-sU</code> is mandatory — forgetting it is the classic mistake here. A hit on <code>public</code> or <code>private</code> often yields the full interface table and config via <code>snmp-*</code>.'),

    C('n22', 'nse', 3,
      'List the NFS exports and mountable shares on <code>10.10.10.5</code>.',
      'nmap -p 111 --script nfs-showmount 10.10.10.5',
      'Port 111 is rpcbind, which is how you reach NFS. <code>nfs-showmount</code> lists exports; <code>nfs-ls</code> goes further and lists files, which frequently turns up a world-readable home directory.'),

    C('n23', 'nse', 4,
      'Run only the scripts that are both in the <code>vuln</code> category and safe for production, against <code>10.10.10.5</code>.',
      'nmap --script "vuln and safe" 10.10.10.5',
      '<code>--script</code> accepts boolean expressions: <code>and</code>, <code>or</code>, <code>not</code> and parentheses. <code>"vuln and not intrusive"</code> is the other formulation worth having ready for a cautious client.'),

    C('n24', 'nse', 4,
      'See every byte the NSE scripts send and receive while scanning <code>10.10.10.5:445</code> with <code>smb-enum-shares</code>.',
      'nmap -p 445 --script smb-enum-shares --script-trace 10.10.10.5',
      '<code>--script-trace</code> dumps the full script conversation. When a script reports nothing, this tells you whether it failed to connect, got refused, or simply found nothing.'),

    C('n25', 'nse', 3,
      'Enumerate the supported SSH key-exchange and encryption algorithms on <code>10.10.10.5:22</code>.',
      'nmap -p 22 --script ssh2-enum-algos 10.10.10.5',
      '<code>ssh2-enum-algos</code> lists the algorithms offered, which is how you evidence weak ciphers or MACs. <code>ssh-hostkey</code> is its companion and dumps the host key fingerprints.'),

    /* ---- NSE the way the course and the practice exam use it ---- */
    C('n26', 'nse', 2,
      'Grab the banner of every service nmap finds on <code>10.23.88.42</code>, with version detection switched on.',
      'nmap -sV --script banner 10.23.88.42',
      'The course command for banner grabbing with Nmap, written there as <code>--script=banner</code>. It collects a banner from every open port in one pass, which is why the exam treats it as the wrong tool when the question is about a single web server: <code>curl -I</code> is quicker for that.'),

    C('n27', 'nse', 2,
      'Run the <code>http-title</code> and <code>ssh-hostkey</code> scripts in one scan of <code>10.10.10.5</code>.',
      'nmap --script http-title,ssh-hostkey 10.10.10.5',
      'Several scripts go in one <code>--script</code>, separated by commas with no spaces. Leave the <code>.nse</code> extension off: the file needs it, the command does not.'),

    C('n28', 'nse', 3,
      'Run every FTP script nmap ships against port 21 of <code>10.10.10.5</code>, using a wildcard.',
      'nmap -p 21 --script "ftp-*" 10.10.10.5',
      'Scripts are named <code>service-action</code>, so <code>"ftp-*"</code> matches the whole family. Quote it, or the shell may expand the <code>*</code> against files in your folder. A wildcard runs many scripts: it is slow, noisy and can upset a fragile host, so clear it with the client.'),

    C('n29', 'nse', 4,
      'You have no target list yet. Use the <code>targets-sniffer</code> script to listen on <code>eth0</code> for 60 seconds, and have nmap scan the hosts it hears.',
      'nmap --script targets-sniffer --script-args newtargets,targets-sniffer.timeout=60s,targets-sniffer.iface=eth0',
      'The worked example from the course. There is no target on the command line: the script finds them. <code>newtargets</code> is what turns "list the hosts I heard" into "and scan them"; the other two arguments carry the script name as a prefix.'),

    C('n30', 'nse', 4,
      'Check which usernames exist in the Kerberos realm <code>corp.local</code> by asking the domain controller <code>10.10.10.5</code>, using NSE.',
      'nmap -p 88 --script krb5-enum-users --script-args krb5-enum-users.realm=corp.local 10.10.10.5',
      'Kerberos answers differently for a user that exists and one that does not, and <code>krb5-enum-users</code> uses that to confirm names. It needs candidates to test, which is why the exam wants OSINT with theHarvester first when the job is to build the list.'),

    C('n31', 'nse', 2,
      'Website enumeration on <code>10.10.10.5</code>: scan the HTTP and HTTPS ports and run the NSE script that looks for common directories and applications.',
      'nmap -p 80,443 --script http-enum 10.10.10.5',
      'The course order is ports 80 and 443 first, then <code>http-enum</code>. It finds well-known paths and applications such as WordPress; for the plugins themselves the exam moves on to WPScan.'),

    C('n32', 'nse', 3,
      'Brute-force the subdomains of <code>example.com</code> with NSE.',
      'nmap --script dns-brute example.com',
      'One of the DNS scripts the course names, with <code>dns-zone-transfer</code> and <code>dns-nsec-enum</code>. It guesses hostnames from a wordlist and reports the ones that resolve.'),

    C('n33', 'nse', 3,
      'An ICS network is in scope. Check whether <code>10.10.20.7</code> speaks Modbus, using NSE.',
      'nmap -p 502 --script modbus-discover 10.10.20.7',
      'The course pairs Shodan with two Nmap scripts for ICS: <code>modbus-discover</code> for Modbus devices and <code>s7-enumerate</code> for Siemens S7 PLCs. Modbus listens on TCP 502. These devices are fragile, so scan slowly and only with the client’s agreement.',
      { optional: ['-p'] }),

    C('n34', 'nse', 3,
      'Check whether a web application firewall sits in front of <code>10.10.10.5</code> on ports 80 and 443, using NSE.',
      'nmap -p 80,443 --script http-waf-detect 10.10.10.5',
      '<code>http-waf-detect</code> sends requests that look like attacks and watches for a changed response. <code>http-waf-fingerprint</code> goes on to guess the product.',
      { accept: ['nmap -p 80,443 --script http-waf-detect,http-waf-fingerprint 10.10.10.5'] }),

    C('n35', 'nse', 3,
      'Look up known CVEs for whatever versions are running on <code>10.10.10.5</code>, using the <code>vulners</code> script.',
      'nmap -sV --script vulners 10.10.10.5',
      '<code>vulners</code> matches the version strings from <code>-sV</code> against a CVE database, so it does nothing without version detection.'),

    /* ================= TIMING ================= */
    C('m1', 'timing', 1,
      'Full TCP port scan of the lab host <code>10.10.10.5</code> with the aggressive timing template.',
      'nmap -p- -T4 10.10.10.5',
      '<code>-T4</code> is the standard choice on a reliable network: parallel probes, shorter timeouts. The templates run <code>-T0</code> paranoid, <code>-T1</code> sneaky, <code>-T2</code> polite, <code>-T3</code> normal, <code>-T4</code> aggressive, <code>-T5</code> insane.'),

    C('m2', 'timing', 2,
      'There is an IDS on the path. Scan <code>10.10.10.5</code> with the slowest, most paranoid timing template.',
      'nmap -T0 10.10.10.5',
      '<code>-T0</code> serialises probes and waits 5 minutes between them. A full scan can take days — which is exactly the point, since it stays under any time-window-based detection threshold.'),

    C('m3', 'timing', 2,
      'A UDP scan of the top 1000 ports on <code>10.10.10.5</code> is taking hours. Force at least 1000 packets per second.',
      'nmap -sU --min-rate 1000 10.10.10.5',
      '<code>--min-rate</code> sets a packet-per-second floor regardless of what the timing template would choose. It is the standard rescue for an unbearably slow UDP scan, at some cost in accuracy.'),

    C('m4', 'timing', 3,
      'Speed up a full port scan of <code>10.10.10.0/24</code> by allowing only one retransmit per probe.',
      'nmap -p- --max-retries 1 10.10.10.0/24',
      'The default is up to 10 retries. Dropping to 1 can halve the time on a lossy network, with the obvious trade: a port that was merely slow to answer gets reported closed or filtered.'),

    C('m5', 'timing', 2,
      'Some hosts in <code>10.10.10.0/24</code> are black holes. Abandon any host that takes longer than 15 minutes.',
      'nmap --host-timeout 15m 10.10.10.0/24',
      '<code>--host-timeout</code> keeps one unresponsive host from stalling a sweep. Time values take <code>ms</code>, <code>s</code>, <code>m</code> and <code>h</code> suffixes; a bare number is milliseconds.'),

    C('m6', 'timing', 3,
      'Defeat a rate-based IDS by waiting a full second between probes to <code>10.10.10.5</code>.',
      'nmap --scan-delay 1s 10.10.10.5',
      '<code>--scan-delay</code> enforces a minimum gap between probes to one host. Many IDS rules fire on "N probes in M seconds", so stretching the gap slips underneath while still finishing in sane time.'),

    C('m7', 'timing', 3,
      'The client firewall falls over under load. Cap the scan of <code>10.10.10.5</code> at 100 packets per second.',
      'nmap --max-rate 100 10.10.10.5',
      '<code>--max-rate</code> is the ceiling that mirrors <code>--min-rate</code>. Worth volunteering when the client mentions fragile SCADA, medical or ageing network gear.'),

    C('m8', 'timing', 4,
      'Send probes to <code>10.10.10.5</code> strictly one at a time.',
      'nmap --max-parallelism 1 10.10.10.5',
      '<code>--max-parallelism 1</code> serialises probes. Use it when a firewall or fragile device mangles results under concurrency, or when you want a clean, readable packet capture.'),

    C('m9', 'timing', 4,
      'Keep at least 100 probes in flight while scanning <code>10.10.10.0/24</code>.',
      'nmap --min-parallelism 100 10.10.10.0/24',
      '<code>--min-parallelism</code> stops nmap backing off its concurrency when it sees packet loss. Fast, but it can flood a weak link and produce false "filtered" results.'),

    C('m10', 'timing', 4,
      'Scan <code>10.10.10.0/24</code> in parallel groups of at least 256 hosts.',
      'nmap --min-hostgroup 256 10.10.10.0/24',
      'Host groups control how many hosts are scanned concurrently. Bigger groups are more efficient, but you get no results at all until a whole group finishes.'),

    C('m11', 'timing', 4,
      'You want results trickling in host by host, so never scan more than 8 hosts at a time in <code>10.10.10.0/24</code>.',
      'nmap --max-hostgroup 8 10.10.10.0/24',
      '<code>--max-hostgroup</code> is the knob for incremental output: small groups report sooner, which lets you start working the first hosts while the sweep continues.'),

    C('m12', 'timing', 4,
      'Cap the per-probe timeout at 200 ms when scanning the low-latency host <code>10.10.10.5</code>.',
      'nmap --max-rtt-timeout 200ms 10.10.10.5',
      'The RTT trio is <code>--initial-rtt-timeout</code>, <code>--min-rtt-timeout</code> and <code>--max-rtt-timeout</code>. On a fast LAN a tight maximum stops nmap waiting out probes that were simply dropped.'),

    C('m13', 'timing', 3,
      'Print a progress update every 30 seconds during a full port scan of <code>10.10.10.0/24</code>.',
      'nmap -p- --stats-every 30s 10.10.10.0/24',
      '<code>--stats-every</code> prints periodic completion estimates — much better than pressing Enter and hoping. Pressing Enter during a scan does the same thing once, interactively.'),

    C('m14', 'timing', 4,
      'A Linux target is rate-limiting RSTs and dragging the scan out. Tell nmap to ignore that and push on against <code>10.10.10.5</code>.',
      'nmap --defeat-rst-ratelimit 10.10.10.5',
      'Linux rate-limits RST packets, so nmap slows down to stay accurate. <code>--defeat-rst-ratelimit</code> refuses to wait — faster, at the price of some ports being misreported. The UDP equivalent is <code>--defeat-icmp-ratelimit</code>.'),

    /* ---- timing templates by what the course says each one is for ---- */
    C('m15', 'timing', 1,
      'The link to the branch office is thin. Scan <code>10.0.5.20</code> with the timing template that slows the scan down to conserve bandwidth.',
      'nmap -T2 10.0.5.20',
      'The course gives each template one job: 0 and 1 for IDS evasion, <b>2 to conserve bandwidth</b>, 3 the default and most stable, 4 the recommended fast scan, 5 fastest but possibly unstable.'),

    C('m16', 'timing', 2,
      'The client warns that its legacy ICS controllers crash under heavy traffic, and you still have to scan <code>10.0.5.20</code>. Use a timing template slower than the default.',
      'nmap -T2 10.0.5.20',
      'Fragile systems call for a slower template (2 or lower), a less intrusive scan, and off-hours scheduling. <code>-T2</code> is the usual answer; <code>-T1</code> and <code>-T0</code> are also slower than the default.',
      { accept: ['nmap -T1 10.0.5.20', 'nmap -T0 10.0.5.20'] }),

    C('m17', 'timing', 1,
      'Scan <code>10.10.10.5</code> with the template the course recommends for a fast scan that is still relatively stable.',
      'nmap -T4 10.10.10.5',
      '<code>-T4</code>. Do not reach for <code>-T5</code> here: that is the fastest, and the course flags it as unstable unless the network can take it.'),

    C('m18', 'timing', 2,
      'The client wants to know whether its IDS notices you, and time does not matter. Xmas-scan <code>10.10.10.5</code> with the slowest timing template.',
      'nmap -sX -T0 10.10.10.5',
      'Templates 0 and 1 are the ones for IDS evasion, and 0 is the slowest. The Xmas scan sets FIN, PSH and URG, which the course lists as a way past a firewall or IDS.'),

    /* ================= EVASION ================= */
    C('e1', 'evasion', 2,
      'Split your probes into tiny IP fragments to confuse the packet filter in front of <code>10.10.10.5</code>.',
      'nmap -f 10.10.10.5',
      '<code>-f</code> splits the TCP header across 8-byte IP fragments, so a filter that does not reassemble never sees a complete header. Modern firewalls reassemble, but plenty of embedded gear still does not.'),

    C('e2', 'evasion', 3,
      'Fragment even harder — two levels — against <code>10.10.10.5</code>.',
      'nmap -ff 10.10.10.5',
      '<code>-f</code> uses 8-byte fragments, <code>-ff</code> uses 16. The switch is countable, so <code>-f -f</code> means the same as <code>-ff</code>.'),

    C('e3', 'evasion', 3,
      'Fragment with a custom 24-byte MTU against <code>10.10.10.5</code>.',
      'nmap --mtu 24 10.10.10.5',
      '<code>--mtu</code> sets the fragment size directly and it must be a multiple of 8. It is the precise form of <code>-f</code>, useful when you are tuning against a specific filter.'),

    C('e4', 'evasion', 3,
      'Hide your scan of <code>10.10.10.5</code> among the decoys <code>10.10.10.20</code> and <code>10.10.10.21</code>, with your real address appearing third.',
      'nmap -D 10.10.10.20,10.10.10.21,ME 10.10.10.5',
      '<code>ME</code> marks your real position in the decoy list. The target sees scans from all of them at once and cannot tell which is genuine. Keep <code>ME</code> out of the first few slots — some IDS only log the earliest source.'),

    C('e5', 'evasion', 3,
      'Scan <code>10.10.10.5</code> behind ten randomly generated decoy addresses.',
      'nmap -D RND:10 10.10.10.5',
      '<code>RND:N</code> generates N random decoys. Fast to type, but random addresses may be unrouteable or dead, which can make the scan look obviously synthetic — real nearby hosts are better cover.'),

    C('e6', 'evasion', 3,
      'The target ACL trusts anything arriving from port 53. Scan <code>10.10.10.5</code> from that source port.',
      'nmap --source-port 53 10.10.10.5',
      'Lazy rule sets permit "DNS replies" by source port alone. <code>--source-port</code> (short form <code>-g</code>) exploits that; 53, 20, 67 and 88 are the ports worth trying.',
      { accept: ['nmap -g 53 10.10.10.5'] }),

    C('e7', 'evasion', 3,
      'Your probes are being signatured by their empty payload. Pad every packet in the scan of <code>10.10.10.5</code> with 25 random bytes.',
      'nmap --data-length 25 10.10.10.5',
      'Default nmap probes carry no payload, which is itself a signature. <code>--data-length</code> appends random bytes; <code>--data</code> and <code>--data-string</code> let you choose the content exactly.'),

    C('e8', 'evasion', 3,
      'Make your scan of <code>192.168.1.50</code> appear to come from an Apple device at the MAC layer.',
      'nmap --spoof-mac Apple 192.168.1.50',
      '<code>--spoof-mac</code> takes a full MAC, an OUI prefix, a vendor name like <code>Apple</code> or <code>Cisco</code>, or <code>0</code> for fully random. It only works on the local segment, since MAC addresses do not cross routers.'),

    C('e9', 'evasion', 3,
      'Use a completely random MAC address while scanning <code>192.168.1.50</code>.',
      'nmap --spoof-mac 0 192.168.1.50',
      'The literal <code>0</code> means "generate a random MAC". It also forces ethernet-level sending, so the usual caveat applies: you must be on the same segment as the target.'),

    C('e10', 'evasion', 4,
      'Send packets with a deliberately invalid checksum to <code>10.10.10.5</code> — anything that answers is a firewall or IDS, not the real stack.',
      'nmap --badsum 10.10.10.5',
      'A correct TCP/IP stack silently drops a bad-checksum packet. Many middleboxes do not bother validating, so a reply is proof that something is intercepting. An elegant way to discover an inline IPS.'),

    C('e11', 'evasion', 4,
      'Spoof the source address <code>10.10.10.77</code> while scanning <code>10.10.10.5</code>, sending out of interface <code>eth0</code>.',
      'nmap -S 10.10.10.77 -e eth0 10.10.10.5',
      '<code>-S</code> sets a fake source address, so the replies go to that address and not to you. It is useful for framing, for testing filters, or when combined with a sniffer you control on the spoofed host. <code>-e</code> is normally required alongside it.'),

    C('e12', 'evasion', 4,
      'Set the outgoing TTL to 64 on your scan of <code>10.10.10.5</code>.',
      'nmap --ttl 64 10.10.10.5',
      '<code>--ttl</code> fixes the IP time-to-live. Setting it to match typical Linux traffic helps you blend in; setting it just short of the target is the classic firewalk technique for mapping where a filter sits.'),

    C('e13', 'evasion', 3,
      'Relay your scan of <code>10.10.10.5</code> through the local SOCKS4 proxy on <code>127.0.0.1:9050</code>.',
      'nmap --proxies socks4://127.0.0.1:9050 10.10.10.5',
      '<code>--proxies</code> accepts HTTP and SOCKS4 URLs, comma-separated for a chain. It only applies to TCP connect-style traffic, so it does not carry raw-packet scans like <code>-sS</code>.'),

    C('e14', 'evasion', 3,
      'Scan <code>10.10.10.0/24</code> in a shuffled host order so it does not look like a sequential sweep.',
      'nmap --randomize-hosts 10.10.10.0/24',
      'A tidy .1, .2, .3 progression is an obvious scan signature and trivially correlated across sensors. <code>--randomize-hosts</code> shuffles the order; combine it with slow timing for serious stealth.'),

    C('e15', 'evasion', 4,
      'Full stealth package for <code>10.10.10.5</code>: SYN scan, fragmented, sneaky timing, source port 53 and 50 bytes of padding.',
      'nmap -sS -f -T1 --source-port 53 --data-length 50 10.10.10.5',
      'This is the stacked-evasion question that exams love. The ingredients are independent and compose freely: scan type, fragmentation, timing, source port, payload padding.'),

    C('e16', 'evasion', 4,
      'Combine a decoy scan with a spoofed MAC prefix and slow timing against <code>192.168.1.50</code>: five random decoys, a Cisco MAC, polite timing.',
      'nmap -D RND:5 --spoof-mac Cisco -T2 192.168.1.50',
      'Layer-2 and layer-3 evasion stack: the decoys muddy the source IP while the spoofed MAC muddies the switch port and ARP table. <code>-T2</code> keeps the whole thing under rate-based thresholds.'),

    /* ================= OUTPUT ================= */
    C('o1', 'output', 1,
      'Scan <code>10.10.10.5</code> and save the results in all three major formats using the base name <code>initial</code>.',
      'nmap -oA initial 10.10.10.5',
      '<code>-oA</code> writes <code>initial.nmap</code>, <code>initial.xml</code> and <code>initial.gnmap</code> in one go. Make it a reflex on every engagement scan — re-running a scan to recover output you did not save is pure waste.'),

    C('o2', 'output', 1,
      'Save a plain-text copy of the scan of <code>10.10.10.5</code> to <code>scan.nmap</code>.',
      'nmap -oN scan.nmap 10.10.10.5',
      '<code>-oN</code> is normal output: what you see on screen, written to a file.'),

    C('o3', 'output', 2,
      'You need to import the scan of <code>10.10.10.5</code> into Metasploit. Save it in the right format to <code>scan.xml</code>.',
      'nmap -oX scan.xml 10.10.10.5',
      'XML is the machine-readable format, and <code>db_import</code> in Metasploit expects it. Every serious reporting tool parses it too, which is why <code>-oA</code> is worth the extra files.'),

    C('o4', 'output', 2,
      'You want one line per host so you can cut and awk the results of scanning <code>10.10.10.0/24</code> into <code>scan.gnmap</code>.',
      'nmap -oG scan.gnmap 10.10.10.0/24',
      'Grepable output puts each host on a single line with its ports, built for shell pipelines. It is formally deprecated in favour of XML, and still what everyone reaches for at the command line.'),

    C('o5', 'output', 1,
      'Scan <code>10.10.10.5</code> and show results as they are discovered rather than all at the end.',
      'nmap -v 10.10.10.5',
      '<code>-v</code> reports open ports the moment they are found and prints progress estimates. On a long scan it is the difference between watching and waiting.'),

    C('o6', 'output', 2,
      'Double verbosity on a full port scan of <code>10.10.10.5</code>.',
      'nmap -p- -vv 10.10.10.5',
      'Verbosity is countable: <code>-v</code>, <code>-vv</code>, <code>-vvv</code>, and <code>-v -v</code> is identical to <code>-vv</code>. <code>-d</code> (debug) works the same way and is far noisier.'),

    C('o7', 'output', 2,
      'Scan <code>10.10.10.0/24</code> and show only the ports that are open.',
      'nmap --open 10.10.10.0/24',
      '<code>--open</code> suppresses closed and filtered ports. Essential on a wide or full-range scan, where the signal is a rounding error on the noise.'),

    C('o8', 'output', 3,
      'You need to know <i>why</i> nmap called each port filtered on <code>10.10.10.5</code>.',
      'nmap --reason 10.10.10.5',
      '<code>--reason</code> adds the evidence for each verdict: <code>reset</code>, <code>no-response</code>, <code>admin-prohibited</code>, <code>host-unreach</code>. Knowing whether a port was dropped silently or actively refused tells you what sort of device is in the way.'),

    C('o9', 'output', 3,
      'Watch every packet sent and received during a SYN scan of port 22 on <code>10.10.10.5</code>, so you can see the half-open handshake for yourself.',
      'nmap -sS -p 22 --packet-trace 10.10.10.5',
      '<code>--packet-trace</code> prints every packet in both directions. Running it once per scan type is genuinely the fastest way to internalise what <code>-sS</code>, <code>-sA</code> and <code>-sF</code> actually do on the wire.'),

    C('o10', 'output', 2,
      'Your scan died at 60%. Resume it from the normal output file <code>scan.nmap</code>.',
      'nmap --resume scan.nmap',
      '<code>--resume</code> picks up where an aborted scan stopped, reading either normal (<code>-oN</code>) or grepable (<code>-oG</code>) output. It takes no other options — which is one more reason to always scan with <code>-oA</code>.'),

    C('o11', 'output', 3,
      'Append the results of scanning <code>10.10.10.6</code> to the existing <code>scan.nmap</code> instead of overwriting it.',
      'nmap -oN scan.nmap --append-output 10.10.10.6',
      'Without <code>--append-output</code> nmap truncates the file. The flag is what lets you accumulate several scans in one artefact — at the cost of breaking XML well-formedness if you do it to a <code>-oX</code> file.'),

    C('o12', 'output', 2,
      'Which interfaces and routes does nmap think this machine has? No scan.',
      'nmap --iflist',
      '<code>--iflist</code> prints the interfaces and routing table as nmap sees them, then exits. First stop whenever a scan sends from the wrong interface or a VPN route is being ignored.'),

    C('o13', 'output', 3,
      'Full scan of <code>10.10.10.5</code> with service detection, saving everything under <code>10.10.10.5-full</code> and showing only open ports.',
      'nmap -sV -p- --open -oA 10.10.10.5-full 10.10.10.5',
      'Naming output files after the target is a small habit that pays off badly late in an engagement with forty scan files. <code>-oA</code> plus <code>--open</code> plus <code>-sV</code> is the everyday deep-scan shape.'),

    C('o14', 'output', 2,
      'The course lists five output switches and one of them is a joke. Scan <code>10.10.10.5</code> and save the result in that joke format as <code>scan.txt</code>.',
      'nmap -oS scan.txt 10.10.10.5',
      '<code>-oS</code> is script-kiddie output: the normal output rewritten in leetspeak. Nobody uses it, but it sits beside <code>-oN</code>, <code>-oX</code>, <code>-oG</code> and <code>-oA</code> in the course list, so it can turn up as a wrong option.'),

    /* ================= MISC ================= */
    C('x1', 'misc', 2,
      'SYN-scan every port of the IPv6 host <code>dead:beef::250</code>.',
      'nmap -6 -sS -p- dead:beef::250',
      '<code>-6</code> enables IPv6. Without it an IPv6 literal is an error. Worth remembering that IPv6 host discovery cannot brute-force a /64, so you work from DNS, neighbour caches and multicast instead.'),

    C('x2', 'misc', 3,
      'You are root, but you want to see how the scan behaves with no raw sockets against <code>10.10.10.5</code>.',
      'nmap --unprivileged 10.10.10.5',
      '<code>--unprivileged</code> makes nmap pretend it has no raw-socket rights, so it falls back to <code>-sT</code> and skips raw probes. The mirror option <code>--privileged</code> asserts the opposite, which matters inside containers with odd capabilities.'),

    C('x3', 'misc', 2,
      'Resolve the hostname <code>target.htb</code> to every address it has, and scan them all.',
      'nmap --resolve-all target.htb',
      'By default nmap scans only the first address a name resolves to. <code>--resolve-all</code> takes them all, which matters for load-balanced or dual-stack hosts where the interesting service lives on the second address.'),

    C('x4', 'misc', 3,
      'Force reverse DNS even for hosts that look down across <code>10.10.10.0/24</code>.',
      'nmap -R 10.10.10.0/24',
      '<code>-R</code> is the opposite of <code>-n</code>. PTR records for apparently-dead addresses still tell you what the organisation thinks lives there — a cheap source of hostnames and naming conventions.'),

    C('x5', 'misc', 3,
      'Your custom fingerprints live in <code>~/nmap-data</code>. Point nmap at that directory while scanning <code>10.10.10.5</code>.',
      'nmap --datadir ~/nmap-data 10.10.10.5',
      '<code>--datadir</code> overrides where nmap looks for nmap-services, nmap-service-probes, the OS fingerprint database and the scripts directory. It is how you ship a tweaked probe set without touching the install.'),

    /* ================= METHODOLOGY COMBOS ================= */
    C('g1', 'methodology', 2,
      'Engagement day one against <code>10.10.10.0/24</code>: fast live-host sweep first, no DNS, output saved under the base name <code>hosts</code> in all formats.',
      'nmap -sn -n -oA hosts 10.10.10.0/24',
      'Sweep first, then scan only what is alive. Saving the sweep means your host list is reproducible and citable later, and <code>-n</code> keeps it quick.'),

    C('g2', 'methodology', 3,
      'Standard first pass on <code>10.10.10.5</code>: SYN-scan all TCP ports, aggressive timing, skip host discovery, save all formats as <code>full-tcp</code>.',
      'nmap -sS -p- -T4 -Pn -oA full-tcp 10.10.10.5',
      'This is the command shape to have in muscle memory. All ports because services hide high, <code>-Pn</code> because the host is known up, <code>-T4</code> because the lab is reliable, <code>-oA</code> because you will need the output again.'),

    C('g3', 'methodology', 3,
      'Follow up on the open ports 22, 80 and 445 of <code>10.10.10.5</code> with version detection, default scripts and OS detection, saved as <code>deep</code>.',
      'nmap -sV -sC -O -p 22,80,445 -oA deep 10.10.10.5',
      'The two-stage pattern: a wide fast scan to find ports, then a deep slow scan on only those ports. Running <code>-sC -sV -O</code> across all 65535 ports instead is the single most common beginner time sink.',
      { accept: ['nmap -sCV -O -p 22,80,445 -oA deep 10.10.10.5'] }),

    C('g4', 'methodology', 3,
      'Top-100 UDP sweep of <code>10.10.10.5</code> with version detection and at least 1000 packets per second, results in all formats as <code>udp-top</code>.',
      'nmap -sU --top-ports 100 -sV --min-rate 1000 -oA udp-top 10.10.10.5',
      'UDP is where DNS, SNMP, TFTP, NFS and IKE hide, and it is almost always skipped. Top ports plus a rate floor turns a day-long scan into a coffee break.'),

    C('g5', 'methodology', 4,
      'One command: every TCP port on <code>10.10.10.5</code>, the full aggressive detection bundle, only open ports shown, verbose, all output formats under <code>aggressive</code>.',
      'nmap -A -p- --open -v -oA aggressive 10.10.10.5',
      '<code>-A</code> carries <code>-O -sV -sC --traceroute</code>, so writing any of those alongside it is redundant. Across all 65535 ports this is slow and extremely loud — fine with authorisation, wrong if stealth matters.'),

    C('g6', 'methodology', 4,
      'Scan all ports of <code>10.10.10.5</code> through the zombie <code>10.10.10.9</code>, skipping host discovery, saving all formats as <code>idle</code>.',
      'nmap -sI 10.10.10.9 -p- -Pn -oA idle 10.10.10.5',
      'The idle scan composes with the usual options. <code>-Pn</code> matters more than usual here: discovery probes would come from your real address and defeat the entire point.'),

    C('g7', 'methodology', 3,
      'A web app sits on 8080 of <code>10.10.10.5</code>. Run version detection plus every HTTP NSE script, saving XML to <code>web.xml</code>.',
      'nmap -p 8080 -sV --script "http-*" -oX web.xml 10.10.10.5',
      'Version detection first so the scripts know what they are talking to, then the whole <code>http-*</code> family. XML output because this is the scan whose findings end up in the report.'),

    C('g8', 'methodology', 4,
      'Quiet-as-possible full TCP enumeration of <code>10.10.10.5</code>: SYN scan, all ports, sneaky timing, fragmented, no DNS, no ping.',
      'nmap -sS -p- -T1 -f -n -Pn 10.10.10.5',
      'Each flag removes one signal: <code>-sS</code> never completes a handshake, <code>-T1</code> stays under rate thresholds, <code>-f</code> breaks naive inspection, <code>-n</code> avoids DNS lookups that log your interest, <code>-Pn</code> sends no discovery probes.'),

    C('g9', 'methodology', 3,
      'A sweep of <code>10.10.0.0/16</code> is crawling because a few hosts are rate limited. Run it with the recommended fast template, give up on any host after 5 minutes, and save all formats as <code>sweep</code>.',
      'nmap -T4 --host-timeout 5m -oA sweep 10.10.0.0/16',
      'Rate limiting makes Nmap slow down for the hosts behind it. <code>--host-timeout</code> is the course answer: skip the slow hosts and come back to them later.'),

    C('g10', 'methodology', 2,
      'UDP-scan only the SNMP port on <code>10.10.10.5</code> and save the result in greppable format as <code>scan</code>.',
      'nmap -sU -p 161 -oG scan 10.10.10.5',
      'SNMP is UDP 161, so <code>-sU</code> is required. <code>-oG</code> writes one host per line, the format to search with <code>grep</code>.'),

    C('g11', 'methodology', 3,
      'Quiet scan of ports 22, 80 and 443 on <code>10.10.10.5</code>: SYN scan, sneaky timing, hidden among five random decoys.',
      'nmap -sS -T1 -D RND:5 -p 22,80,443 10.10.10.5',
      'Three separate ways to be less obvious: never finish the handshake, slow down, and bury your address among decoys. A small port list keeps a <code>-T1</code> scan from taking all day.'),

    /* ================= RECALL: HOST DISCOVERY ================= */
    R('rd1', 'discovery', 1, 'Which option skips host discovery and treats every target as online?', '-Pn',
      'Also accepted as <code>-P0</code> and <code>-PN</code>. The most-used flag on firewalled networks.'),
    R('rd2', 'discovery', 1, 'Which option does host discovery only, with no port scan?', '-sn',
      'Formerly <code>-sP</code>. Note the lowercase n — <code>-sN</code> is the NULL scan.'),
    R('rd3', 'discovery', 2, 'Which option lists the targets without sending them any packets?', '-sL',
      'The list scan: DNS lookups only. The quietest form of recon nmap offers.'),
    R('rd4', 'discovery', 1, 'Which option reads the target list from a file?', '-iL',
      'One host, range or CIDR block per line; <code>#</code> starts a comment.'),
    R('rd5', 'discovery', 2, 'Which option picks N random internet targets?', '-iR',
      '<code>-iR 0</code> runs forever. Authorisation first.'),
    R('rd6', 'discovery', 2, 'Which option forces an ARP ping for host discovery?', '-PR',
      'Automatic on a local segment, and unblockable there.'),
    R('rd7', 'discovery', 2, 'Which option sends a TCP SYN ping for host discovery?', '-PS',
      'Port list attaches with no space: <code>-PS80,443</code>. Default port is 80.'),
    R('rd8', 'discovery', 2, 'Which option sends a TCP ACK ping for host discovery?', '-PA',
      'Gets through stateless filters that only drop SYNs.'),
    R('rd9', 'discovery', 2, 'Which option sends a UDP ping for host discovery?', '-PU',
      'An ICMP port-unreachable reply proves the host is alive. Default port 40125.'),
    R('rd10', 'discovery', 3, 'Which option sends an ICMP echo request ping?', '-PE',
      'The familiar ping. Blocked almost everywhere on the internet edge.'),
    R('rd11', 'discovery', 3, 'Which option sends an ICMP timestamp request ping?', '-PP',
      'Often permitted where echo is blocked, because the rule writer forgot about it.'),
    R('rd12', 'discovery', 3, 'Which option sends an ICMP address-mask request ping?', '-PM',
      'The third and least-used ICMP probe type.'),
    R('rd13', 'discovery', 3, 'Which option sends an IP protocol ping?', '-PO',
      'Takes protocol numbers, not ports; defaults to 1,2,4. Do not confuse with <code>-O</code> or <code>-oA</code>.'),
    R('rd14', 'discovery', 3, 'Which option sends an SCTP INIT ping?', '-PY',
      'SCTP discovery — rarely covered by firewall rules.'),
    R('rd15', 'discovery', 1, 'Which option disables all DNS resolution?', '-n',
      'The biggest single speed win on a large sweep.'),
    R('rd16', 'discovery', 2, 'Which option forces reverse DNS even on hosts that appear down?', '-R',
      'The opposite of <code>-n</code>. PTR records for dead addresses are still intelligence.'),
    R('rd17', 'discovery', 3, 'Which option stops nmap using ARP discovery on a local segment?', '--disable-arp-ping',
      'Forces IP-level probes so you can see what the host firewall really does.'),
    R('rd18', 'discovery', 2, 'Which option excludes hosts named on the command line from the scan?', '--exclude',
      'Comma-separated hosts, ranges or CIDR blocks.'),
    R('rd19', 'discovery', 2, 'Which option excludes the hosts listed in a file?', '--excludefile',
      'The file form of <code>--exclude</code>. Targets come in via <code>-iL</code> — note the asymmetry.'),
    R('rd20', 'discovery', 2, 'Which option sets the DNS servers used for reverse lookups?', '--dns-servers',
      'Pointing at the client own resolvers usually yields much richer internal hostnames.'),

    /* ================= RECALL: SCAN TYPES ================= */
    R('rs1', 'scantypes', 1, 'Which option runs a TCP SYN half-open scan?', '-sS',
      'Needs raw sockets; nmap default when privileged.'),
    R('rs2', 'scantypes', 1, 'Which option runs a full TCP connect scan?', '-sT',
      'No privileges needed, completes the handshake, lands in application logs.'),
    R('rs3', 'scantypes', 1, 'Which option runs a UDP scan?', '-sU',
      'Slow because of ICMP rate limiting, and the only way to find DNS, SNMP and TFTP.'),
    R('rs4', 'scantypes', 2, 'Which option runs an ACK scan to map firewall rules?', '-sA',
      'Reports filtered versus unfiltered. It never reports a port open.'),
    R('rs5', 'scantypes', 3, 'Which option runs a TCP window scan?', '-sW',
      'Like the ACK scan, but reads the RST window field, which some stacks use to leak port state.'),
    R('rs6', 'scantypes', 3, 'Which option runs a Maimon (FIN/ACK) scan?', '-sM',
      'Effective against some BSD-derived stacks, which drop the probe when the port is open.'),
    R('rs7', 'scantypes', 2, 'Which option runs a NULL scan, with no TCP flags set?', '-sN',
      'Uppercase N. <code>-sn</code> is a ping sweep — the classic exam trap.'),
    R('rs8', 'scantypes', 2, 'Which option runs a FIN scan?', '-sF',
      'A bare FIN slips past rules that only watch for SYNs.'),
    R('rs9', 'scantypes', 2, 'Which option runs an Xmas scan?', '-sX',
      'FIN, PSH and URG all set at once.'),
    R('rs10', 'scantypes', 2, 'Which option runs an IP protocol scan?', '-sO',
      'Enumerates IP protocols, not ports.'),
    R('rs11', 'scantypes', 3, 'Which option runs an idle (zombie) scan?', '-sI',
      'Takes <code>zombie[:probeport]</code>. Your address never reaches the target.'),
    R('rs12', 'scantypes', 4, 'Which option runs an FTP bounce scan?', '-b',
      'Full syntax <code>-b user:pass@host:port</code>. Long obsolete, still examinable.'),
    R('rs13', 'scantypes', 3, 'Which option lets you set the TCP flags on the probe by hand?', '--scanflags',
      'Any combination of URG, ACK, PSH, RST, SYN, FIN — e.g. <code>--scanflags SYNFIN</code>.'),
    R('rs14', 'scantypes', 3, 'Which option runs an SCTP INIT scan?', '-sY',
      'The SCTP analogue of <code>-sS</code>.'),
    R('rs15', 'scantypes', 4, 'Which option runs an SCTP COOKIE-ECHO scan?', '-sZ',
      'Stealthier than <code>-sY</code>, but cannot tell open from filtered.'),

    /* ================= RECALL: PORTS ================= */
    R('rp1', 'ports', 1, 'Which option selects which ports to scan?', '-p',
      '<code>-p-</code> is all 65535; ranges, lists, service names and <code>U:</code>/<code>T:</code> prefixes all work.'),
    R('rp2', 'ports', 1, 'Which option scans only the top 100 ports?', '-F',
      'Fast mode — exactly equivalent to <code>--top-ports 100</code>.'),
    R('rp3', 'ports', 2, 'Which option scans the N most commonly open ports?', '--top-ports',
      'Ranked by real-world frequency data in nmap-services.'),
    R('rp4', 'ports', 2, 'Which option turns off port randomisation?', '-r',
      'Scans ports in consecutive order — handy when reading a packet capture alongside.'),
    R('rp5', 'ports', 3, 'Which option leaves specific ports out of the scan?', '--exclude-ports',
      'Subtracts from whatever <code>-p</code> selected.'),
    R('rp6', 'ports', 4, 'Which option scans every port more common than a given frequency ratio?', '--port-ratio',
      'The threshold form of <code>--top-ports</code>.'),

    /* ================= RECALL: DETECTION ================= */
    R('rt1', 'detection', 1, 'Which option performs service and version detection?', '-sV',
      'Where you get the exact version string that drives the exploit search.'),
    R('rt2', 'detection', 1, 'Which option performs OS fingerprinting?', '-O',
      'Wants one open and one closed port, and needs raw sockets.'),
    R('rt3', 'detection', 1, 'Which single option turns on OS detection, version detection, default scripts and traceroute?', '-A',
      'Exactly <code>-O -sV -sC --traceroute</code>. Know that expansion by heart.'),
    R('rt4', 'detection', 2, 'Which option sets version detection to maximum intensity?', '--version-all',
      'Shorthand for <code>--version-intensity 9</code>.'),
    R('rt5', 'detection', 2, 'Which option sets version detection to its lightest setting?', '--version-light',
      'Shorthand for <code>--version-intensity 2</code>.'),
    R('rt6', 'detection', 2, 'Which option sets version-detection intensity to an exact number?', '--version-intensity',
      'Scale 0 to 9, default 7.'),
    R('rt7', 'detection', 3, 'Which option limits OS detection to hosts with at least one open and one closed port?', '--osscan-limit',
      'Skips the hosts where fingerprinting would be guesswork anyway.'),
    R('rt8', 'detection', 3, 'Which option makes nmap guess the OS aggressively when nothing matches exactly?', '--osscan-guess',
      'Also spelled <code>--fuzzy</code>.'),
    R('rt9', 'detection', 2, 'Which option traces the network route to each target?', '--traceroute',
      'One of the four components of <code>-A</code>, usable on its own.'),
    R('rt10', 'detection', 3, 'Which option shows the probes and replies exchanged during version detection?', '--version-trace',
      'The quickest way to see why a service was misidentified.'),

    /* ================= RECALL: NSE ================= */
    R('rn1', 'nse', 1, 'Which option runs the default NSE script category?', '-sC',
      'Identical to <code>--script=default</code>.'),
    R('rn2', 'nse', 1, 'Which option runs named scripts or script categories?', '--script',
      'Names, categories, <code>*</code> wildcards, or boolean expressions like <code>"vuln and safe"</code>.'),
    R('rn3', 'nse', 2, 'Which option passes arguments to NSE scripts?', '--script-args',
      'Comma-separated key=value pairs, namespaced by script name where needed.'),
    R('rn4', 'nse', 2, 'Which option prints a script documentation and exits?', '--script-help',
      'Accepts categories and wildcards too.'),
    R('rn5', 'nse', 3, 'Which option rebuilds the NSE script database?', '--script-updatedb',
      'Run it after adding or editing a <code>.nse</code> file, or category selectors will not find it.'),
    R('rn6', 'nse', 3, 'Which option shows all data NSE scripts send and receive?', '--script-trace',
      'Tells you whether a silent script failed to connect or genuinely found nothing.'),
    R('rn7', 'nse', 3, 'Which option reads NSE script arguments from a file?', '--script-args-file',
      'Keeps credentials out of your shell history.'),

    /* ================= RECALL: TIMING ================= */
    R('rm1', 'timing', 1, 'Which option prefix selects the timing template (0 to 5)?', '-T',
      '0 paranoid, 1 sneaky, 2 polite, 3 normal, 4 aggressive, 5 insane.',
      { accept: ['-T0', '-T1', '-T2', '-T3', '-T4', '-T5'] }),
    R('rm2', 'timing', 2, 'Which option sets a minimum packet rate in packets per second?', '--min-rate',
      'The usual rescue for a glacial UDP scan.'),
    R('rm3', 'timing', 2, 'Which option caps the packet rate?', '--max-rate',
      'Be kind to fragile networks and old gear.'),
    R('rm4', 'timing', 2, 'Which option limits probe retransmissions?', '--max-retries',
      'Default is up to 10; <code>1</code> is much faster and slightly less accurate.'),
    R('rm5', 'timing', 2, 'Which option abandons a host after a set amount of time?', '--host-timeout',
      'Accepts <code>ms</code>, <code>s</code>, <code>m</code>, <code>h</code> suffixes, e.g. <code>15m</code>.'),
    R('rm6', 'timing', 3, 'Which option forces a minimum wait between probes to one host?', '--scan-delay',
      'Defeats IDS rules of the form "N probes in M seconds".'),
    R('rm7', 'timing', 3, 'Which option caps how many hosts are scanned in parallel?', '--max-hostgroup',
      'Smaller groups report results sooner.'),
    R('rm8', 'timing', 3, 'Which option sets the minimum number of probes kept in flight?', '--min-parallelism',
      'Stops nmap backing off its concurrency when it sees loss.'),
    R('rm9', 'timing', 4, 'Which option caps the per-probe round-trip timeout?', '--max-rtt-timeout',
      'Part of the trio with <code>--initial-rtt-timeout</code> and <code>--min-rtt-timeout</code>.'),
    R('rm10', 'timing', 4, 'Which option stops nmap slowing down for RST rate limiting?', '--defeat-rst-ratelimit',
      'Faster against Linux targets, slightly less accurate. UDP counterpart: <code>--defeat-icmp-ratelimit</code>.'),
    R('rm11', 'timing', 3, 'Which option sets the minimum number of hosts scanned in parallel?', '--min-hostgroup',
      'Bigger groups are more efficient but delay all output.'),

    /* ================= RECALL: EVASION ================= */
    R('re1', 'evasion', 1, 'Which option fragments the probe packets?', '-f',
      'Countable: <code>-ff</code> fragments further.'),
    R('re2', 'evasion', 2, 'Which option fragments to a specific custom MTU?', '--mtu',
      'Must be a multiple of 8.'),
    R('re3', 'evasion', 1, 'Which option performs a decoy scan?', '-D',
      '<code>ME</code> marks your real position; <code>RND:10</code> makes ten random decoys.'),
    R('re4', 'evasion', 2, 'Which option spoofs the source IP address?', '-S',
      'You will not see the replies. Normally paired with <code>-e</code>.'),
    R('re5', 'evasion', 2, 'Which option chooses the outgoing network interface?', '-e',
      'Required alongside <code>-S</code>, and useful when several interfaces could route.'),
    R('re6', 'evasion', 2, 'Which long option sets a fixed source port?', '--source-port',
      'Short form <code>-g</code>. Port 53 walks through a lot of lazy ACLs.',
      { accept: ['-g'] }),
    R('re7', 'evasion', 2, 'Which option pads packets with a given number of random bytes?', '--data-length',
      'Default probes have an empty payload, which is itself a signature.'),
    R('re8', 'evasion', 2, 'Which option spoofs the source MAC address?', '--spoof-mac',
      'Takes a MAC, an OUI prefix, a vendor name, or <code>0</code> for random. Local segment only.'),
    R('re9', 'evasion', 3, 'Which option sends packets with a deliberately bad checksum?', '--badsum',
      'A reply proves a middlebox is answering, because real stacks drop it.'),
    R('re10', 'evasion', 3, 'Which option sets the outgoing IP TTL?', '--ttl',
      'The basis of the firewalk technique for locating a filter.'),
    R('re11', 'evasion', 3, 'Which option relays the scan through HTTP or SOCKS4 proxies?', '--proxies',
      'Applies to connect-style traffic only, not raw-packet scans.'),
    R('re12', 'evasion', 3, 'Which option shuffles the order the targets are scanned in?', '--randomize-hosts',
      'A tidy sequential sweep is an obvious signature.'),
    R('re13', 'evasion', 4, 'Which option sends packets with custom IP options, including source routing?', '--ip-options',
      'Accepts <code>L</code> for loose and <code>S</code> for strict source routing, among others.'),
    R('re14', 'evasion', 3, 'Which option appends a literal ASCII string to every packet?', '--data-string',
      'The content-controlled sibling of <code>--data-length</code>; <code>--data</code> takes hex.'),

    /* ================= RECALL: OUTPUT ================= */
    R('ro1', 'output', 1, 'Which option writes normal output to a file?', '-oN',
      'What you see on screen, saved.'),
    R('ro2', 'output', 1, 'Which option writes XML output?', '-oX',
      'The format Metasploit <code>db_import</code> and most reporting tools want.'),
    R('ro3', 'output', 1, 'Which option writes grepable output?', '-oG',
      'One host per line, for shell pipelines. Officially deprecated, universally used.'),
    R('ro4', 'output', 1, 'Which option writes normal, XML and grepable output all at once?', '-oA',
      'Writes <code>base.nmap</code>, <code>base.xml</code> and <code>base.gnmap</code>. Make it a habit.'),
    R('ro5', 'output', 2, 'Which option writes the joke script-kiddie output format?', '-oS',
      'A joke format, but the course lists it with the real ones, so know it when you see it as a wrong option.'),
    R('ro6', 'output', 1, 'Which option increases verbosity?', '-v',
      'Countable: <code>-vv</code>, <code>-vvv</code>. Shows results as they are found.'),
    R('ro7', 'output', 2, 'Which option increases debugging output?', '-d',
      'Countable too, and far noisier than <code>-v</code>.'),
    R('ro8', 'output', 1, 'Which option shows only open ports?', '--open',
      'Essential on full-range or wide scans.'),
    R('ro9', 'output', 2, 'Which option explains why each port is in the state reported?', '--reason',
      'Shows <code>reset</code>, <code>no-response</code>, <code>admin-prohibited</code> and friends.'),
    R('ro10', 'output', 2, 'Which option dumps every packet sent and received?', '--packet-trace',
      'The best teaching tool nmap has.'),
    R('ro11', 'output', 2, 'Which option resumes an aborted scan from its output file?', '--resume',
      'Reads normal or grepable output. Takes no other options.'),
    R('ro12', 'output', 2, 'Which option appends to output files instead of overwriting them?', '--append-output',
      'Without it nmap truncates the file.'),
    R('ro13', 'output', 2, 'Which option prints the host interfaces and routes, then exits?', '--iflist',
      'First stop when a scan leaves by the wrong interface.'),
    R('ro14', 'output', 3, 'Which option prints a periodic progress update?', '--stats-every',
      'e.g. <code>--stats-every 30s</code>. Pressing Enter mid-scan does it once.'),

    /* ================= RECALL: MISC ================= */
    R('rx1', 'misc', 1, 'Which option enables IPv6 scanning?', '-6',
      'Required before nmap will accept an IPv6 literal.'),
    R('rx2', 'misc', 3, 'Which option makes nmap assume it has no raw-socket privileges?', '--unprivileged',
      'Forces connect scans. The mirror flag is <code>--privileged</code>.'),
    R('rx3', 'misc', 3, 'Which option points nmap at a different data-file directory?', '--datadir',
      'Covers nmap-services, nmap-service-probes, fingerprints and scripts.'),
    R('rx4', 'misc', 3, 'Which option scans every address a hostname resolves to?', '--resolve-all',
      'By default only the first address is scanned.'),
    R('rx5', 'misc', 2, 'Which option uses the operating system resolver instead of nmap own?', '--system-dns',
      'Slower, but it respects hosts files, split-horizon DNS and VPN resolvers.'),

    /* ================= READING SCAN OUTPUT ================= */
    S('w1', 'reading', 1, 'What state is port 445 in?', 'filtered',
      '<b>filtered</b> means no usable reply came back at all: the probe was dropped, or answered with an ICMP unreachable. Contrast with <b>closed</b>, where the host actively sent a RST. Closed proves the host is reachable and nothing is listening; filtered proves only that something is in the way.',
      { output: OUT.syn }),

    S('w2', 'reading', 3, 'How many TCP ports did nmap probe on this host in total?', '1000',
      'Add the summary line to the list: 997 not shown plus the 3 printed makes 1000 — the default top-1000 set. That "Not shown" line is how you confirm the scope of a scan you are reading in someone else report, and how you spot that nobody passed <code>-p-</code>.',
      { output: OUT.syn, accept: ['1,000'] }),

    C('w3', 'reading', 2,
      'Port 445 came back filtered while 22 and 80 answered. Re-scan <code>10.10.10.5</code> across all 65535 ports, skipping host discovery, and show why each port is in the state it reports.',
      'nmap -p- -Pn --reason 10.10.10.5',
      'When a well-known port is filtered but its neighbours are not, you are looking at a rule rather than a dead host. <code>--reason</code> separates "dropped silently" from "actively rejected", and the full range catches whatever was moved out of the default 1000.',
      { output: OUT.syn }),

    S('w4', 'reading', 2, 'Ports 25 and 80 are both filtered. Which one was silently dropped?', '80',
      'Read the REASON column. Port 25 got <code>admin-prohibited</code> — a router or firewall answered with an ICMP type 3 code 13, so you know a device is there and it is refusing you on purpose. Port 80 got <code>no-response</code>: nothing came back at all.',
      { output: OUT.reason, accept: ['80/tcp', 'http'] }),

    R('w5', 'reading', 1, 'Which option added the REASON column to this output?', '--reason',
      'Worth turning on by default once you are past the basics: the state alone collapses several very different situations into one word.',
      { output: OUT.reason }),

    S('w6', 'reading', 2, 'What TTL did the SYN/ACK from port 22 arrive with?', '64',
      'Initial TTLs are a cheap OS tell: Linux and most Unix start at 64, Windows at 128, many network appliances at 255. The host also answered the ping with <code>ttl 63</code>, one less — so there is a single router between you and it.',
      { output: OUT.reason }),

    R('w7', 'reading', 3, 'Which scan type produces the "unfiltered" state seen here?', '-sA',
      'Only the ACK scan reports unfiltered. It fires a bare ACK: a RST back means the packet reached the host, so the port is unfiltered; silence or an ICMP unreachable means filtered.',
      { output: OUT.ack }),

    S('w8', 'reading', 3,
      'Which single word in this output means "the probe got through, but I still cannot tell you if anything is listening"?',
      'unfiltered',
      'This is the point people miss about <code>-sA</code>: it is a firewall-mapping tool, not a port scanner. Ports 22 and 80 are reachable, but whether a service is bound to them needs a separate <code>-sS</code> or <code>-sV</code>.',
      { output: OUT.ack }),

    S('w9', 'reading', 2, 'What state is UDP port 161 in?', 'open|filtered',
      'UDP has no handshake. A reply proves open and an ICMP port-unreachable proves closed, but silence could be either an open service that ignores nmap probe or a filter eating the packet — so nmap reports both at once.',
      { output: OUT.udp, accept: ['open/filtered', 'open or filtered', 'openfiltered'] }),

    S('w10', 'reading', 3, 'Which of these three UDP ports did the host actively prove nothing is listening on?', '500',
      'Only <b>closed</b> is positive evidence, and it comes from an ICMP port-unreachable. Hosts rate-limit those replies, which is exactly why UDP scans are so slow — nmap has to wait to be sure that silence really was silence.',
      { output: OUT.udp, accept: ['500/udp', 'isakmp'] }),

    C('w11', 'reading', 3,
      'UDP 161 is open|filtered. Settle it by pulling the SNMP system description from <code>10.10.10.5</code> with NSE.',
      'nmap -sU -p 161 --script snmp-sysdescr 10.10.10.5',
      'The way out of open|filtered is to speak the protocol. If <code>snmp-sysdescr</code> returns a system string, the port is genuinely open and you have the device description for free. <code>-sU</code> is mandatory and is the step most people forget.',
      { output: OUT.udp }),

    S('w12', 'reading', 1, 'How many hosts are up?', '3',
      'The <code>Nmap done:</code> line is the one to read first on a sweep — "256 IP addresses (3 hosts up)" tells you the scope covered and the hit rate in one line.',
      { output: OUT.sweep }),

    R('w13', 'reading', 3, 'MAC addresses appear in this sweep. Which discovery method did nmap therefore use?', '-PR',
      'Nmap can only see a MAC address on its own layer-2 segment, so this sweep went out as ARP. That is good news: ARP cannot be firewalled off, so "host is up" here is certain in a way an ICMP result never is.',
      { output: OUT.sweep }),

    C('w14', 'reading', 3,
      'Follow the sweep with a full TCP port scan of exactly the three live hosts, saving all three formats under <code>tcp</code>.',
      'nmap -sS -p- -oA tcp 10.10.10.1 10.10.10.5 10.10.10.20',
      'Sweep first, then scan only what answered — on a /24 that is three hosts instead of 256. Targets can be listed one after another on the command line; past a handful, put them in a file and use <code>-iL</code>.',
      { output: OUT.sweep }),

    S('w15', 'reading', 2, 'One service version here is a famously backdoored release. Which one?', 'vsftpd 2.3.4',
      'vsftpd 2.3.4 shipped briefly with a backdoor that opens a root shell on port 6200 when a username containing <code>:)</code> is sent. Reading version strings for known-bad releases is most of what <code>-sV</code> output is for.',
      { output: OUT.versions, accept: ['vsftpd2.3.4', '2.3.4', 'vsftpd'] }),

    C('w16', 'reading', 3,
      'Confirm the FTP backdoor on <code>10.10.10.5</code> with the NSE script written for it.',
      'nmap -p 21 --script ftp-vsftpd-backdoor 10.10.10.5',
      'Nmap ships named scripts for several specific backdoors and the naming follows the service: <code>ftp-vsftpd-backdoor</code>, <code>smtp-vuln-cve2010-4344</code>, <code>irc-unrealircd-backdoor</code>. Targeting one by name beats running the whole <code>vuln</code> category.',
      { output: OUT.versions }),

    S('w17', 'reading', 2, 'Which CVE does this script result name?', 'CVE-2017-0143',
      'NSE prints identifiers in an <code>IDs:</code> line. Lifting the exact CVE straight from scan output, rather than from memory, is what keeps a report defensible.',
      { output: OUT.ms17, accept: ['cve:cve-2017-0143', '2017-0143'] }),

    S('w18', 'reading', 1, 'What is this vulnerability commonly called?', 'EternalBlue',
      'MS17-010 is EternalBlue, the SMBv1 remote code execution used by WannaCry and NotPetya. On an internal engagement an unpatched 445 answering this way is usually the shortest path to a shell.',
      { output: OUT.ms17, accept: ['eternal blue', 'ms17-010', 'ms17010'] }),

    S('w19', 'reading', 2, 'What is the weakest cipher grade this server offers?', 'C',
      'The <code>least strength</code> line is the summary you quote in a finding. The C comes from 3DES under TLS 1.0 — the TLS 1.2 suite beside it grades A, which is why the server looks fine until you read the whole block.',
      { output: OUT.ssl, accept: ['grade c'] }),

    S('w20', 'reading', 2, 'Which TLS version should be turned off on the strength of this output?', 'TLSv1.0',
      'TLS 1.0 is deprecated and the only thing holding the grade down. The remediation writes itself: disable TLS 1.0 and the 3DES suite, leave 1.2 and above.',
      { output: OUT.ssl, accept: ['tls 1.0', 'tlsv1', 'tls1.0', '1.0'] }),

    S('w21', 'reading', 2, 'What confidence did nmap put on its best OS guess?', '88%',
      'A "JUST GUESSING" line with a percentage is a lead, never a fact. Write "probably Linux 3.x/4.x" in your notes, not in your report, until something else corroborates it.',
      { output: OUT.osguess, accept: ['88', '88 percent'] }),

    R('w22', 'reading', 3,
      'Nmap warns it could not find one open and one closed port. Which option makes it skip such hosts instead of guessing at them?',
      '--osscan-limit',
      'Fingerprinting compares the stack response on an open port against a closed one. Without both, the result is the hedged guess you see here. Across a wide range <code>--osscan-limit</code> saves real time by not trying.',
      { output: OUT.osguess }),

    S('w23', 'reading', 2, 'How many hops away is the target?', '2',
      '<code>Network Distance</code> comes from the TTL of the replies. Two hops means one router between you and the host — useful for working out whether a filter you found is on the host itself or on the path.',
      { output: OUT.osguess }),

    R('w24', 'reading', 2, 'Which output option produces lines in this shape?', '-oG',
      'Grepable output: one host per line, tab-separated fields, ports packed as <code>port/state/proto//service///</code>. Built so <code>grep</code>, <code>cut</code> and <code>awk</code> can get at it, which is why it has outlived its own deprecation.',
      { output: OUT.grep }),

    S('w25', 'reading', 2, 'Which port on this line is not open?', '443',
      'Each port field reads <code>number/state/protocol//service///</code>. The quick extraction everyone writes is <code>grep "/open/" scan.gnmap</code>, which is exactly why the state sits in the field it does.',
      { output: OUT.grep, accept: ['443/tcp', 'https'] }),

    R('w26', 'reading', 3, 'Which scan type is this packet trace showing?', '-sS',
      'SYN out, SYN/ACK back, RST out. The handshake is never completed, which is the whole definition of a half-open scan. A <code>-sT</code> trace would show an ACK there instead and then a graceful close.',
      { output: OUT.trace }),

    S('w27', 'reading', 1, 'What state is port 22 in, according to this trace?', 'open',
      'The SYN/ACK is the proof. A closed port would have answered RST/ACK, and a filtered one would have answered nothing at all.',
      { output: OUT.trace }),

    R('w28', 'reading', 1, 'The host is definitely online. Which single option gets this scan to run anyway?', '-Pn',
      'Nmap tells you the answer in the note, and this is still the most common "nmap found nothing" problem there is. The host simply drops the discovery probes, so nmap never gets as far as the port scan.',
      { output: OUT.down }),

    S('w29', 'reading', 2, 'What state are the 65,532 ports that are not listed in?', 'filtered',
      'A handful of open ports against a wall of filtered ones is the signature of a default-deny firewall. Compare it to <code>997 closed tcp ports (reset)</code>, which says the host itself is reachable and simply has nothing listening.',
      { output: OUT.wall }),

    S('w30', 'reading', 2, 'Which listed service points to a Windows host?', 'ms-wbt-server',
      '<code>ms-wbt-server</code> on 3389 is RDP. Port 3389 answering at all is a strong Windows signal before you have run <code>-O</code>, and it is the obvious next target for <code>rdp-ntlm-info</code>.',
      { output: OUT.wall, accept: ['rdp', '3389', '3389/tcp'] }),

    C('w31', 'reading', 4,
      'Every default port is filtered. Try again against <code>10.10.10.5</code> across all 65535 ports, fragmenting the probes and skipping host discovery.',
      'nmap -p- -f -Pn 10.10.10.5',
      'When the default 1000 come back uniformly filtered, two things are worth testing before you conclude the host is locked down: whether anything is listening outside the default range, and whether the filter reassembles fragments.',
      { output: OUT.allfilt }),

    S('w32', 'reading', 2, 'Which port did nmap fail to identify with confidence?', '8443',
      'A trailing question mark on the service means nmap matched the port number but could not confirm it from the response. Treat <code>ssl/https-alt?</code> as unknown and go and look.',
      { output: OUT.winrm, accept: ['8443/tcp'] }),

    C('w33', 'reading', 3,
      'Port 5985 is WinRM. Pull the NTLM information it leaks from <code>10.10.10.5</code> with NSE.',
      'nmap -p 5985 --script http-ntlm-info 10.10.10.5',
      'WinRM speaks HTTP, so the <code>http-*</code> scripts apply to it. <code>http-ntlm-info</code> returns the domain, FQDN and OS build from an unauthenticated request — the same free intelligence <code>rdp-ntlm-info</code> gives you on 3389.',
      { output: OUT.winrm }),

    S('w34', 'reading', 2, 'What is the IP address of the router between you and the target?', '10.10.14.1',
      'Hop 1 is your gateway and the final hop is the target. On an internal engagement the intermediate hops are a free map of the routed segments, and often the first hint that you have reached a different VLAN.',
      { output: OUT.traceroute }),

    S('w35', 'reading', 2, 'Which discovered path is most likely to hand you files directly?', '/backup/',
      'Directory listing plus the word backup is the combination to chase first: it usually means downloadable archives, database dumps or configuration files with credentials in them.',
      { output: OUT.httpenum, accept: ['backup', '/backup'] }),

    S('w36', 'reading', 2, 'Which FTP response code confirms the anonymous login succeeded?', '230',
      'FTP 230 is "User logged in, proceed". Nmap prints the raw code because it is the unambiguous evidence — the wording of the banner is up to the server.',
      { output: OUT.ftpanon }),

    S('w37', 'reading', 1, 'Name the file exposed by the anonymous login.', 'backup.sql',
      '<code>ftp-anon</code> lists the root directory as well as reporting the login, so a single default script run can turn up a world-readable database dump without you ever connecting by hand.',
      { output: OUT.ftpanon }),

    S('w38', 'reading', 1, 'What is the Active Directory domain name?', 'corp.local',
      '<code>smb-os-discovery</code> gives up the domain, forest, exact build and system time without authentication. The system time matters more than it looks — Kerberos attacks need your clock within five minutes of the domain controller.',
      { output: OUT.smbos }),

    S('w39', 'reading', 3, 'The computer name and the forest name together point to one role for this host. What is it?', 'domain controller',
      'A host named DC01 that knows its own forest name is a domain controller. That reframes the whole engagement: LDAP, Kerberos, DNS and SMB all become priority targets on this one address.',
      { output: OUT.smbos, accept: ['dc', 'a domain controller', 'ad domain controller'] }),

    S('w40', 'reading', 2, 'What proxy software and version is running?', 'Squid 4.10',
      'Two independent sources agree here: the VERSION column from <code>-sV</code> and the <code>http-server-header</code> script. When they disagree, trust neither and go and look by hand.',
      { output: OUT.squid, accept: ['squid http proxy 4.10', 'squid/4.10', 'squid 4.10'] }),

    C('w41', 'reading', 3,
      'Grab the page title and the HTTP methods allowed on <code>10.10.10.5</code> port 8080 using NSE.',
      'nmap -p 8080 --script http-title,http-methods 10.10.10.5',
      'Several scripts run from one <code>--script</code> by listing them comma-separated. <code>http-methods</code> is the one that turns up PUT and DELETE left enabled on a forgotten endpoint.',
      { output: OUT.squid }),

    R('w42', 'reading', 3, 'Which option caused this warning?', '--max-retries',
      'The cap in the message is the value you passed. A low cap is the right trade on a big scan, but warnings like this are nmap telling you some results may be false negatives — worth a slower re-scan of anything important.',
      { output: OUT.retries }),

    R('w43', 'reading', 3, 'Which option produced this message?', '--host-timeout',
      'One black-hole host can otherwise stall an entire sweep. Seeing this line means you traded that host for the rest of the scan — note which address was skipped so you can come back to it alone.',
      { output: OUT.hosttimeout }),

    /* ---- the practice exam's Nmap question: name the script, identify the
     * service, choose the output option ---- */
    S('w44', 'reading', 1, 'Which NSE script produced the indented block under port 80?', 'http-headers',
      'Script output is indented under the port it ran against and starts with the script name and a colon. That label is the answer whenever a question shows you output and asks which script made it.',
      { output: OUT.httphdr, accept: ['--script http-headers', '--script=http-headers', 'http-headers.nse'] }),

    S('w45', 'reading', 1, 'Which web server software and version is this host running?', 'Apache 2.4.41',
      'The VERSION column from <code>-sV</code> says <code>Apache httpd 2.4.41</code> and the <code>Server:</code> header agrees. Two sources that match are worth more than one.',
      { output: OUT.httphdr, accept: ['apache httpd 2.4.41', 'apache/2.4.41', 'httpd 2.4.41', 'apache 2.4.41 (ubuntu)', 'apache httpd 2.4.41 ((ubuntu))'] }),

    C('w46', 'reading', 3,
      'Run the same script again against port 80 of <code>192.168.2.15</code>, and this time save the results as XML in <code>http_scan.xml</code>.',
      'nmap -p 80 --script http-headers -oX http_scan.xml 192.168.2.15',
      '<code>-oX</code> writes XML, the format other tools import. The practice exam asked for exactly this choice after showing the scan.',
      { output: OUT.httphdr }),

    S('w47', 'reading', 1, 'Which NSE script produced this output?', 'rdp-enum-encryption',
      'Read it off the label above the results. The script lists the security layers and encryption levels the RDP service accepts, which is how you evidence weak RDP encryption.',
      { output: OUT.rdpenc, accept: ['--script rdp-enum-encryption', '--script=rdp-enum-encryption', 'rdp-enum-encryption.nse'] }),

    S('w48', 'reading', 1, 'Which remote-access service is listening here? Give its everyday name.', 'RDP',
      'Port 3389, which nmap labels <code>ms-wbt-server</code> and identifies as Microsoft Terminal Services: Remote Desktop Protocol. It usually means a Windows machine used for remote management or user access.',
      { output: OUT.rdpenc, accept: ['remote desktop', 'remote desktop protocol', 'ms-wbt-server', 'terminal services', 'microsoft terminal services'] }),

    C('w49', 'reading', 2,
      'Run the same script against the same service on <code>192.168.2.20</code>, scanning only its port.',
      'nmap -p 3389 --script rdp-enum-encryption 192.168.2.20',
      'Name the script with <code>--script</code> and limit the scan to the port it applies to with <code>-p</code>.',
      { output: OUT.rdpenc }),

    S('w50', 'reading', 1, 'Which NSE script found these paths?', 'http-enum',
      '<code>http-enum</code> requests a list of well-known paths and reports the ones that exist. It is the Nmap step of website enumeration, before a dedicated tool such as Dirb or WPScan.',
      { output: OUT.httpenum, accept: ['--script http-enum', '--script=http-enum', 'http-enum.nse'] }),

    S('w51', 'reading', 1, 'Which NSE script produced this output?', 'smb-os-discovery',
      'The label above the results again. <code>smb-os-discovery</code> asks the SMB service for the OS, computer name and domain, with no credentials.',
      { output: OUT.smbos, accept: ['--script smb-os-discovery', '--script=smb-os-discovery', 'smb-os-discovery.nse'] }),

    S('w52', 'reading', 1, 'Which NSE script reported the anonymous login?', 'ftp-anon',
      '<code>ftp-anon</code> tries an anonymous login and lists what it can see. It is one of the default scripts, so <code>-sC</code> runs it too.',
      { output: OUT.ftpanon, accept: ['--script ftp-anon', '--script=ftp-anon', 'ftp-anon.nse'] }),

    R('w53', 'reading', 2, 'Which scan type produced this output?', '-sO',
      'The first column is PROTOCOL, not PORT: this is the IP protocol scan, which walks the protocol field in the IP header. Protocols that send nothing back show as open|filtered, for the same reason a silent UDP port does.',
      { output: OUT.proto }),

    /* ================= PENTEST+ BASICS: COMMON PORTS =================
     * Port numbers are not nmap flags, but every scan result is read through
     * them and PenTest+ asks for them directly. Know these cold. */
    S('bp1', 'basics', 1, 'What port does FTP use for its control channel?', '21',
      'FTP control is TCP 21. In active mode the server sends data from port 20, which is why <code>--source-port 20</code> sometimes slips through old firewall rules.'),
    S('bp2', 'basics', 1, 'What port does SSH use?', '22',
      'TCP 22. The banner nmap grabs here (e.g. <code>OpenSSH 8.2p1 Ubuntu</code>) often gives away the OS release too.'),
    S('bp3', 'basics', 1, 'What port does Telnet use?', '23',
      'TCP 23. Everything, credentials included, crosses the wire in cleartext — finding it open is a finding in itself.'),
    S('bp4', 'basics', 1, 'What port does SMTP use?', '25',
      'TCP 25 for server-to-server mail. Submission is 587, and SMTPS is 465. Scripts like <code>smtp-enum-users</code> target 25.'),
    S('bp5', 'basics', 1, 'What port does DNS use?', '53',
      'Port 53 on both protocols: UDP for ordinary queries, TCP for zone transfers and large responses. A scan that only does TCP sees half the story.'),
    S('bp6', 'basics', 2, 'What port does TFTP use?', '69',
      'UDP 69. TFTP has no authentication at all, so an open TFTP server on a network device often hands out its configuration file to anyone who asks.'),
    S('bp7', 'basics', 1, 'What port does HTTP use?', '80',
      'TCP 80. Common alternates to recognise in scan output: 8080, 8000 and 8008.'),
    S('bp8', 'basics', 2, 'What port does Kerberos use?', '88',
      'Port 88. Kerberos open on a Windows host is the single strongest sign you have found a domain controller.'),
    S('bp9', 'basics', 2, 'What port does POP3 use?', '110',
      'TCP 110, or 995 for POP3S. Like Telnet and FTP, plain POP3 sends credentials in cleartext.'),
    S('bp10', 'basics', 2, 'What port does rpcbind (portmapper) use?', '111',
      'Port 111. It maps RPC services to their ports, which makes it the way in to NFS enumeration with <code>nfs-showmount</code>.'),
    S('bp11', 'basics', 2, 'What port does NTP use?', '123',
      'UDP 123. Worth knowing for Kerberos work, where your clock has to be within five minutes of the domain controller.'),
    S('bp12', 'basics', 2, 'What port does the Microsoft RPC endpoint mapper use?', '135',
      'TCP 135. It is open on practically every Windows host, so it is a reliable Windows tell during a sweep.'),
    S('bp13', 'basics', 2, 'What port does the NetBIOS session service use?', '139',
      'TCP 139 carries SMB over NetBIOS on older systems. Modern SMB runs directly on 445; seeing both open usually means a Windows host.'),
    S('bp14', 'basics', 2, 'What port does IMAP use?', '143',
      'TCP 143, or 993 for IMAPS.'),
    S('bp15', 'basics', 1, 'What port does SNMP use?', '161',
      'UDP 161, with traps sent to 162. Because it is UDP, finding it means running <code>-sU</code> — a default TCP scan never will.'),
    S('bp16', 'basics', 2, 'What port does LDAP use?', '389',
      'TCP/UDP 389, or 636 for LDAPS. LDAP open alongside 88 and 445 points to a domain controller.'),
    S('bp17', 'basics', 1, 'What port does HTTPS use?', '443',
      'TCP 443. The usual first scripts against it are <code>ssl-enum-ciphers</code> and <code>ssl-cert</code>.'),
    S('bp18', 'basics', 1, 'What port does SMB use when it runs directly over TCP?', '445',
      'TCP 445, the target of EternalBlue (MS17-010) and of most Windows enumeration scripts.'),
    S('bp19', 'basics', 2, 'What port does LDAPS use?', '636',
      'TCP 636 — LDAP over TLS. The plain-text version is 389.'),
    S('bp20', 'basics', 2, 'What port does Microsoft SQL Server use by default?', '1433',
      'TCP 1433, with the SQL Browser service on UDP 1434. <code>ms-sql-info</code> is the script to start with.'),
    S('bp21', 'basics', 3, 'What port does the Oracle database listener use by default?', '1521',
      'TCP 1521, the TNS listener.'),
    S('bp22', 'basics', 2, 'What port does NFS use?', '2049',
      'Port 2049, reached by way of rpcbind on 111. A world-readable export is one of the classic easy wins.'),
    S('bp23', 'basics', 1, 'What port does MySQL use?', '3306',
      'TCP 3306. Exposed beyond localhost it is worth a <code>mysql-empty-password</code> check.'),
    S('bp24', 'basics', 1, 'What port does RDP use?', '3389',
      'TCP 3389, which nmap names <code>ms-wbt-server</code>. <code>rdp-ntlm-info</code> pulls the domain and OS build from it without logging in.'),
    S('bp25', 'basics', 2, 'What port does PostgreSQL use?', '5432',
      'TCP 5432.'),
    S('bp26', 'basics', 2, 'What port does VNC use for its first display?', '5900',
      'TCP 5900 for display :0, 5901 for :1 and so on.'),
    S('bp27', 'basics', 2, 'What port does WinRM use over plain HTTP?', '5985',
      'TCP 5985 for HTTP and 5986 for HTTPS. Valid credentials plus open WinRM usually means a remote shell.'),

    /* reverse direction: port number in, service out */
    S('bs1', 'basics', 1, 'Which service runs on TCP 445?', 'SMB',
      'Server Message Block, which nmap labels <code>microsoft-ds</code>.',
      { accept: ['microsoft-ds', 'cifs', 'server message block'] }),
    S('bs2', 'basics', 1, 'Which service runs on TCP 3389?', 'RDP',
      'Remote Desktop Protocol, shown by nmap as <code>ms-wbt-server</code>.',
      { accept: ['ms-wbt-server', 'remote desktop', 'remote desktop protocol'] }),
    S('bs3', 'basics', 2, 'Which service runs on port 88?', 'Kerberos',
      'Kerberos authentication. Seeing it is the giveaway that a host is a domain controller.',
      { accept: ['kerberos-sec', 'krb5'] }),
    S('bs4', 'basics', 2, 'Which service runs on UDP 161?', 'SNMP',
      'Simple Network Management Protocol. Default community strings like <code>public</code> still turn up surprisingly often.',
      { accept: ['simple network management protocol'] }),
    S('bs5', 'basics', 2, 'Which service runs on TCP 5985?', 'WinRM',
      'Windows Remote Management over HTTP. Nmap often labels it <code>wsman</code> or plain <code>http</code>.',
      { accept: ['wsman', 'windows remote management'] }),
    S('bs6', 'basics', 2, 'Which service runs on TCP 1433?', 'MSSQL',
      'Microsoft SQL Server.',
      { accept: ['ms-sql', 'ms-sql-s', 'sql server', 'microsoft sql server', 'mssql server'] }),
    S('bs7', 'basics', 2, 'Which service runs on port 2049?', 'NFS',
      'The Network File System.',
      { accept: ['network file system'] }),
    S('bs8', 'basics', 2, 'Which service runs on TCP 636?', 'LDAPS',
      'LDAP over TLS.',
      { accept: ['ldap over ssl', 'ldap over tls', 'secure ldap', 'ssl/ldap'] }),

    /* ================= PENTEST+ BASICS: HOW SCANNING WORKS ================= */
    S('bc1', 'basics', 1, 'A SYN scan sends a SYN and gets a SYN/ACK back. What state does nmap report?', 'open',
      'The SYN/ACK means a service accepted the connection. Nmap then sends a RST instead of completing the handshake, which is what makes it a half-open scan.'),
    S('bc2', 'basics', 1, 'A SYN scan sends a SYN and gets a RST back. What state does nmap report?', 'closed',
      'A RST means the host is reachable and nothing is listening on that port. Closed is useful information: it proves the host is up and the port is not filtered.'),
    S('bc3', 'basics', 1, 'A SYN scan gets no reply at all, even after retransmitting. What state does nmap report?', 'filtered',
      'Silence means something, usually a firewall, dropped the probe. Nmap cannot tell whether a service is behind it.'),
    S('bc4', 'basics', 2, 'A SYN scan gets back an ICMP type 3 code 13 (administratively prohibited). What state does nmap report?', 'filtered',
      'An ICMP unreachable also means filtered, but unlike silence it proves a device is actively rejecting you — <code>--reason</code> shows which kind you got.'),
    S('bc5', 'basics', 2, 'A UDP probe gets back an ICMP port unreachable (type 3 code 3). What state does nmap report?', 'closed',
      'For UDP, ICMP port unreachable is the only proof that a port is closed. Hosts rate-limit those messages, which is why UDP scans are slow.'),
    S('bc6', 'basics', 2, 'A UDP probe gets no reply at all. What state does nmap report?', 'open|filtered',
      'UDP has no handshake, so silence could be an open service that ignored the probe or a firewall that dropped it. Version detection (<code>-sV</code>) is the usual way to settle it.',
      { accept: ['open/filtered', 'open or filtered', 'openfiltered'] }),
    S('bc7', 'basics', 3, 'Which port state is reported only by the IP ID idle scan?', 'closed|filtered',
      'The idle scan infers state from the zombie IP ID counter, and from that it cannot tell a closed port from a filtered one.',
      { accept: ['closed/filtered', 'closed or filtered', 'closedfiltered'] }),
    S('bc8', 'basics', 2, 'How many port states does nmap define?', '6',
      'Six: open, closed, filtered, unfiltered, open|filtered and closed|filtered.',
      { accept: ['six'] }),
    S('bc9', 'basics', 1, 'By default, how many TCP ports does nmap scan?', '1000',
      'The 1000 most common ports from nmap-services — not ports 1 to 1000. Anything outside that list needs <code>-p</code> or <code>-p-</code>.',
      { accept: ['1,000', 'top 1000'] }),
    S('bc10', 'basics', 1, 'In the TCP three-way handshake, which flags does the server send back in reply to a SYN?', 'SYN/ACK',
      'SYN, then SYN/ACK, then ACK. A SYN scan stops after the second step, and a connect scan (<code>-sT</code>) completes all three.',
      { accept: ['syn-ack', 'synack', 'syn ack', 'syn,ack', 'syn+ack', 'syn and ack'] }),
    S('bc11', 'basics', 2, 'A SYN scan never completes the handshake. Which TCP flag does nmap send instead of the final ACK?', 'RST',
      'The RST tears the half-open connection down before the application ever sees it, so it is not logged as a completed connection.',
      { accept: ['reset', 'rst flag'] }),
    R('bc12', 'basics', 1, 'Which scan type does nmap use by default when run as root?', '-sS',
      'With raw-socket privileges nmap defaults to the SYN scan. Without them it falls back to <code>-sT</code>.'),
    R('bc13', 'basics', 1, 'Which scan type does nmap fall back to without root or raw-socket privileges?', '-sT',
      'The connect scan uses the operating system connect() call, so it needs no special privileges, but it completes the handshake and shows up in application logs.'),
    S('bc14', 'basics', 1, 'What number is nmap default timing template?', '3',
      '<code>-T3</code>, called normal. You get it whenever you do not pass <code>-T</code>.',
      { accept: ['-t3', 't3', 'normal'] }),
    S('bc15', 'basics', 2, 'What is the name of the <code>-T0</code> timing template?', 'paranoid',
      'From slowest to fastest: paranoid, sneaky, polite, normal, aggressive, insane. 0 and 1 are for evading IDS.'),
    S('bc16', 'basics', 1, 'What is the name of the <code>-T4</code> timing template?', 'aggressive',
      'Aggressive is the usual choice on a fast, reliable network such as a lab or a local subnet.'),
    S('bc17', 'basics', 3, 'What is the name of the <code>-T5</code> timing template?', 'insane',
      'Insane trades accuracy for speed and can miss ports on anything but a very fast network.'),
    R('bc18', 'basics', 2, '<code>-A</code> turns on <code>-O</code>, <code>-sV</code>, <code>-sC</code> and which fourth option?', '--traceroute',
      'Remembering all four parts of <code>-A</code> lets you work out what it will and will not do in a scenario question.'),
    S('bc19', 'basics', 1, 'Which NSE script category does <code>-sC</code> run?', 'default',
      '<code>-sC</code> is exactly <code>--script=default</code>: scripts chosen to be fast, useful and safe to run.',
      { accept: ['--script=default', 'default category'] }),
    S('bc20', 'basics', 2, 'FIN and Xmas scans exploit RFC 793 behaviour. What is the third scan that does the same?', 'NULL',
      'The NULL scan (<code>-sN</code>) sends no flags at all. All three expect a RST from a closed port and silence from an open one.',
      { accept: ['null scan'] }),
    S('bc21', 'basics', 2, 'FIN, NULL and Xmas scans give useless results against which OS family?', 'Windows',
      'Windows answers every one of those probes with a RST, open port or not, so every port looks closed.',
      { accept: ['microsoft windows', 'ms windows'] }),
    S('bc22', 'basics', 1, '<code>-oA</code> writes files ending in .nmap and .xml. What is the third extension?', '.gnmap',
      'The grepable format. All three share the base name you give <code>-oA</code>.',
      { accept: ['gnmap'] }),
    S('bc23', 'basics', 1, 'Which nmap output format does Metasploit <code>db_import</code> take?', 'XML',
      'XML, written with <code>-oX</code> (or as part of <code>-oA</code>). It is the format meant for tools to read.',
      { accept: ['-ox', '.xml', 'xml output'] }),
    S('bc24', 'basics', 2, 'Which scripting language are NSE scripts written in?', 'Lua',
      'Lua. Reading a script source is often the quickest way to see exactly what it sends.'),
    S('bc25', 'basics', 2, 'Where does Kali keep the NSE scripts?', '/usr/share/nmap/scripts',
      'Listing that directory and grepping it, for example <code>ls /usr/share/nmap/scripts | grep smb</code>, is the quickest way to find a script by name.',
      { accept: ['/usr/share/nmap/scripts/'] }),
    S('bc26', 'basics', 3, 'Which nmap data file maps port numbers to service names?', 'nmap-services',
      'It also stores how often each port is found open, which is how nmap decides what counts as the top 1000.'),
    S('bc27', 'basics', 3, 'What is the ICMP type number of an echo request?', '8',
      'Echo request is type 8 and echo reply is type 0. <code>-PE</code> sends type 8.'),

    /* ---- facts the course lessons state outright ---- */
    S('bc28', 'basics', 2, 'A UDP probe gets back an ICMP type 3 code 13. What state does nmap report?', 'filtered',
      'For UDP, only code 3 (port unreachable) means closed. The other type 3 codes the course lists (1, 2, 9, 10 and 13) mean a firewall answered, so the port is filtered.'),
    S('bc29', 'basics', 2, 'Which NSE script category detects Trojans and backdoors?', 'malware',
      'The course names three categories: <b>malware</b>, <b>discovery</b> (networks, services and hosts) and <b>vuln</b> (vulnerability checks and exploitation).'),
    S('bc30', 'basics', 1, 'Which NSE category do you name to run every vulnerability check at once?', 'vuln',
      'As in <code>nmap --script=vuln</code>. A whole category runs many scripts, so it is slow and noisy: check with the client first.',
      { accept: ['--script vuln', '--script=vuln', 'vulnerabilities', 'vulnerability'] }),
    S('bc31', 'basics', 2, 'What file extension must an NSE script file have?', '.nse',
      'The file must end in <code>.nse</code>, but you leave the extension off when you name the script on the command line.',
      { accept: ['nse'] }),
    S('bc32', 'basics', 3, 'Which script argument tells nmap to scan the hosts a script has just discovered?', 'newtargets',
      'From the course example: <code>--script=targets-sniffer --script-args=newtargets,...</code>. Without it the script only lists what it heard.'),
    S('bc33', 'basics', 3, 'Which NSE script finds devices that speak Modbus?', 'modbus-discover',
      'The course lists <code>modbus-discover</code> for Modbus and <code>s7-enumerate</code> for Siemens S7 PLCs, alongside Shodan, for ICS and SCADA assessment.',
      { accept: ['--script modbus-discover', 'modbus-discover.nse'] }),
    S('bc34', 'basics', 1, 'Which timing template number is the recommended fast scan that is still relatively stable?', '4',
      '<code>-T4</code>. <code>-T5</code> is faster but can be unstable, so it is rarely the right answer.',
      { accept: ['-t4', 't4', 'aggressive'] }),
    S('bc35', 'basics', 1, 'Which timing template number slows a scan down to conserve bandwidth?', '2',
      '<code>-T2</code>, which nmap calls polite. It is also the usual answer for fragile systems.',
      { accept: ['-t2', 't2', 'polite'] }),
    S('bc36', 'basics', 2, 'Which timing template number is the slowest, used to slip past an IDS?', '0',
      '<code>-T0</code>, paranoid. Templates 0 and 1 are the two for IDS evasion.',
      { accept: ['-t0', 't0', 'paranoid'] }),
    S('bc37', 'basics', 2, 'An Xmas scan raises three TCP flags. Two are FIN and PSH. What is the third?', 'URG',
      'FIN, PSH and URG: the packet is lit up like a Christmas tree. The course gives it as a way past a firewall or IDS.',
      { accept: ['urgent', 'urg flag'] }),
    R('bc38', 'basics', 2, 'Which scan type tells you whether a firewall is stateful?', '-sA',
      'The ACK scan. It does not find open ports: it reports each port as filtered or unfiltered, which is what reveals the firewall rules.'),

    /* ================= PENTEST+ BASICS: CORE COMMANDS ================= */
    C('bx1', 'basics', 1,
      'Detect the operating system and service versions on <code>192.168.1.10</code>, without running any NSE scripts.',
      'nmap -O -sV 192.168.1.10',
      'Use <code>-O</code> for the OS and <code>-sV</code> for the services. <code>-A</code> would also do both, but it adds default scripts and a traceroute, which the scenario rules out.',
      { forbidden: ['--script'] }),
    C('bx2', 'basics', 1,
      'Scan every TCP port on <code>192.168.1.10</code> using the fastest timing template.',
      'nmap -p- -T5 192.168.1.10',
      '<code>-p-</code> covers all 65535 ports and <code>-T5</code> is insane timing. Fastest is not always most accurate, but it is what the question asks for.'),
    C('bx3', 'basics', 1,
      'Run a UDP scan of only ports 53 and 161 on <code>192.168.1.10</code>.',
      'nmap -sU -p 53,161 192.168.1.10',
      'Without <code>-sU</code>, nmap scans those port numbers over TCP and DNS and SNMP will not show up.'),
    C('bx4', 'basics', 2,
      'Run the NSE vulnerability category against port 445 of <code>192.168.1.10</code>.',
      'nmap -p 445 --script vuln 192.168.1.10',
      '<code>--script vuln</code> runs every script in the vuln category; <code>-p 445</code> limits the scan to SMB. <code>--script=vuln</code> means exactly the same.'),
    C('bx5', 'basics', 1,
      'Run a TCP connect scan of the 100 most common ports on <code>192.168.1.10</code>.',
      'nmap -sT -F 192.168.1.10',
      '<code>-F</code> is the top 100 ports, the same as <code>--top-ports 100</code>. <code>-sT</code> is the connect scan, the one you can run without root.'),
    C('bx6', 'basics', 1,
      'Find the live hosts on <code>192.168.1.0/24</code> without scanning any ports, and save the results in all three formats as <code>live</code>.',
      'nmap -sn -oA live 192.168.1.0/24',
      'The usual first command of an engagement: <code>-sn</code> finds live hosts and <code>-oA</code> keeps a record you can refer back to.'),

    /* ================= PENTEST+ BASICS: PORTS AS COMMANDS =================
     * The prompt names the service, never the number: you have to recall the
     * port and type the whole command. That is how the exam asks it too. */
    C('bk1', 'basics', 1,
      'Check whether SSH is open on <code>192.168.1.10</code> and find out which version is running.',
      'nmap -sV -p 22 192.168.1.10',
      'SSH is TCP 22, and <code>-sV</code> turns "ssh" into an exact version such as <code>OpenSSH 8.2p1</code> — the string you would search for exploits.'),
    C('bk2', 'basics', 1,
      'Check whether Remote Desktop is listening on <code>192.168.1.10</code>.',
      'nmap -p 3389 192.168.1.10',
      'RDP is TCP 3389. Nmap will name it <code>ms-wbt-server</code> in the output, which is worth recognising on sight.'),
    C('bk3', 'basics', 2,
      'Scan only the SMB port on <code>192.168.1.10</code> and run the default scripts against it.',
      'nmap -sC -p 445 192.168.1.10',
      'SMB over TCP is 445. The default scripts there return the OS, hostname, domain and SMB signing status without credentials.'),
    C('bk4', 'basics', 2,
      'Check whether DNS is answering over UDP on <code>192.168.1.53</code>.',
      'nmap -sU -p 53 192.168.1.53',
      'DNS is port 53, and ordinary queries go over UDP, so <code>-sU</code> is required. A TCP-only scan would only show DNS if zone transfers are allowed.'),
    C('bk5', 'basics', 2,
      'Check <code>192.168.1.10</code> for SNMP.',
      'nmap -sU -p 161 192.168.1.10',
      'SNMP is UDP 161. Forgetting <code>-sU</code> here is the classic mistake: a TCP scan of 161 tells you nothing.'),
    C('bk6', 'basics', 1,
      'Find the versions of the HTTP and HTTPS services on <code>192.168.1.10</code>, scanning only those two ports.',
      'nmap -sV -p 80,443 192.168.1.10',
      'HTTP is 80 and HTTPS is 443. Separate several ports with commas and no spaces.'),
    C('bk7', 'basics', 2,
      'Check whether Kerberos is open on <code>192.168.1.5</code> to see if it might be a domain controller.',
      'nmap -p 88 192.168.1.5',
      'Kerberos is port 88. Ordinary member servers do not run it, so an open 88 is a strong sign of a domain controller.'),
    C('bk8', 'basics', 2,
      'Find every host on <code>192.168.1.0/24</code> with Remote Desktop open, showing only the open results.',
      'nmap -p 3389 --open 192.168.1.0/24',
      'One port across a whole subnet is fast. <code>--open</code> hides the hosts where it is closed or filtered, so the output is just your list of targets.'),
    C('bk9', 'basics', 2,
      'Find every host on <code>192.168.1.0/24</code> with SMB open, showing only the open results.',
      'nmap -p 445 --open 192.168.1.0/24',
      'A quick way to list the Windows file servers on a subnet, and the first step when checking a network for MS17-010.'),
    C('bk10', 'basics', 2,
      'Check whether the FTP server on <code>192.168.1.10</code> allows anonymous login, using NSE.',
      'nmap -p 21 --script ftp-anon 192.168.1.10',
      'FTP control is port 21. <code>ftp-anon</code> tries the login and lists the files if it works.'),
    C('bk11', 'basics', 1,
      'Find the MySQL version on <code>192.168.1.20</code>, scanning only its port.',
      'nmap -sV -p 3306 192.168.1.20',
      'MySQL is TCP 3306.'),
    C('bk12', 'basics', 2,
      'Find the Microsoft SQL Server version on <code>192.168.1.20</code>, scanning only its default port.',
      'nmap -sV -p 1433 192.168.1.20',
      'MSSQL is TCP 1433. The SQL Browser service on UDP 1434 can also reveal named instances on other ports.'),
    C('bk13', 'basics', 2,
      'Check whether WinRM over plain HTTP is open on <code>192.168.1.10</code>.',
      'nmap -p 5985 192.168.1.10',
      'WinRM is 5985 over HTTP and 5986 over HTTPS. With valid credentials, an open WinRM port usually means a remote PowerShell session.'),
    C('bk14', 'basics', 3,
      'Scan both the rpcbind port and the NFS port on <code>192.168.1.30</code>.',
      'nmap -p 111,2049 192.168.1.30',
      'rpcbind is 111 and NFS is 2049. NFS enumeration goes through rpcbind, which is why the two are usually checked together.'),
    C('bk15', 'basics', 2,
      'Find every host on <code>192.168.1.0/24</code> still running Telnet, showing only the open results.',
      'nmap -p 23 --open 192.168.1.0/24',
      'Telnet is TCP 23 and sends everything, including passwords, in cleartext. Each host it turns up is a finding.'),
    C('bk16', 'basics', 3,
      'On the domain controller <code>192.168.1.5</code>, find the versions behind LDAP and LDAPS, scanning only those two ports.',
      'nmap -sV -p 389,636 192.168.1.5',
      'LDAP is 389 and LDAPS (LDAP over TLS) is 636.'),
    C('bk17', 'basics', 2,
      'Check <code>192.168.1.40</code> for a VNC server on its first display.',
      'nmap -p 5900 192.168.1.40',
      'VNC display :0 is TCP 5900, :1 is 5901 and so on.'),
    C('bk18', 'basics', 3,
      'Check whether the router <code>192.168.1.1</code> is running TFTP.',
      'nmap -sU -p 69 192.168.1.1',
      'TFTP is UDP 69 and has no authentication. On network gear it often serves the device configuration file to anyone who asks.'),
    C('bk19', 'basics', 3,
      'Find the versions of the three classic Windows ports on <code>192.168.1.10</code>: the RPC endpoint mapper, NetBIOS session and SMB.',
      'nmap -sV -p 135,139,445 192.168.1.10',
      'Ports 135, 139 and 445. Those three open together point to a Windows host before you even run <code>-O</code>.'),
    C('bk20', 'basics', 1,
      'Check whether <code>192.168.1.20</code> is running PostgreSQL.',
      'nmap -p 5432 192.168.1.20',
      'PostgreSQL is TCP 5432.'),
    C('bk21', 'basics', 2,
      'Find the versions of the mail services SMTP, POP3 and IMAP on <code>192.168.1.25</code>, scanning only those ports.',
      'nmap -sV -p 25,110,143 192.168.1.25',
      'SMTP is 25, POP3 is 110 and IMAP is 143. Their encrypted versions are 465 or 587, 995 and 993.'),
    C('bk22', 'basics', 3,
      'Check whether <code>192.168.1.1</code> answers NTP.',
      'nmap -sU -p 123 192.168.1.1',
      'NTP is UDP 123.'),
    C('bk23', 'basics', 3,
      'Confirm that <code>192.168.1.5</code> looks like a domain controller: find the versions behind Kerberos, LDAP and SMB, scanning only those ports.',
      'nmap -sV -p 88,389,445 192.168.1.5',
      'Ports 88, 389 and 445 open together are the domain-controller pattern: authentication, directory and file sharing on one host.'),

    /* ================= PENTEST+ BASICS: CONCEPTS AS COMMANDS ================= */
    C('bk24', 'basics', 2,
      'Scan <code>192.168.1.10</code> using the timing template called <i>sneaky</i>.',
      'nmap -T1 192.168.1.10',
      'Sneaky is <code>-T1</code>. In order, the templates are 0 paranoid, 1 sneaky, 2 polite, 3 normal, 4 aggressive and 5 insane.'),
    C('bk25', 'basics', 2,
      'Scan <code>192.168.1.10</code> using the timing template called <i>polite</i>.',
      'nmap -T2 192.168.1.10',
      'Polite is <code>-T2</code>. It slows the scan down to use less bandwidth and fewer target resources.'),
    C('bk26', 'basics', 2,
      'Explicitly run the scan type nmap falls back to without root privileges, against every TCP port on <code>192.168.1.10</code>.',
      'nmap -sT -p- 192.168.1.10',
      'Without raw-socket privileges nmap uses the connect scan, <code>-sT</code>. <code>-p-</code> covers all 65535 ports.'),
    C('bk27', 'basics', 1,
      'Run a UDP scan of the 20 most common ports on <code>192.168.1.10</code> with version detection.',
      'nmap -sU -sV --top-ports 20 192.168.1.10',
      'Use top ports when scanning UDP; a full UDP range can take hours. <code>-sV</code> also helps settle open|filtered results.'),
    C('bk28', 'basics', 2,
      'Run nmap’s default NSE script category against <code>192.168.1.10</code>, naming the category rather than using the short flag.',
      'nmap --script default 192.168.1.10',
      '<code>--script default</code> is exactly what <code>-sC</code> does. Knowing both forms helps when a question shows one and expects you to recognise the other.')
  ];

  /* The port questions make you recall the number, or the service behind it,
   * from memory. js/exam.js needs to know which they are: for these the port
   * itself is part of what is being asked. */
  QUESTIONS.forEach(function (q) {
    if (/^(bp|bs)\d+$/.test(q.id) || /^bk([1-9]|1\d|2[0-3])$/.test(q.id)) q.portq = true;
  });

  /* Which questions make up the "PenTest+ exam" section is not decided here.
   * js/exam.js works it out from what each answer needs. */
  global.BANK = { TOPICS: TOPICS, QUESTIONS: QUESTIONS };
})(typeof window !== 'undefined' ? window : globalThis);
