/* flags.js — the nmap option database.
 * Single source of truth for: command parsing (how many args an option eats),
 * grading feedback (what each option means) and the cheat-sheet view.
 *
 * arg:  null  = boolean switch
 *       'req' = takes a value, attached (-p80) or separated (-p 80)
 *       'att' = optional value, attached only (-PS22, -Pn)
 *       'cnt' = repeatable intensity switch (-v, -vv, -f, -ff)
 *       'dig' = attached digit (-T4)
 * fam:  options that are mutually substitutable; used to say
 *       "you reached for -sT where the scenario needed -sS" instead of
 *       "missing -sS / extra -sT".
 * loose: value is a filename / interface name, so any value counts as right.
 */
(function (global) {
  'use strict';

  var F = [
    /* ---------------- Target specification ---------------- */
    { f: '-iL', arg: 'req', cat: 'Target spec', loose: true, meta: '<file>', desc: 'Read the target list from a file, one host/network per line.' },
    { f: '-iR', arg: 'req', cat: 'Target spec', meta: '<num>', desc: 'Pick N random internet-wide targets (0 means never stop).' },
    { f: '--exclude', arg: 'req', cat: 'Target spec', meta: '<hosts>', desc: 'Exclude the listed hosts/networks from the scan.' },
    { f: '--excludefile', arg: 'req', cat: 'Target spec', loose: true, meta: '<file>', desc: 'Exclude every host/network listed in a file.' },
    { f: '-6', arg: null, cat: 'Target spec', desc: 'Enable IPv6 scanning.' },
    { f: '--resolve-all', arg: null, cat: 'Target spec', desc: 'Scan every address a hostname resolves to, not just the first.' },

    /* ---------------- Host discovery ---------------- */
    { f: '-sL', arg: null, fam: 'scan', cat: 'Host discovery', desc: 'List scan: print the targets (with reverse DNS) and send them nothing. The quietest recon there is.' },
    { f: '-sn', arg: null, fam: 'scan', cat: 'Host discovery', desc: 'Ping scan: host discovery only, skip the port scan entirely. Was -sP before nmap 5.' },
    { f: '-Pn', arg: 'att', cat: 'Host discovery', desc: 'Skip host discovery: treat every target as up. Essential when ICMP is filtered.' },
    { f: '-PS', arg: 'att', cat: 'Host discovery', meta: '[ports]', desc: 'TCP SYN ping to the given ports (default 80) for host discovery.' },
    { f: '-PA', arg: 'att', cat: 'Host discovery', meta: '[ports]', desc: 'TCP ACK ping (default 80): slips past stateless rules that only drop SYNs.' },
    { f: '-PU', arg: 'att', cat: 'Host discovery', meta: '[ports]', desc: 'UDP ping (default 40125): an ICMP port-unreachable reply proves the host is up.' },
    { f: '-PY', arg: 'att', cat: 'Host discovery', meta: '[ports]', desc: 'SCTP INIT ping (default 80).' },
    { f: '-PE', arg: null, cat: 'Host discovery', desc: 'ICMP echo request ping (a classic ping).' },
    { f: '-PP', arg: null, cat: 'Host discovery', desc: 'ICMP timestamp request ping — sometimes allowed where echo is blocked.' },
    { f: '-PM', arg: null, cat: 'Host discovery', desc: 'ICMP address-mask request ping.' },
    { f: '-PO', arg: 'att', cat: 'Host discovery', meta: '[protos]', desc: 'IP protocol ping using the given protocol numbers (default 1,2,4).' },
    { f: '-PR', arg: null, cat: 'Host discovery', desc: 'ARP ping. Automatic and unstoppable on a local ethernet segment, and far more reliable than ICMP there.' },
    { f: '--disable-arp-ping', arg: null, cat: 'Host discovery', desc: 'Never use ARP/ND discovery, even on the local network — forces IP-level probes.' },
    { f: '-n', arg: null, cat: 'Host discovery', desc: 'Never do DNS resolution. A big speed win on large sweeps.' },
    { f: '-R', arg: null, cat: 'Host discovery', desc: 'Always do reverse DNS, even for hosts that appear to be down.' },
    { f: '--dns-servers', arg: 'req', cat: 'Host discovery', meta: '<servers>', desc: 'Use these DNS servers for reverse lookups instead of the system ones.' },
    { f: '--system-dns', arg: null, cat: 'Host discovery', desc: 'Use the OS resolver instead of nmap’s own parallel resolver.' },
    { f: '--traceroute', arg: null, cat: 'Host discovery', desc: 'Trace the network path to each host (included in -A).' },

    /* ---------------- Scan techniques ---------------- */
    { f: '-sS', arg: null, fam: 'scan', cat: 'Scan types', desc: 'TCP SYN "half-open" scan. Fast, reliable, never completes the handshake. Needs raw sockets (root/admin); nmap’s default when privileged.' },
    { f: '-sT', arg: null, fam: 'scan', cat: 'Scan types', desc: 'TCP connect scan: full three-way handshake via the OS. The fallback with no raw-socket privileges, and much noisier in application logs.' },
    { f: '-sU', arg: null, fam: 'scan', cat: 'Scan types', desc: 'UDP scan. Slow (ICMP rate limits) but the only way to find DNS, SNMP, TFTP, IKE and friends.' },
    { f: '-sA', arg: null, fam: 'scan', cat: 'Scan types', desc: 'TCP ACK scan. Does not find open ports — it maps firewall rules by telling filtered from unfiltered.' },
    { f: '-sW', arg: null, fam: 'scan', cat: 'Scan types', desc: 'TCP window scan: like -sA but reads the RST window size, which on some stacks reveals open vs closed.' },
    { f: '-sM', arg: null, fam: 'scan', cat: 'Scan types', desc: 'TCP Maimon scan (FIN/ACK). Works against certain BSD-derived stacks.' },
    { f: '-sN', arg: null, fam: 'scan', cat: 'Scan types', desc: 'TCP NULL scan: no flags set. One of the three stealth scans that exploit RFC 793 behaviour.' },
    { f: '-sF', arg: null, fam: 'scan', cat: 'Scan types', desc: 'TCP FIN scan: bare FIN flag, which slips past rules that only watch for SYNs.' },
    { f: '-sX', arg: null, fam: 'scan', cat: 'Scan types', desc: 'TCP Xmas scan: FIN, PSH and URG set — "lit up like a Christmas tree".' },
    { f: '-sY', arg: null, fam: 'scan', cat: 'Scan types', desc: 'SCTP INIT scan — the SCTP equivalent of -sS.' },
    { f: '-sZ', arg: null, fam: 'scan', cat: 'Scan types', desc: 'SCTP COOKIE-ECHO scan: stealthier than -sY, but cannot distinguish open from filtered.' },
    { f: '-sO', arg: null, fam: 'scan', cat: 'Scan types', desc: 'IP protocol scan: which IP protocols (TCP, UDP, ICMP, GRE, ESP…) the host answers on.' },
    { f: '-sI', arg: 'req', fam: 'scan', cat: 'Scan types', meta: '<zombie[:port]>', desc: 'Idle / zombie scan: bounce the scan off a third host with a predictable IP ID, so the target never sees your address.' },
    { f: '-b', arg: 'req', fam: 'scan', cat: 'Scan types', meta: '<ftp relay>', desc: 'FTP bounce scan: abuse an FTP server’s PORT command to scan on your behalf.' },
    { f: '--scanflags', arg: 'req', cat: 'Scan types', meta: '<flags>', desc: 'Hand-build the TCP flags to send, e.g. --scanflags SYNFIN or --scanflags PSHURG.' },

    /* ---------------- Port specification ---------------- */
    { f: '-p', arg: 'req', fam: 'ports', cat: 'Port spec', meta: '<ranges>', desc: 'Ports to scan. -p- is all 65535; -p 1-1024; -p 22,80,443; -p U:53,T:21-25,80 mixes protocols; -p http,ssh by service name.' },
    { f: '--exclude-ports', arg: 'req', cat: 'Port spec', meta: '<ranges>', desc: 'Leave these ports out of the scan.' },
    { f: '-F', arg: null, fam: 'ports', cat: 'Port spec', desc: 'Fast mode: only the top 100 ports instead of the default top 1000.' },
    { f: '--top-ports', arg: 'req', fam: 'ports', cat: 'Port spec', meta: '<n>', desc: 'Scan the N most commonly open ports, ranked by nmap-services frequency data.' },
    { f: '--port-ratio', arg: 'req', fam: 'ports', cat: 'Port spec', meta: '<ratio>', desc: 'Scan every port more common than this ratio (e.g. 0.05).' },
    { f: '-r', arg: null, cat: 'Port spec', desc: 'Scan ports in consecutive order instead of randomising them.' },

    /* ---------------- Service / OS detection ---------------- */
    { f: '-sV', arg: null, cat: 'Detection', desc: 'Service and version detection: probe open ports and match the banners against nmap-service-probes.' },
    { f: '--version-intensity', arg: 'req', cat: 'Detection', meta: '<0-9>', desc: 'How many version probes to try, 0 (lightest) to 9 (everything). Default 7.' },
    { f: '--version-light', arg: null, cat: 'Detection', desc: 'Shorthand for --version-intensity 2 — much faster, misses more.' },
    { f: '--version-all', arg: null, cat: 'Detection', desc: 'Shorthand for --version-intensity 9 — try every single probe.' },
    { f: '--version-trace', arg: null, cat: 'Detection', desc: 'Print verbose detail about the version-detection probes and replies.' },
    { f: '-O', arg: null, cat: 'Detection', desc: 'OS detection via TCP/IP stack fingerprinting. Needs one open and one closed port to work well.' },
    { f: '--osscan-limit', arg: null, cat: 'Detection', desc: 'Only fingerprint hosts that have at least one open and one closed port — saves a lot of wasted time.' },
    { f: '--osscan-guess', arg: null, cat: 'Detection', desc: 'Guess aggressively when no fingerprint matches exactly (also spelled --fuzzy).' },
    { f: '--max-os-tries', arg: 'req', cat: 'Detection', meta: '<n>', desc: 'Cap the number of OS-detection retries per host.' },
    { f: '-A', arg: null, cat: 'Detection', desc: 'Aggressive: all of -O, -sV, -sC and --traceroute at once. Loud, but the fastest way to a full picture.' },

    /* ---------------- NSE ---------------- */
    { f: '-sC', arg: null, fam: 'nse', cat: 'NSE scripts', desc: 'Run the default script category — identical to --script=default.' },
    { f: '--script', arg: 'req', fam: 'nse', cat: 'NSE scripts', meta: '<spec>', desc: 'Run these scripts: names, categories (default, safe, intrusive, vuln, auth, brute, discovery, exploit, dos, malware, version, broadcast, external), wildcards like "http-*", or expressions like "vuln and safe".' },
    { f: '--script-args', arg: 'req', cat: 'NSE scripts', meta: '<k=v,...>', desc: 'Pass arguments to the scripts, e.g. --script-args userdb=users.txt,passdb=pass.txt.' },
    { f: '--script-args-file', arg: 'req', loose: true, cat: 'NSE scripts', meta: '<file>', desc: 'Read script arguments from a file.' },
    { f: '--script-help', arg: 'req', cat: 'NSE scripts', meta: '<spec>', desc: 'Print what a script or category does, then exit.' },
    { f: '--script-trace', arg: null, cat: 'NSE scripts', desc: 'Show all data sent and received by the scripts.' },
    { f: '--script-updatedb', arg: null, cat: 'NSE scripts', desc: 'Rebuild the script database after adding or editing scripts.' },

    /* ---------------- Timing and performance ---------------- */
    { f: '-T', arg: 'dig', fam: 'timing', cat: 'Timing', meta: '<0-5>', desc: 'Timing template: 0 paranoid, 1 sneaky, 2 polite, 3 normal (default), 4 aggressive, 5 insane. 0 and 1 are for IDS evasion; 4 is the usual lab choice.' },
    { f: '--min-hostgroup', arg: 'req', cat: 'Timing', meta: '<n>', desc: 'Scan at least this many hosts in parallel — bigger groups are faster but delay results.' },
    { f: '--max-hostgroup', arg: 'req', cat: 'Timing', meta: '<n>', desc: 'Never scan more than this many hosts at once.' },
    { f: '--min-parallelism', arg: 'req', cat: 'Timing', meta: '<n>', desc: 'Keep at least this many probes in flight.' },
    { f: '--max-parallelism', arg: 'req', cat: 'Timing', meta: '<n>', desc: 'Cap probes in flight; --max-parallelism 1 sends one at a time.' },
    { f: '--min-rate', arg: 'req', cat: 'Timing', meta: '<pps>', desc: 'Send at least this many packets per second. The usual fix for glacially slow UDP scans.' },
    { f: '--max-rate', arg: 'req', cat: 'Timing', meta: '<pps>', desc: 'Never exceed this many packets per second — be kind to fragile networks.' },
    { f: '--max-retries', arg: 'req', cat: 'Timing', meta: '<n>', desc: 'How many times to retransmit a probe. --max-retries 1 trades a little accuracy for a lot of speed.' },
    { f: '--host-timeout', arg: 'req', cat: 'Timing', meta: '<time>', desc: 'Give up on a host after this long, e.g. --host-timeout 15m.' },
    { f: '--scan-delay', arg: 'req', cat: 'Timing', meta: '<time>', desc: 'Wait at least this long between probes to one host — defeats rate-based IDS thresholds.' },
    { f: '--max-scan-delay', arg: 'req', cat: 'Timing', meta: '<time>', desc: 'Ceiling on how far nmap will raise the scan delay on its own.' },
    { f: '--initial-rtt-timeout', arg: 'req', cat: 'Timing', meta: '<time>', desc: 'Starting probe timeout.' },
    { f: '--min-rtt-timeout', arg: 'req', cat: 'Timing', meta: '<time>', desc: 'Floor for the probe timeout.' },
    { f: '--max-rtt-timeout', arg: 'req', cat: 'Timing', meta: '<time>', desc: 'Ceiling for the probe timeout.' },
    { f: '--defeat-rst-ratelimit', arg: null, cat: 'Timing', desc: 'Do not slow down for RST rate limiting — faster, slightly less accurate.' },
    { f: '--defeat-icmp-ratelimit', arg: null, cat: 'Timing', desc: 'Speed up UDP scans by treating unresponsive ports as closed rather than waiting out ICMP limits.' },
    { f: '--nsock-engine', arg: 'req', cat: 'Timing', meta: '<engine>', desc: 'Force a specific I/O multiplexing engine (epoll, kqueue, poll, select).' },

    /* ---------------- Firewall / IDS evasion ---------------- */
    { f: '-f', arg: 'cnt', cat: 'Evasion', desc: 'Fragment the probe into tiny IP fragments; -ff fragments further. Confuses simple packet filters.' },
    { f: '--mtu', arg: 'req', cat: 'Evasion', meta: '<n>', desc: 'Fragment to a custom size, which must be a multiple of 8 (e.g. --mtu 24).' },
    { f: '-D', arg: 'req', cat: 'Evasion', meta: '<decoys>', desc: 'Decoy scan: bury your real address among spoofed ones. ME marks your own position, RND:10 generates ten random decoys.' },
    { f: '-S', arg: 'req', cat: 'Evasion', meta: '<IP>', desc: 'Spoof the source address. You will not see the replies, so pair it with -e and know what you are doing.' },
    { f: '-e', arg: 'req', loose: true, cat: 'Evasion', meta: '<iface>', desc: 'Send through this interface.' },
    { f: '--source-port', arg: 'req', cat: 'Evasion', meta: '<port>', desc: 'Use a fixed source port (also -g). Port 53 or 20 often walks straight through lazy ACL rules.' },
    { f: '--data', arg: 'req', cat: 'Evasion', meta: '<hex>', desc: 'Append this hex payload to sent packets.' },
    { f: '--data-string', arg: 'req', cat: 'Evasion', meta: '<text>', desc: 'Append this ASCII string to sent packets.' },
    { f: '--data-length', arg: 'req', cat: 'Evasion', meta: '<n>', desc: 'Pad packets with N random bytes so they stop looking like default nmap probes.' },
    { f: '--ip-options', arg: 'req', cat: 'Evasion', meta: '<options>', desc: 'Send packets with custom IP options, including loose/strict source routing.' },
    { f: '--ttl', arg: 'req', cat: 'Evasion', meta: '<n>', desc: 'Set the outgoing IP time-to-live.' },
    { f: '--spoof-mac', arg: 'req', cat: 'Evasion', meta: '<mac|vendor|0>', desc: 'Spoof the source MAC: a full address, a prefix, a vendor name like Apple, or 0 for fully random. Local segment only.' },
    { f: '--badsum', arg: null, cat: 'Evasion', desc: 'Send a bogus TCP/UDP checksum. Real stacks drop it, so any reply came from a firewall or IDS.' },
    { f: '--proxies', arg: 'req', cat: 'Evasion', meta: '<urls>', desc: 'Relay connections through HTTP or SOCKS4 proxies.' },
    { f: '--randomize-hosts', arg: null, cat: 'Evasion', desc: 'Shuffle the target order so the scan does not look like a sequential sweep.' },
    { f: '--send-eth', arg: null, cat: 'Evasion', desc: 'Send at the raw ethernet layer.' },
    { f: '--send-ip', arg: null, cat: 'Evasion', desc: 'Send at the raw IP layer.' },
    { f: '--adler32', arg: null, cat: 'Evasion', desc: 'Use the deprecated Adler32 checksum for SCTP instead of CRC-32C.' },

    /* ---------------- Output ---------------- */
    { f: '-oN', arg: 'req', fam: 'output', loose: true, cat: 'Output', meta: '<file>', desc: 'Normal output to a file — what you see on screen.' },
    { f: '-oX', arg: 'req', fam: 'output', loose: true, cat: 'Output', meta: '<file>', desc: 'XML output: the format to feed Metasploit, reporting tools or your own parser.' },
    { f: '-oG', arg: 'req', fam: 'output', loose: true, cat: 'Output', meta: '<file>', desc: 'Grepable output: one host per line, built for awk/grep/cut.' },
    { f: '-oS', arg: 'req', fam: 'output', loose: true, cat: 'Output', meta: '<file>', desc: 'sCRiPt KIddi3 output. A joke format, occasionally an exam trivia question.' },
    { f: '-oA', arg: 'req', fam: 'output', loose: true, cat: 'Output', meta: '<base>', desc: 'All three main formats at once, writing <base>.nmap, <base>.xml and <base>.gnmap. The habit to build.' },
    { f: '-v', arg: 'cnt', cat: 'Output', desc: 'Verbose; -vv more so. Shows results as they are found instead of at the end.' },
    { f: '-d', arg: 'cnt', cat: 'Output', desc: 'Debugging output; -dd and up for more. Far noisier than -v.' },
    { f: '--reason', arg: null, cat: 'Output', desc: 'Say why each port is in the state it is (reset, no-response, admin-prohibited…).' },
    { f: '--open', arg: null, cat: 'Output', desc: 'Only show open (and possibly-open) ports — hides the closed/filtered noise.' },
    { f: '--packet-trace', arg: null, cat: 'Output', desc: 'Dump every packet sent and received. The best way to actually learn what a scan type does.' },
    { f: '--iflist', arg: null, cat: 'Output', desc: 'Print the host interfaces and routes nmap sees, then exit.' },
    { f: '--append-output', arg: null, cat: 'Output', desc: 'Append to the output files instead of clobbering them.' },
    { f: '--resume', arg: 'req', loose: true, cat: 'Output', meta: '<file>', desc: 'Resume an aborted scan from its normal or grepable output file.' },
    { f: '--stylesheet', arg: 'req', loose: true, cat: 'Output', meta: '<path>', desc: 'XSL stylesheet to render the XML output as HTML.' },
    { f: '--webxml', arg: null, cat: 'Output', desc: 'Reference the stylesheet on nmap.org so the XML renders anywhere.' },
    { f: '--no-stylesheet', arg: null, cat: 'Output', desc: 'Leave the XSL declaration out of the XML.' },
    { f: '--noninteractive', arg: null, cat: 'Output', desc: 'Ignore keyboard runtime interaction — for cron jobs and scripts.' },
    { f: '--stats-every', arg: 'req', cat: 'Output', meta: '<time>', desc: 'Print a periodic progress update, e.g. --stats-every 30s.' },

    /* ---------------- Misc ---------------- */
    { f: '--privileged', arg: null, cat: 'Misc', desc: 'Assume the user has raw-socket privileges.' },
    { f: '--unprivileged', arg: null, cat: 'Misc', desc: 'Assume no raw-socket privileges — forces connect scans and no raw probes.' },
    { f: '--datadir', arg: 'req', loose: true, cat: 'Misc', meta: '<dir>', desc: 'Where to look for nmap data files (nmap-services, scripts, fingerprints).' },
    { f: '--servicedb', arg: 'req', loose: true, cat: 'Misc', meta: '<file>', desc: 'Use a custom nmap-services file.' },
    { f: '--versiondb', arg: 'req', loose: true, cat: 'Misc', meta: '<file>', desc: 'Use a custom nmap-service-probes file.' },
    { f: '--release-memory', arg: null, cat: 'Misc', desc: 'Free memory before exiting (for leak checking).' },
    { f: '-V', arg: null, cat: 'Misc', desc: 'Print the nmap version and exit.' },
    { f: '-h', arg: null, cat: 'Misc', desc: 'Print the help summary and exit.' }
  ];

  /* Aliases rewritten to their canonical form before grading, so that
   * -sP / -sn, -P0 / -Pn and -g / --source-port all compare equal. */
  var ALIAS = {
    '-sP': '-sn',
    '-P0': '-Pn',
    '-PN': '-Pn',
    '-g': '--source-port',
    '--fuzzy': '--osscan-guess',
    '--rand': '--randomize-hosts'
  };

  /* Options whose meaning expands into other options. Applied to both your
   * answer and the reference before comparison, so -A == -O -sV -sC --traceroute
   * and -sC == --script default. */
  var EXPAND = {
    '-A': [['-O', null], ['-sV', null], ['--script', 'default'], ['--traceroute', null]],
    '-sC': [['--script', 'default']],
    '--version-light': [['--version-intensity', '2']],
    '--version-all': [['--version-intensity', '9']],
    '-F': [['--top-ports', '100']]
  };

  /* Extra options that never count against you: they add information or speed
   * without changing what the scan does. */
  var FREE_EXTRA = ['-v', '-d', '-n', '--open', '--reason', '--stats-every',
    '--noninteractive', '-oN', '-oX', '-oG', '-oA', '-oS', '-T', '--append-output'];

  /* Which -s letters are real scan-type characters, so -sSU and -sCV split
   * correctly into their parts. */
  var S_CHARS = 'STUAWMNFXYZOVCLI';

  var MAP = {};
  F.forEach(function (x) { MAP[x.f] = x; });

  var CATS = [];
  F.forEach(function (x) { if (CATS.indexOf(x.cat) < 0) CATS.push(x.cat); });

  global.NMAP = {
    FLAGS: F,
    MAP: MAP,
    CATS: CATS,
    ALIAS: ALIAS,
    EXPAND: EXPAND,
    FREE_EXTRA: FREE_EXTRA,
    S_CHARS: S_CHARS,
    describe: function (flag) {
      var m = MAP[flag];
      return m ? m.desc : '';
    }
  };
})(typeof window !== 'undefined' ? window : globalThis);
