# nmap-master

A drill app for getting genuinely fluent with nmap. It poses PenTest+ / CPTS-style
scenarios, you type the real command, and a flag-aware parser grades it and tells
you exactly what you missed.

**422 questions** across 13 sections in three formats, and **123 nmap options**
documented in the built-in reference:

- **203 type the command** — a scenario (sometimes with scan output to read
  first), and you type the whole nmap command. **This is the default**: out
  of the box every session is full commands only.
- **175 recall** — "which flag does X?", plus quick facts: common ports, port
  states, defaults
- **44 read the scan output** — real nmap output on screen; answer a question
  about it or name the option that produced it

Turn recall and output reading on with one click from the Learn screen (or in
Settings).

### PenTest+ exam

The first section, and the place to start. It isn't written by hand:
`js/exam.js` gives every question a band from the options, NSE scripts and
ports its answer needs, and this section is every question in bands 0 and 1 —
**294 questions, 135 of them full commands**:

- **Band 0, asked or taught (182)** — on the CertMaster practice exam, taught
  in a course lesson, or the PT0-003 objectives name the technique and this is
  nmap's switch for it.
- **Band 1, around the course (112)** — only in the course notes' extra
  context, the game-day sheets or the Quizlet sets.
- **Band 2, beyond PenTest+ (128)** — real nmap kept for CPTS and real
  engagements. Not in this section, and every mode teaches bands 0 and 1 first.

Questions stay in their home section too, with a single progress record, so
learning them in one place counts in both.

### Ports & fundamentals

107 questions, 34 of them full commands: the 27 common ports in both
directions (service → port and port → service), the same ports again as
**commands** ("check whether RDP is open on…" — the prompt names the service,
never the number, so you recall the port while typing the full command), how
scanning works (which reply means open, closed or filtered, the TCP handshake,
the six port states), defaults (root vs non-root scan type, the top 1000,
timing template names), and NSE basics.

## Running it

Double-click `index.html`. That is all — no build step, no dependencies, no network.

If you would rather serve it over http (localStorage behaves a little better that way):

```bash
node serve.js
```

then open <http://localhost:8099>.

## Learn mode

The main way to study, modelled on Quizlet's Learn:

1. **Pick a section** (or all of them) — click a section card on the home
   screen, or press Enter there.
2. **Pick the question types** — *Type the command* is on by default; add
   *Recall* or *Read the output* if you want them mixed in. This is the same
   setting as in Settings, so it also applies to Review due and the other modes.
3. **Pick how many questions** — 5, 10, 20, All, or any custom number.
4. The app picks that many **at random** and you work through them in rounds.
   Every question you get right is locked in; the rest come back next round,
   reshuffled, until you've answered the whole set correctly.

A row of pips under the progress bar tracks the set: green when learned, amber
once tried. Between rounds a summary shows what you locked in. When the set is
done you can **Learn N more** (a fresh set from the same section that avoids the
one you just did) or **Repeat this set**.

To count as learned an answer has to be fully correct — a *partial* (it works,
but with surplus options) comes back next round. If you disagree with a verdict,
*Count as correct* locks it in. Learn answers also feed the spaced-repetition
schedule, so Review due and Stats keep working alongside it.

Difficulty follows Settings; the section you pick overrides the "topics in
rotation" setting.

## How grading works

The grader parses your command into options, values and targets instead of
comparing strings, so it accepts anything that would really do the job:

| You type | Reference | Result |
|---|---|---|
| `nmap -T4 -p- -sS 10.10.10.5` | `nmap -sS -p- -T4 10.10.10.5` | correct — option order is irrelevant |
| `nmap -sS -p 1-65535 ...` | `... -p- ...` | correct — `-p-` expands |
| `nmap -sSU -p 1-1024 ...` | `-sS -sU -p 1-1024` | correct — combined scan letters split |
| `nmap -sCV ...` | `-sC -sV` | correct |
| `nmap -g 53 ...` | `--source-port 53` | correct — aliases resolved |
| `nmap --host-timeout 900s` | `--host-timeout 15m` | correct — time units normalised |
| `nmap -A ...` | `-sC -sV` | *partial* — covers it, plus `-O` and `--traceroute` |
| `nmap -sT -p- -T4 ...` | `-sS -p- -T4` | wrong — and it says "you used `-sT` instead" |

Other equivalences it knows: `-A` = `-O -sV -sC --traceroute`, `-sC` =
`--script default`, `-F` = `--top-ports 100`, `--version-all` =
`--version-intensity 9`, `-sP` = `-sn`, `-P0`/`-PN` = `-Pn`, `-p-1024` =
`-p 1-1024`, script and port lists are order-independent, output filenames are
not compared, and `-v`/`-oA`/`--open`/`-n`/`--reason` are free extras that never
count against you.

Case is respected, deliberately — `-sn` (ping sweep) and `-sN` (NULL scan) are
different answers, and that pair shows up on exams.

Three verdicts: **correct**, **partial** (everything required is there but with
surplus options, or the timing template is off) and **wrong**. If you disagree
with a verdict, *Count as correct* overrides it and fixes the scheduling.

### Reading scan output

Output questions show a block of genuine nmap output and ask something with a
determinate answer — a port state, a CVE, a count, a cipher grade, a domain
name — or ask which option produced it, or ask for the follow-up command. Short
answers are matched leniently on case, spacing, surrounding punctuation and a
leading article; `open | filtered` passes for `open|filtered` and `3 hosts`
passes for `3`. The output stays on screen while you read the feedback.

Nothing here is graded by guessing at free prose: every answer is a word, a
number, an option or a command, so the verdict is always defensible.

## Scheduling

Each question carries an ease factor and an interval in days (trimmed SM-2).
Right answers stretch the interval; wrong answers reset it. **Review due** runs
the questions whose interval is up, **Drill weak spots** builds a session from
your lowest-accuracy material, and in those sessions a miss comes back once at
the end.

Progress lives in this browser's `localStorage`. Settings → Export gives you a
JSON backup.

## Keys

| Key | Action |
|---|---|
| `Enter` | check the answer, then move on (next question, next round, next set) |
| `Enter` on an empty box | give up and see the answer |
| `Ctrl+H` | hint (tells you how many options and from which groups) |
| `Enter` on Home / Learn | open the Learn setup / start the set |

Enter is ignored for a moment after each new card appears, and a held-down key
never gives up a question, so a doubled keypress can't skip feedback or throw
away the next question.

## Adding your own questions

Append to `QUESTIONS` in `js/questions.js` and reload. The shape:

```js
C('my1', 'evasion', 3,
  'Scenario text, <code>10.10.10.5</code> markup allowed.',
  'nmap -f -T1 10.10.10.5',          // reference answer
  'Why this is the answer.',          // shown after grading
  { accept: ['nmap -ff -T1 10.10.10.5'],   // other fully-correct answers
    optional: ['-v'],                      // present but not graded
    forbidden: ['-A'] })                   // makes the answer wrong here
```

`C(...)` is a scenario question, `R(...)` is a flag-recall question and `S(...)`
is a short answer. Add `output:` to any of the three to put a block of scan
output above the question — that is what makes it an output-reading question:

```js
S('my2', 'reading', 2, 'What state is port 445 in?', 'filtered',
  'Why filtered is not closed.',
  { output: OUT.syn, accept: ['filtered state'] })
```

Shared output blocks live in the `OUT` object at the top of the file, built with
`lines('...', '...')` so one block can be questioned from several angles.

You don't tag questions for the PenTest+ exam section: `js/exam.js` bands every
question when the page loads, and a new question joins the section by itself if
everything its answer needs is exam material. Options
the grader does not recognise are flagged as "not a real nmap option", so if you
add questions about a flag that is not in `js/flags.js`, add it there too.

## Tests

```bash
node tests/grader.test.js
```

186 assertions covering the parser, every equivalence rule above, the rejection
cases, short-answer normalisation, Learn set selection (size, section, no
repeats, "learn more" avoiding the last set), shared section membership, and a
self-consistency sweep that grades all 422 reference answers against their own questions and checks that each
output-reading answer can actually be found in the output it ships with.

## Layout

```
index.html            app shell
css/app.css           dark terminal-ish theme
js/flags.js           123 nmap options: arg shape, family, description
js/grader.js          tokenizer, normaliser, comparator, hints
js/questions.js       the question bank
js/srs.js             spaced repetition, storage, session queues
js/app.js             views, drill loop, rendering
serve.js              optional static server
tests/grader.test.js  test suite
```
