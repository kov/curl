export const meta = {
  name: 'prevention-review',
  description: 'What design would have prevented the reports a catch-up ported or was hit by',
  whenToUse: 'Step 9 of UPSTREAM.md: args {sources: [paths of the exposure tables, the review last], areas: [{key, rows}], ported, affected}',
  phases: [
    { title: 'Read', detail: 'one reader per area: history, root cause, prevention, class search' },
    { title: 'Verify', detail: 'one skeptic per area re-reads every claim' },
    { title: 'Synthesize', detail: 'rank structural changes by reports prevented against cost' },
  ],
}
const ROOT = '/home/kov/Projects/curl'
const { sources, areas: AREAS, ported, affected } = args
const TOTAL = ported + affected
const RULES = `Read-only: do not edit, build, run cargo, check out, stash or commit anything in ${ROOT}, and
send nothing to any outside service. Use git log, git show and git blame freely. The branch is
rust-rewrite; the Rust is in ${ROOT}/crates, the C it follows in ${ROOT}/lib and ${ROOT}/src.
Do not describe a C weakness that is not public anywhere but in your answer.`
const BRIEF = `This is the "What would have prevented it" review of HARDENING.md, for a Rust rewrite of curl.
The owner's aim: be hit by as few of curl's reports as possible. A bug that was in our code counts as a hit
even though it was fixed by porting curl's fix and even though the rewrite has not shipped.

Read ${ROOT}/HARDENING.md whole, then the rows below in ${sources.join(', ')}
(the last overrides the others), then the code and the commits they cite.

For EACH row answer:
1. was_present: did the defect exist in OUR Rust code before the fix? Decide it from our history: read the
   port or fix commit's diff and the code at its parent (git show <sha>^:path). "present" = our code had it;
   "partly"; "never" = the port changed nothing that was wrong here (say why it counts as ported);
   "unknown". Do not infer it from C having had it. Give the evidence: sha, path, the lines.
2. origin: when the code came in and how: copied from C's behaviour, our own mistake, a foreign library's
   default, or a fix or feature merged from upstream shortly before.
3. root_cause in one line.
4. prevention: the concrete type, ownership or API shape that would have made it impossible or fail closed
   here; and prevention_kind: "type" (would not compile), "design" (structure makes it unreachable),
   "test" (only a test, fuzzing or a differential run would have found it), "policy" (C's documented
   behaviour, so only a decision to diverge), "none". Be honest: do not claim a type where only knowing the
   answer in advance would have helped.
5. pattern: the HARDENING.md heading that covers it, or "missing"; and why_missed: if the pattern was
   already written when the code was (check git log for HARDENING.md), why it did not catch this.
6. c_needed: whether C's idiom is needed for observable behaviour, or is internal shape only.
7. fix_is_structural: does the fix now in the tree close the class or only the reported case?
8. siblings: search the tree for OTHER instances of the same idiom that are still open today. Cite
   file:line and quote it, with the concrete failure and who reaches it. Check DIVERGENCE.md first and skip
   what is recorded as deliberate. No padding: an empty list is a fine answer.
${RULES}`
const S = { type: 'string' }
const ROWS = { type: 'object', required: ['rows'], properties: { rows: { type: 'array', items: { type: 'object',
  required: ['id', 'verdict', 'was_present', 'evidence', 'origin', 'root_cause', 'prevention', 'prevention_kind', 'pattern', 'why_missed', 'c_needed', 'fix_is_structural', 'siblings'],
  properties: { id: S, verdict: { type: 'string', enum: ['ported', 'affected'] },
    was_present: { type: 'string', enum: ['present', 'partly', 'never', 'unknown'] },
    evidence: S, origin: S, root_cause: S, prevention: S,
    prevention_kind: { type: 'string', enum: ['type', 'design', 'test', 'policy', 'none'] },
    pattern: S, why_missed: S, c_needed: S, fix_is_structural: S,
    siblings: { type: 'array', items: { type: 'object', required: ['file', 'line', 'quote', 'failure', 'reached_by', 'c_same'],
      properties: { file: S, line: { type: 'integer' }, quote: S, failure: S, reached_by: S, c_same: S } } } } } } } }
const CHECK = { type: 'object', required: ['checks'], properties: { checks: { type: 'array', items: { type: 'object',
  required: ['id', 'was_present', 'prevention_kind', 'prevention_holds', 'reason', 'siblings'],
  properties: { id: S, was_present: { type: 'string', enum: ['present', 'partly', 'never', 'unknown'] },
    prevention_kind: { type: 'string', enum: ['type', 'design', 'test', 'policy', 'none'] },
    prevention_holds: { type: 'string', enum: ['yes', 'partly', 'no'] }, reason: S,
    siblings: { type: 'array', items: { type: 'object', required: ['file', 'line', 'verdict', 'severity', 'reason'],
      properties: { file: S, line: { type: 'integer' }, verdict: { type: 'string', enum: ['confirmed', 'plausible', 'refuted'] },
        severity: { type: 'string', enum: ['high', 'medium', 'low'] }, reason: S } } } } } } } }

const out = await pipeline(AREAS,
  a => agent(`${BRIEF}\n\nYour rows (${a.key}): ${a.rows}. Return one entry for every one of them.`,
    { label: `read:${a.key}`, phase: 'Read', schema: ROWS }),
  (r, a) => r && agent(`You are a skeptic checking another reader's work on a Rust rewrite of curl.
${RULES}
Read ${ROOT}/HARDENING.md first. For each row below, re-read the commits and code yourself and return your
own values: was_present (from our history at the fix's parent, never inferred from C); prevention_kind and
whether the proposed prevention would REALLY have stopped it (try to write the wrong program under the
proposed type: if it still compiles, say "partly" or "no"); and a verdict on every sibling, opened at its
line and traced through its callers, "refuted" when the evidence is not in the code or DIVERGENCE.md records
it as deliberate. Keep the ids unchanged and return every row.

Rows (${a.key}):
${JSON.stringify(r.rows, null, 1)}`, { label: `verify:${a.key}`, phase: 'Verify', schema: CHECK })
    .then(v => ({ area: a.key, rows: r.rows, checks: v ? v.checks : null })))

const good = out.filter(Boolean)
const n = good.reduce((s, g) => s + g.rows.length, 0)
log(`${n} of ${TOTAL} rows read; areas without a skeptic: ${good.filter(g => !g.checks).map(g => g.area).join(', ') || 'none'}`)
phase('Synthesize')
const report = await agent(`Write the report of a prevention review, in Markdown, plain words, and return it as your
final text. ${RULES}
Read ${ROOT}/HARDENING.md and ${ROOT}/BACKLOG.md, and check with git log that no change you propose has
landed already.
The input holds each area's rows as a reader wrote them and a skeptic's checks. Where they differ the
skeptic's value stands, unless you re-read the lines and can say why not; list those cases.
Structure:
1. Summary, with counts you compute from the input and check add up to ${TOTAL} rows: how many of the ${ported} ported
   were really in our code, and by prevention kind (type, design, test, policy, none), ported and affected
   apart. Say plainly how many could have been avoided and how many could not.
2. The classes, each with its rows, the HARDENING.md pattern, and why it was not caught.
3. Structural changes ranked by reports prevented against cost, each with the type's sketch, the files it
   touches, whether it changes behaviour against C (then it is the owner's decision), and which open
   siblings it closes.
4. Process changes, for the rows no type would stop.
5. Open siblings, confirmed then plausible, with file:line, failure, who reaches it, same as C or not. Mark
   a security weakness shared with C and not in the public reports "C weakness, private".
6. Patterns HARDENING.md lacks, only if two or more rows show them.
7. A table of all ${TOTAL} rows: id, present or not, root cause, prevention kind, pattern.
Invent nothing.

Input:
${JSON.stringify(good, null, 1)}`, { label: 'synthesize', phase: 'Synthesize' })
return { rows: n, report, areas: good }