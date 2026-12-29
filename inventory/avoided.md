# What the language and the design kept out

One row for each public report against C that a catch-up tested here, and for each defect of our own
found since the last close. `UPSTREAM.md` says how a row is decided (step 5) and when it is added
(step 9); `HARDENING.md` says what shows a shield ("What would have prevented it").

- **Severity** is curl's own; for a defect of ours, what curl's `docs/VULN-DISCLOSURE-POLICY.md`
  and its record of like cases would give it, or "bug" where that policy counts none.
- **C mistake** is curl's flag: whether the flaw is one C itself invites.
- **When**: "before" where C's fix was in our tree before the Rust code for it was written. Such a
  row counts neither way. Otherwise "after".
- **Here**: whether our code had it: yes, in part or no.
- **Stopped by**, where Here is no: the compiler rule or the type, with its commit.
- **Witness**: the test or planted fault that shows it, or "by reading".

Only a row stopped by the language or the design counts as avoided. A verdict that changes keeps
the old one beside it, with the reason. A weakness that is not public has no row until it is.

## Reports against C

None yet.

## Our own

| Found | Defect | Severity | Since | Fixed | Witness |
| --- | --- | --- | --- | --- | --- |
| 2026-12-29 | A mail server that answers early and stops reading, or never stops sending, holds the application in one step for ever (IMAP; SMTP over TLS) | Low | `999bb23195`, `10b1325886` | `34bcb6fb64` | `an_endless_answer_a_layer_holds_gives_the_step_back`; sabotage `pingpong.txt` |
| 2026-12-29 | A WebSocket whose CLOSE comes in one read with the 101 waits until its timeout | bug | `ce6907e641` | `a4b8e4cc2a` | `a_close_with_the_101_ends_the_receiving`; sabotage `ws.txt` |
| 2026-12-29 | A WebSocket whose server sends more in one read after its CLOSE waits until its timeout | bug | `ce6907e641` | `0fa2796941` | `a_close_with_frames_after_it_ends_the_receiving`; sabotage `ws.txt` |
