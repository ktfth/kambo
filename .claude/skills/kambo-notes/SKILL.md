---
name: kambo-notes
description: Engagement working memory per attack vector — what was tried, how far each vector got, what to do next, and which vectors were never touched. Use when jotting an observation, choosing what to work on next, or checking coverage.
triggers:
  - take a note
  - note this
  - vector notes
  - what should I work on next
  - blind spots
  - coverage
  - notes board
---

# Kambo Notes

Notes are memory, not evidence. Proof lives in exchanges (`X…`) and findings
(`F-…`); a note points at them.

## Add

```
note_add(vector="access_control", target="https://api.example.com/orders/{id}",
         observation="ids sequential; bob's token gets 200 on alice's id",
         stance="suspected", refs=["X41", "X42"], note_id="orders-bola")
```

Stances: `untested` → `suspected` → `probing` → `confirmed` | `ruled_out`.
`confirmed` is refused unless `refs` names an existing finding — that keeps
"is it real" answered in one place. Re-use `note_id` to move a vector along.

Record negatives too (`ruled_out` with what you tried): a known negative stops
you re-testing it next session.

## Read

- `note_query()` — the board: one row per vector/target, strongest stance,
  the vector's next experiment (active rows first).
- `note_query(view="coverage")` — vectors never touched; the defender's blind
  spot is often yours.
- `note_query(view="list", keyword="…")` — raw notes.

Notes are stored with the engagement in Kambo's database and surface in
`hunt_context` (board, blind spots, next moves).
