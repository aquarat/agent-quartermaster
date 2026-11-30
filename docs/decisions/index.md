# Decision log

One file per decision, the owner's or a contributor's (human or AI agent), named
`YYMMDD-HHMMSS-NN-title.md` in UTC; `NN` breaks ties when two are written in the same second.
Each record says who decided, what, why, and what it replaces. A record is never rewritten
once committed: when a decision changes, add a new record and mark the old one
`Superseded by <file>` in a line at its top.

Read the log before changing behaviour it covers, and add a record for every decision you make
while working on aqmas (design choices included, not only the owner's). Records before
2026-11-30 were not kept here; the design documents (`DESIGN.md`, `ORGANISATIONS.md`, ...) hold
those decisions in their "owner decisions" sections.
