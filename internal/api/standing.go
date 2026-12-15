package api

// MaxStandingSeconds is the longest any "don't ask again" rule may last: 24 hours, for every
// kind of request that may carry one and every host class (owner decision 2026-12-15, issue
// #23; decision 261215-150000-01). There is no rule "until revoked". The broker checks it
// wherever a rule is created, and the store refuses a longer one.
const MaxStandingSeconds = 86400
