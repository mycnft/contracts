# Security policy

## Reporting a vulnerability

Please **do not** open a public issue. Write to **security@mycnft.com** with:

- what an attacker can do (steal funds or NFTs, sell a work twice, change a price or payout,
  change frozen metadata, act as an artist, lock funds…),
- the transaction that does it (an Aiken test using `lib/mycnft/tests/fixtures.ak` is ideal),
- the network and contract version.

We answer within 7 days. Please give us time to protect users before publishing.

## Scope

In scope: the validators in this repository and their deployments listed in `deployments/`.

Out of scope: the MyCNFT website and transaction service, wallets, third-party services,
issues that need the cold-key threshold, and the known limits in README.md (unless you show a
way around the stated mitigation).

## Thanks and rewards

MyCNFT is a small, self-funded gallery. What we can promise is **thanks**: every confirmed
finding is credited by name (or nickname) in the fix and on our site, unless you prefer to
stay anonymous.

**Rewards in ADA are a goodwill intention, not a promise.** When the gallery can afford it,
we will try to thank helpers with ADA along these lines:

| Severity | Example | Guideline |
|---|---|---|
| Critical | a work can be taken without paying the artist; sold twice; an artist impersonated | up to 500 ADA |
| High | a price, payout or frozen metadata changed without the owner | up to 150 ADA |
| Medium | funds can be locked; a rule bypassed with limited impact | up to 50 ADA |
| Low | everything else worth fixing | thanks and credit |

Whether and how much we pay depends only on what the gallery can afford at the time — not
on reluctance to pay. If we cannot pay when you report, we keep a list of those who helped
and come back to it when things go better. These contracts hold no funds except artists'
listing deposits (about 2 ADA each), which bounds what a bug can cost and why the amounts
are modest.
