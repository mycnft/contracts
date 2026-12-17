# Tests

`aiken check` — **193 tests, all passing** (Aiken v1.1.24, stdlib v3.1.0).

| File | Tests | What |
|---|---|---|
| `artist_test.ak` | 27 | artist policy: listings from seeds, first sale, cancel, burn, royalty tokens |
| `listing_test.ak` | 39 | listing spend: purchase, pause, reprice, payout, metadata, cancel |
| `vault_cards_config_test.ak` | 26 | vault edit window and freeze, artist cards, gallery config |
| `review_test.ak` | 14 | regressions from the first independent review |
| `review2_test.ak` | 87 | second independent review: attack transactions |

Most tests are **attack transactions** (`fail` tests): a transaction that breaks one rule
must be rejected. Each attack has an honest control transaction next to it, so a rejection
proves the rule, not a broken fixture. Examples:

- purchase paying the artist 1 lovelace less than guaranteed; paying another address; payout
  output without the listing tag; wrong metadata; (100) not sent to the vault or sent with a
  script; foreign policy; no artist card;
- gallery changing a price, taking the deposit, changing an artist's payout or wallet;
- listing with a foreign token or script; two listings paid by one output;
- metadata edit without the holder, after the freeze, extending the freeze, moving the (100);
- gallery keys changed by one cold key, by the hot key, or with one key counted twice.

Property-style tests loop over many values (payout floor, freeze window, timing, name
uniqueness from seeds, price bounds).

## Live tests on Preprod

Beyond unit tests, every rule was exercised with real transactions on the Preprod test
network: all honest flows, and malformed transactions evaluated by the Plutus engine before
submission (19/19 rejected, plus 10/10 for the round-2 fixes); the freeze was observed on
chain; a purchase made without the gallery's website was detected and settled correctly.
