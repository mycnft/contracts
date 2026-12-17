# MyCNFT contracts

On-chain contracts of [MyCNFT](https://mycnft.com), a curated 1/1 NFT art gallery on Cardano.
Written in [Aiken](https://aiken-lang.org) (Plutus V3). Every work is a CIP-68 NFT: the
collector holds the (222) user token, the (100) reference token with the metadata lives in a
vault script.

The contracts exist so that **artists and collectors do not have to trust the gallery**. The
gallery runs a website and a transaction service, but the rules below are enforced by the
chain itself — they hold even if the gallery's server is compromised or the gallery disappears.

## What the contracts guarantee

1. **Every listed work becomes an NFT exactly once.** A listing is a token minted from a seed
   UTxO; the sale burns it and mints the (100)/(222) pair under the artist's own policy. A
   second sale of the same work is impossible.
2. **The artist is paid in the same transaction.** A purchase is valid only if the artist's
   payout address receives at least the guaranteed amount (`artist_min`) plus the listing
   deposit, in an output tagged with this listing. The gallery cannot lower the price, the
   payout or change the address.
3. **Metadata is frozen.** After the sale, the (100) metadata can be corrected only inside a
   short window (0–14 days, fixed per sale), only with the gallery's signature **and** the
   holder's consent (their (222) in the same transaction). After that window nothing can ever
   change or leave the vault.
4. **No custody.** The contracts never hold anyone's money except the artist's listing
   deposit, which can only go back to the artist.
5. **The artist's identity is the artist's.** Only the artist changes their card (wallet,
   payout address). The gallery cannot move an artist to another wallet or mint in their
   name; a forged policy cannot sell through these contracts.

## Validators

| Validator | Parameters | Role |
|---|---|---|
| `config` | seed `OutputReference` | One "config" token holding the gallery keys: a hot key (server) and cold keys (offline, threshold ≥ 2, 2-of-3 on mainnet). Only the cold-key threshold can change it. |
| `cards` | config policy | One card per artist (token name = artist id): artist policy, wallet key, payout address. Registration needs the artist and the gallery; afterwards only the artist can change it. |
| `artist` | artist id, config, cards, listing, vault | The artist's own minting policy: listings, first sale, cancellation, CIP-27 royalty token (registration only), optional CIP-102. |
| `listing` | config, cards, vault | Listings (offers to sell): purchase, pause, reprice, new payout address, new metadata on pause, cancel. |
| `vault` | config | (100) reference tokens: metadata correction inside the window, then frozen forever. |

Parameter order: `config` → `cards`, `vault` → `listing` → `artist` (per artist).
Logic is in `lib/mycnft/logic/*`, `validators/*` are thin wrappers, tests are in
`lib/mycnft/tests/*`.

### Who can do what

| Action | Artist | Gallery (hot key) | Buyer / anyone |
|---|---|---|---|
| Register a card | signs | signs | — |
| Change card wallet / payout | old and new wallet sign | **cannot** | — |
| Create a listing (one or a batch) | signs | signs (approval) | — |
| Pause / resume, reprice, new payout for a listing | signs | **cannot** | — |
| Replace metadata of a paused listing | signs | signs | — |
| Cancel a listing (deposit → artist) | signs | or signs | — |
| **Purchase** | — | — | anyone who pays; no gallery signature |
| Correct sold metadata (inside the window) | — | signs | holder's (222) must be spent |
| Change the gallery keys | — | cold-key threshold | — |

Extra rules: one listing operation per transaction; listing and vault outputs go to the exact
script addresses (no foreign staking part); purchases and metadata edits need a finite, short
validity range; listing outputs may not carry foreign tokens or scripts.

## Trust assumptions and known limits

- **Hot key.** A stolen gallery hot key can approve listings (still needs the artist), cancel
  listings (the deposit still goes to the artist) and, inside a sale's edit window, propose
  metadata edits (still needs the holder). It cannot take funds, change prices, payouts or
  cards, or touch frozen metadata. The cold-key threshold replaces a lost hot key.
- **Cards with a foreign policy.** The `cards` validator checks that *some* policy named in a
  card mints in the registration transaction. A hot-key holder could register a card naming
  a policy that is not this repository's `artist` validator. Such cards and their listings are
  not MyCNFT works: the gallery's tools (and anyone verifying) must check that the policy is
  the `artist` validator applied to that artist id — see `verify/`.
- **Price shown vs. price paid.** `price` in a listing is informational; the contract enforces
  the artist's floor (`artist_min`). The gallery's transaction service makes the buyer pay
  exactly the price.
- **Off-chain data.** Files are on IPFS/Arweave; the contracts guarantee the metadata *hash*
  and freeze, not the availability of files.

## Build and test

Aiken **v1.1.24**, stdlib **v3.1.0**.

```sh
aiken check   # 193 tests
aiken build   # plutus.json (blueprint)
```

The build is reproducible: the same compiler version gives the same `compiledCode` and hashes
as the committed `plutus.json` (comments do not change the code).

Tests: see [TESTS.md](TESTS.md).

## Deployments and verification

`deployments/*.json` lists, per network, the config seed, the script hashes and addresses and
the reference-script UTxOs.

| Network | Contracts | listing script hash |
|---|---|---|
| Preprod | v0.3 | `e408fd2f234e05c7a1d3093f102e8dcd1fd6f408ce90e04751c8a36c` |
| Mainnet | — | not deployed yet |

Check that a deployment is exactly this code:

```sh
cd verify && npm install
node verify.mjs ../deployments/preprod.json                 # hashes from plutus.json + parameters
CHAIN_API_URL=… CHAIN_API_KEY=… node verify.mjs ../deployments/preprod.json --chain
                                                            # + reference scripts on chain
node verify.mjs ../deployments/preprod.json --artist <artist_id_hex> <policy_id>
                                                            # is this policy a genuine MyCNFT artist?
```

`--chain` works with any Blockfrost-compatible API (for example Demeter).

## Security

See [SECURITY.md](SECURITY.md). Please report vulnerabilities privately.

## License

Apache-2.0, see [LICENSE](LICENSE).
