//// Independent security review, round 2 (19.11.2026).
////
//// Every test is an attack transaction built on the shared fixtures.
////   * `fail` tests  — the contract REJECTS the attack (regression: the attack
////                     was considered and is blocked).
////   * plain tests   — the contract ACCEPTS the transaction. Either a control
////                     (honest tx, proves the rejections are not noise), a
////                     documented by-design behaviour (`// BY DESIGN:`), or a
////                     real weakness (`// BUG:`).
//// Tests marked `// BUG (fixed):` were ACCEPTED by the unpatched v0.2 code and
//// are REJECTED after the minimal fixes in this working copy (see
//// the review report). Tests marked `// BUG (open):` still pass (no on-chain fix).
//// v0.3 (27.11.2026): L1, L2, I4, I5 fixed in `contracts/`.

use aiken/builtin
use aiken/collection/list
use aiken/interval
use aiken/primitive/bytearray
use cardano/address.{Address, Inline, VerificationKey}
use cardano/assets
use cardano/transaction.{
  DatumHash, InlineDatum, Output, OutputReference, Transaction,
}
use mycnft/logic/artist.{ArtistParams}
use mycnft/logic/cards
use mycnft/logic/config
use mycnft/logic/listing.{ListingParams}
use mycnft/logic/vault
use mycnft/tests/fixtures.{
  ada, artist_addr, artist_id, artist_key, artist_key2, artist_pid, base_tx,
  body_for, buyer_addr, buyer_key, card_datum, card_ref, card_value, cards_pid,
  cold1, cold2, cold3, config_datum, config_pid, config_ref, config_value, day,
  gallery_addr, hot, input, listing_datum, listing_hash, listing_input,
  listing_input_with, listing_ref, listing_value, now, oref, output,
  plain_output, ref_value, tagged_output, thief_addr, thief_key, user_value,
  vault_datum, vault_hash, vault_ref, wallet_input,
}
use mycnft/types.{
  BurnListing, BurnUser, Cancel, CardDatum, ChangePayout, ChangeWallet,
  Cip68Datum, ConfigDatum, ListingDatum, MintListings, MintPurchase,
  MintRoyalty27, Pause, Purchase, Remeta, Repoint, Reprice, VaultExtra,
}
use mycnft/utils.{
  artist_id_of, config_token, label_500, listing_name, max_freeze_window,
  metadata_hash, ref_name, royalty102_name, script_address, seed_suffix,
  user_name, valid_body,
}

// ===========================================================================
// helpers
// ===========================================================================

const deposit = 1800000

const fake_pid = #"fafafafafafafafafafafafafafafafafafafafafafafafafafafafa"

const junk_pid = #"0101010101010101010101010101010101010101010101010101010101"

fn lp() -> ListingParams {
  ListingParams { config_pid, cards_pid, vault_hash }
}

fn ap() -> ArtistParams {
  ArtistParams { artist_id, config_pid, cards_pid, listing_hash, vault_hash }
}

fn body() -> ByteArray {
  listing_datum().body
}

fn staked(a: Address, k: ByteArray) -> Address {
  Address { ..a, stake_credential: Some(Inline(VerificationKey(k))) }
}

fn purchase_mint() {
  assets.zero
    |> assets.add(artist_pid, ref_name(body()), 1)
    |> assets.add(artist_pid, user_name(body()), 1)
    |> assets.add(artist_pid, listing_name(body()), -1)
}

/// Upper bound of base_tx() is now + 600000.
fn ub0() -> Int {
  now + 600000
}

fn good_vault_out() -> Output {
  output(script_address(vault_hash), ref_value(), vault_datum(ub0() + 7 * day))
}

fn good_payout() -> Output {
  tagged_output(artist_addr(), 19700000 + deposit, listing_ref())
}

fn purchase_with(outputs: List<Output>) -> Transaction {
  Transaction {
    ..base_tx(),
    inputs: [listing_input(), wallet_input(oref(2, 0), buyer_addr(), 30000000)],
    reference_inputs: [card_ref()],
    mint: purchase_mint(),
    outputs,
  }
}

fn good_purchase() -> Transaction {
  purchase_with(
    [good_payout(), good_vault_out(), plain_output(buyer_addr(), user_value())],
  )
}

fn buy(tx: Transaction) -> Bool {
  listing.spend(lp(), listing_datum(), Purchase, listing_ref(), tx)
}

/// Artist-side change of the live listing (continuing output, given datum).
fn change_tx(
  new: ListingDatum,
  out_addr: Address,
  keys: List<ByteArray>,
) -> Transaction {
  Transaction {
    ..base_tx(),
    inputs: [listing_input()],
    reference_inputs: [card_ref(), config_ref()],
    outputs: [output(out_addr, listing_value(), new)],
    extra_signatories: keys,
  }
}

fn lspend(d: ListingDatum, action, tx: Transaction) -> Bool {
  listing.spend(lp(), d, action, listing_ref(), tx)
}

fn cancel_tx(
  lin_value: assets.Value,
  outputs: List<Output>,
  keys: List<ByteArray>,
) -> Transaction {
  Transaction {
    ..base_tx(),
    inputs: [
      input(
        listing_ref(),
        output(script_address(listing_hash), lin_value, listing_datum()),
      ),
    ],
    reference_inputs: [config_ref()],
    mint: assets.zero |> assets.add(artist_pid, listing_name(body()), -1),
    outputs,
    extra_signatories: keys,
  }
}

// ---- vault ------------------------------------------------------------------

fn vfreeze() -> Int {
  now + 7 * day
}

fn edited() -> Cip68Datum {
  let m: Data = [Pair("name", "Night Garden (fixed)")]
  Cip68Datum { ..vault_datum(vfreeze()), metadata: m }
}

fn vault_in() {
  input(
    vault_ref(),
    output(script_address(vault_hash), ref_value(), vault_datum(vfreeze())),
  )
}

fn holder_in() {
  input(oref(20, 0), plain_output(buyer_addr(), user_value()))
}

fn vtx(outputs: List<Output>, at: Int) -> Transaction {
  Transaction {
    ..base_tx(),
    validity_range: interval.between(at - 60000, at),
    inputs: [vault_in(), holder_in()],
    reference_inputs: [config_ref()],
    outputs,
    extra_signatories: [hot, buyer_key],
  }
}

fn good_vtx() -> Transaction {
  vtx([output(script_address(vault_hash), ref_value(), edited())], now + day)
}

fn vspend(tx: Transaction) -> Bool {
  vault.spend(config_pid, vault_datum(vfreeze()), vault_ref(), tx)
}

// ---- config -----------------------------------------------------------------

fn cfg_tx(
  inputs,
  out_addr: Address,
  new: ConfigDatum,
  keys: List<ByteArray>,
) -> Transaction {
  Transaction {
    ..base_tx(),
    inputs,
    outputs: [output(out_addr, config_value(), new)],
    extra_signatories: keys,
  }
}

fn cfg_in() {
  input(
    oref(900, 0),
    output(script_address(config_pid), config_value(), config_datum()),
  )
}

fn new_hot_cfg() -> ConfigDatum {
  ConfigDatum { ..config_datum(), hot_key: fixtures.key(77) }
}

// ===========================================================================
// 0. Controls — honest transactions pass (so rejections below are meaningful)
// ===========================================================================

test atk2_control_purchase() {
  buy(good_purchase())
}

test atk2_control_vault_edit() {
  vspend(good_vtx())
}

test atk2_control_config_update() {
  config.spend(
    config_datum(),
    oref(900, 0),
    cfg_tx(
      [cfg_in()],
      script_address(config_pid),
      new_hot_cfg(),
      [cold1, cold3],
    ),
  )
}

// ===========================================================================
// 1. Forgery / copies in the artist's name
// ===========================================================================

fn seed_x() -> OutputReference {
  oref(40, 0)
}

fn new_listing_tx(
  seeds_in,
  refs,
  mint_names: List<ByteArray>,
  keys: List<ByteArray>,
) -> Transaction {
  let mint = list.foldl(
    mint_names,
    assets.zero,
    fn(n, acc) { assets.add(acc, artist_pid, n, 1) },
  )
  let outs = list.map(
    mint_names,
    fn(n) {
      let b = bytearray.drop(n, 4)
      output(
        script_address(listing_hash),
        assets.from_lovelace(deposit) |> assets.add(artist_pid, n, 1),
        ListingDatum { ..listing_datum(), body: b },
      )
    },
  )
  Transaction {
    ..base_tx(),
    inputs: seeds_in,
    reference_inputs: refs,
    mint,
    outputs: outs,
    extra_signatories: keys,
  }
}

test atk2_control_list() {
  let tx = new_listing_tx(
    [wallet_input(seed_x(), artist_addr(), 10000000)],
    [config_ref(), card_ref()],
    [listing_name(body_for(seed_x()))],
    [artist_key, hot],
  )
  artist.mint(ap(), MintListings { seeds: [seed_x()] }, artist_pid, tx)
}

/// Thief creates a look-alike config token under another policy, naming
/// themselves hot key, and puts it in reference inputs.
test atk2_forge_list_with_fake_config_ref() fail {
  let fake_cfg = input(
    oref(999, 0),
    output(
      script_address(config_pid),
      ada(2) |> assets.add(fake_pid, config_token, 1),
      ConfigDatum { ..config_datum(), hot_key: thief_key },
    ),
  )
  let tx = new_listing_tx(
    [wallet_input(seed_x(), artist_addr(), 10000000)],
    [fake_cfg, card_ref()],
    [listing_name(body_for(seed_x()))],
    [artist_key, thief_key],
  )
  artist.mint(ap(), MintListings { seeds: [seed_x()] }, artist_pid, tx)
}

/// Same, but the real config is also referenced (after the fake one):
/// the hot key is taken from the real config only.
test atk2_forge_list_fake_config_listed_first() fail {
  let fake_cfg = input(
    oref(999, 0),
    output(
      script_address(config_pid),
      ada(2) |> assets.add(fake_pid, config_token, 1),
      ConfigDatum { ..config_datum(), hot_key: thief_key },
    ),
  )
  let tx = new_listing_tx(
    [wallet_input(seed_x(), artist_addr(), 10000000)],
    [fake_cfg, config_ref(), card_ref()],
    [listing_name(body_for(seed_x()))],
    [artist_key, thief_key],
  )
  artist.mint(ap(), MintListings { seeds: [seed_x()] }, artist_pid, tx)
}

/// Seed only referenced, not spent (reuse of a seed that stays alive).
test atk2_forge_list_seed_only_referenced() fail {
  let tx = new_listing_tx(
    [],
    [config_ref(), card_ref(), wallet_input(seed_x(), artist_addr(), 1)],
    [listing_name(body_for(seed_x()))],
    [artist_key, hot],
  )
  artist.mint(ap(), MintListings { seeds: [seed_x()] }, artist_pid, tx)
}

/// Listing token minted under the policy, but its output sits at the listing
/// script with the thief's stake credential (stake-credential trick).
test atk2_forge_list_to_staked_listing_address() fail {
  let n = listing_name(body_for(seed_x()))
  let tx = Transaction {
    ..base_tx(),
    inputs: [wallet_input(seed_x(), artist_addr(), 10000000)],
    reference_inputs: [config_ref(), card_ref()],
    mint: assets.zero |> assets.add(artist_pid, n, 1),
    outputs: [
      output(
        staked(script_address(listing_hash), thief_key),
        assets.from_lovelace(deposit) |> assets.add(artist_pid, n, 1),
        ListingDatum { ..listing_datum(), body: body_for(seed_x()) },
      ),
    ],
    extra_signatories: [artist_key, hot],
  }
  artist.mint(ap(), MintListings { seeds: [seed_x()] }, artist_pid, tx)
}

/// Listing datum stored as a datum hash (unreadable for the listing logic).
test atk2_forge_list_datum_hash() fail {
  let n = listing_name(body_for(seed_x()))
  let tx = Transaction {
    ..base_tx(),
    inputs: [wallet_input(seed_x(), artist_addr(), 10000000)],
    reference_inputs: [config_ref(), card_ref()],
    mint: assets.zero |> assets.add(artist_pid, n, 1),
    outputs: [
      Output {
        address: script_address(listing_hash),
        value: assets.from_lovelace(deposit) |> assets.add(artist_pid, n, 1),
        datum: DatumHash(
          #"0000000000000000000000000000000000000000000000000000000000000000",
        ),
        reference_script: None,
      },
    ],
    extra_signatories: [artist_key, hot],
  }
  artist.mint(ap(), MintListings { seeds: [seed_x()] }, artist_pid, tx)
}

/// MintPurchase that mints the NFT pair of body A while burning the listing
/// token of body B (an NFT for a work that was never listed).
test atk2_forge_purchase_pair_for_other_body() fail {
  let a = body()
  let b = body_for(seed_x())
  let tx = Transaction {
    ..base_tx(),
    mint: assets.zero
      |> assets.add(artist_pid, ref_name(a), 1)
      |> assets.add(artist_pid, user_name(a), 1)
      |> assets.add(artist_pid, listing_name(b), -1),
  }
  artist.mint(ap(), MintPurchase { body: a }, artist_pid, tx)
}

/// Burn the (100) through the BurnListing redeemer (break the CIP-68 pair).
test atk2_forge_burn_reference_via_burnlisting() fail {
  let tx = Transaction {
    ..base_tx(),
    mint: assets.zero |> assets.add(artist_pid, ref_name(body()), -1),
  }
  artist.mint(ap(), BurnListing { body: body() }, artist_pid, tx)
}

/// Burn (222) and the (100) together with BurnUser.
test atk2_forge_burn_pair_via_burnuser() fail {
  let tx = Transaction {
    ..base_tx(),
    mint: assets.zero
      |> assets.add(artist_pid, user_name(body()), -1)
      |> assets.add(artist_pid, ref_name(body()), -1),
  }
  artist.mint(ap(), BurnUser, artist_pid, tx)
}

/// BurnUser used to MINT a (222) (positive quantity).
test atk2_forge_mint_222_via_burnuser() fail {
  let tx = Transaction {
    ..base_tx(),
    mint: assets.zero
      |> assets.add(artist_pid, user_name(body()), 1)
      |> assets.add(artist_pid, user_name(body_for(seed_x())), -1),
  }
  artist.mint(ap(), BurnUser, artist_pid, tx)
}

/// A second card (new artist id) that names the victim's REAL policy: the
/// CIP-27 mint of that policy checks the card carries the victim's id.
test atk2_forge_second_card_for_victim_policy() fail {
  let seed = oref(41, 0)
  let id = artist_id_of(seed)
  let card = CardDatum {
    artist_id: id,
    policy_id: artist_pid,
    wallet_key: thief_key,
    payout: thief_addr(),
    royalty102: False,
  }
  let tx = Transaction {
    ..base_tx(),
    inputs: [wallet_input(seed, thief_addr(), 10000000)],
    reference_inputs: [config_ref()],
    mint: assets.zero
      |> assets.add(cards_pid, id, 1)
      |> assets.add(artist_pid, "", 1),
    outputs: [
      output(
        script_address(cards_pid),
        ada(2) |> assets.add(cards_pid, id, 1),
        card,
      ),
    ],
    extra_signatories: [thief_key, hot],
  }
  // The artist policy (victim's) is the one that must agree to the "" mint.
  artist.mint(ap(), MintRoyalty27, artist_pid, tx)
}

/// Register a card for somebody else's wallet (victim did not sign).
test atk2_forge_card_for_foreign_wallet() fail {
  let seed = oref(42, 0)
  let id = artist_id_of(seed)
  let tx = Transaction {
    ..base_tx(),
    inputs: [wallet_input(seed, thief_addr(), 10000000)],
    reference_inputs: [config_ref()],
    mint: assets.zero
      |> assets.add(cards_pid, id, 1)
      |> assets.add(fake_pid, "", 1),
    outputs: [
      output(
        script_address(cards_pid),
        ada(2) |> assets.add(cards_pid, id, 1),
        CardDatum { ..card_datum(), artist_id: id, policy_id: fake_pid },
      ),
    ],
    extra_signatories: [thief_key, hot],
  }
  cards.mint(config_pid, seed, cards_pid, tx)
}

/// Card with an artist id that is not the hash of the spent seed.
test atk2_forge_card_id_not_from_seed() fail {
  let seed = oref(43, 0)
  let tx = Transaction {
    ..base_tx(),
    inputs: [wallet_input(seed, artist_addr(), 10000000)],
    reference_inputs: [config_ref()],
    mint: assets.zero
      |> assets.add(cards_pid, artist_id, 1)
      |> assets.add(fake_pid, "", 1),
    outputs: [
      output(
        script_address(cards_pid),
        ada(2) |> assets.add(cards_pid, artist_id, 1),
        card_datum(),
      ),
    ],
    extra_signatories: [artist_key, hot],
  }
  cards.mint(config_pid, seed, cards_pid, tx)
}

// BUG (open, Low): `cards.mint` only checks that SOME token with an empty
// name is minted under card.policy_id. Whoever holds the hot key (thief or
// insider) can register a card whose policy_id is an arbitrary policy of
// theirs (e.g. a native script) instead of the real `artist` validator.
fn rogue_seed() {
  oref(44, 0)
}

fn rogue_card() -> CardDatum {
  CardDatum {
    artist_id: artist_id_of(rogue_seed()),
    policy_id: fake_pid,
    wallet_key: thief_key,
    payout: thief_addr(),
    royalty102: False,
  }
}

test atk2_forge_rogue_card_with_fake_policy_accepted() {
  // BUG (open): accepted — card names a policy that is not the artist validator.
  let id = artist_id_of(rogue_seed())
  let tx = Transaction {
    ..base_tx(),
    inputs: [wallet_input(rogue_seed(), thief_addr(), 10000000)],
    reference_inputs: [config_ref()],
    mint: assets.zero
      |> assets.add(cards_pid, id, 1)
      |> assets.add(fake_pid, "", 1),
    outputs: [
      output(
        script_address(cards_pid),
        ada(2) |> assets.add(cards_pid, id, 1),
        rogue_card(),
      ),
    ],
    extra_signatories: [thief_key, hot],
  }
  cards.mint(config_pid, rogue_seed(), cards_pid, tx)
}

test atk2_forge_rogue_card_listing_sold_via_real_contract() {
  // BUG (open), follow-up: a listing minted freely by the fake policy is
  // bought through OUR listing contract like a genuine one; the fake policy
  // can later mint a second (222)/(100) with the same name (no 1/1 guarantee).
  let id = artist_id_of(rogue_seed())
  let b = body_for(oref(45, 0))
  let d = ListingDatum {
    ..listing_datum(),
    artist_id: id,
    policy_id: fake_pid,
    body: b,
    payout: thief_addr(),
  }
  let lin = input(
    listing_ref(),
    output(
      script_address(listing_hash),
      assets.from_lovelace(deposit) |> assets.add(fake_pid, listing_name(b), 1),
      d,
    ),
  )
  let rogue_ref = input(
    oref(902, 0),
    output(
      script_address(cards_pid),
      ada(2) |> assets.add(cards_pid, id, 1),
      rogue_card(),
    ),
  )
  let tx = Transaction {
    ..base_tx(),
    inputs: [lin, wallet_input(oref(2, 0), buyer_addr(), 30000000)],
    reference_inputs: [rogue_ref],
    mint: assets.zero
      |> assets.add(fake_pid, ref_name(b), 1)
      |> assets.add(fake_pid, user_name(b), 1)
      |> assets.add(fake_pid, listing_name(b), -1),
    outputs: [
      tagged_output(thief_addr(), 19700000 + deposit, listing_ref()),
      output(
        script_address(vault_hash),
        assets.from_lovelace(4500000) |> assets.add(fake_pid, ref_name(b), 1),
        vault_datum(ub0() + 7 * day),
      ),
      plain_output(buyer_addr(), user_value()),
    ],
  }
  listing.spend(lp(), d, Purchase, listing_ref(), tx)
}

// ===========================================================================
// 2. Buying for less / redirecting the payout
// ===========================================================================

/// Pays the guaranteed sum minus 1 lovelace.
test atk2_buy_underpay_by_one() fail {
  buy(
    purchase_with(
      [
        tagged_output(artist_addr(), 19700000 + deposit - 1, listing_ref()),
        good_vault_out(),
        plain_output(buyer_addr(), user_value()),
      ],
    ),
  )
}

/// Pays "in tokens": 1 lovelace short, plus a pile of other tokens.
test atk2_buy_pay_with_tokens() fail {
  let v = assets.from_lovelace(19700000 + deposit - 1)
    |> assets.add(junk_pid, "USD", 1000000000)
  buy(
    purchase_with(
      [
        output(
          artist_addr(),
          v,
          {
            let t: Data = listing_ref()
            t
          },
        ),
        good_vault_out(),
        plain_output(buyer_addr(), user_value()),
      ],
    ),
  )
}

/// Payment to the artist's payment key but with the thief's stake key.
test atk2_buy_payout_with_attacker_stake() fail {
  buy(
    purchase_with(
      [
        tagged_output(
          staked(artist_addr(), thief_key),
          19700000 + deposit,
          listing_ref(),
        ),
        good_vault_out(),
        plain_output(buyer_addr(), user_value()),
      ],
    ),
  )
}

/// The payout output carries the tag of ANOTHER listing (one output reused
/// for a second contract that also uses OutputReference tags).
test atk2_buy_payout_tagged_for_other_listing() fail {
  buy(
    purchase_with(
      [
        tagged_output(artist_addr(), 19700000 + deposit, oref(501, 0)),
        good_vault_out(),
        plain_output(buyer_addr(), user_value()),
      ],
    ),
  )
}

/// The tag as a datum HASH instead of an inline datum.
test atk2_buy_payout_tag_as_datum_hash() fail {
  buy(
    purchase_with(
      [
        Output {
          address: artist_addr(),
          value: assets.from_lovelace(19700000 + deposit),
          datum: DatumHash(
            #"0000000000000000000000000000000000000000000000000000000000000000",
          ),
          reference_script: None,
        },
        good_vault_out(),
        plain_output(buyer_addr(), user_value()),
      ],
    ),
  )
}

/// BY DESIGN: payout split into two tagged outputs is fine (sum counts).
test atk2_buy_split_tagged_payout_ok() {
  buy(
    purchase_with(
      [
        tagged_output(artist_addr(), 10000000, listing_ref()),
        tagged_output(artist_addr(), 9700000 + deposit, listing_ref()),
        good_vault_out(),
        plain_output(buyer_addr(), user_value()),
      ],
    ),
  )
}

/// BY DESIGN (Info): `price` is not enforced on-chain; a buyer using their
/// own tx builder pays exactly artist_min + listing deposit to the artist
/// (and the unused part of the 1 ADA fee cap stays with the buyer).
test atk2_buy_at_artist_min_not_price() {
  let d = listing_datum()
  buy(
    purchase_with(
      [
        tagged_output(artist_addr(), d.artist_min + deposit, listing_ref()),
        good_vault_out(),
        plain_output(buyer_addr(), user_value()),
      ],
    ),
  )
}

/// Paused listing.
test atk2_buy_paused() fail {
  let d = ListingDatum { ..listing_datum(), paused: True }
  let tx = Transaction { ..good_purchase(), inputs: [listing_input_with(d)] }
  listing.spend(lp(), d, Purchase, listing_ref(), tx)
}

/// Listing input carries the listing token of a FAKE policy, but the datum
/// claims the real artist policy.
test atk2_buy_fake_token_real_datum() fail {
  let lin = input(
    listing_ref(),
    output(
      script_address(listing_hash),
      assets.from_lovelace(deposit)
        |> assets.add(fake_pid, listing_name(body()), 1),
      listing_datum(),
    ),
  )
  buy(Transaction { ..good_purchase(), inputs: [lin] })
}

/// Extra token minted in the purchase under the same policy (a second (222)).
test atk2_buy_mints_extra_222() fail {
  let tx = Transaction {
    ..good_purchase(),
    mint: purchase_mint()
      |> assets.add(artist_pid, user_name(body_for(seed_x())), 1),
  }
  buy(tx)
}

/// Two (222) of the same name.
test atk2_buy_mints_two_222() fail {
  let tx = Transaction {
    ..good_purchase(),
    mint: purchase_mint() |> assets.add(artist_pid, user_name(body()), 1),
  }
  buy(tx)
}

/// (100) lands at the vault script but with the thief's stake credential.
test atk2_buy_vault_output_staked() fail {
  buy(
    purchase_with(
      [
        good_payout(),
        output(
          staked(script_address(vault_hash), thief_key),
          ref_value(),
          vault_datum(ub0() + 7 * day),
        ),
        plain_output(buyer_addr(), user_value()),
      ],
    ),
  )
}

/// (100) output with a datum hash instead of the inline CIP-68 datum.
test atk2_buy_vault_datum_hash() fail {
  buy(
    purchase_with(
      [
        good_payout(),
        Output {
          address: script_address(vault_hash),
          value: ref_value(),
          datum: DatumHash(
            #"0000000000000000000000000000000000000000000000000000000000000000",
          ),
          reference_script: None,
        },
        plain_output(buyer_addr(), user_value()),
      ],
    ),
  )
}

/// (100) output with a reference script attached.
test atk2_buy_vault_output_with_ref_script() fail {
  buy(
    purchase_with(
      [
        good_payout(),
        Output { ..good_vault_out(), reference_script: Some(fake_pid) },
        plain_output(buyer_addr(), user_value()),
      ],
    ),
  )
}

/// CIP-68 datum with an extra (4th) field: does the strict decode reject it?
test atk2_buy_vault_datum_extra_field() fail {
  let vd = vault_datum(ub0() + 7 * day)
  let x: Data = vd.extra
  let bad = builtin.constr_data(
    0,
    [vd.metadata, builtin.i_data(1), x, builtin.b_data("junk")],
  )
  buy(
    purchase_with(
      [
        good_payout(),
        Output { ..good_vault_out(), datum: InlineDatum(bad) },
        plain_output(buyer_addr(), user_value()),
      ],
    ),
  )
}

/// Control for the test above: the same hand-built datum with 3 fields passes.
test atk2_control_vault_datum_built_by_hand() {
  let vd = vault_datum(ub0() + 7 * day)
  let x: Data = vd.extra
  let ok = builtin.constr_data(0, [vd.metadata, builtin.i_data(1), x])
  buy(
    purchase_with(
      [
        good_payout(),
        Output { ..good_vault_out(), datum: InlineDatum(ok) },
        plain_output(buyer_addr(), user_value()),
      ],
    ),
  )
}

/// Open lower bound (−∞) with a near upper bound.
test atk2_buy_open_lower_bound() fail {
  buy(Transaction { ..good_purchase(), validity_range: interval.before(ub0()) })
}

/// BY DESIGN (Info): the buyer may set the freeze to 1 ms after the tx
/// upper bound — the edit window is then empty.
test atk2_buy_freeze_immediately_accepted() {
  buy(
    purchase_with(
      [
        good_payout(),
        output(script_address(vault_hash), ref_value(), vault_datum(ub0() + 1)),
        plain_output(buyer_addr(), user_value()),
      ],
    ),
  )
}

/// Second listing of the same script in the tx (one payment, two sales).
test atk2_buy_two_listings_one_payment() fail {
  let other = input(
    oref(502, 0),
    output(
      script_address(listing_hash),
      assets.from_lovelace(deposit)
        |> assets.add(artist_pid, listing_name(body_for(seed_x())), 1),
      ListingDatum { ..listing_datum(), body: body_for(seed_x()) },
    ),
  )
  let tx = good_purchase()
  buy(Transaction { ..tx, inputs: [other, ..tx.inputs] })
}

/// A junk UTxO sitting at the listing address (no token) is also spent —
/// still "two script inputs", so the real listing refuses.
test atk2_buy_with_junk_listing_input() fail {
  let junk = input(
    oref(503, 0),
    output(script_address(listing_hash), ada(5), listing_datum()),
  )
  let tx = good_purchase()
  buy(Transaction { ..tx, inputs: [junk, ..tx.inputs] })
}

/// Junk UTxO at the listing address, spent on its own (dust datum): stays
/// locked — only the junk sender loses funds.
test atk2_listing_junk_utxo_unspendable() fail {
  let junk_ref = oref(503, 0)
  let junk = input(
    junk_ref,
    output(script_address(listing_hash), ada(5), listing_datum()),
  )
  let tx = Transaction {
    ..base_tx(),
    inputs: [junk],
    reference_inputs: [card_ref(), config_ref()],
    mint: assets.zero |> assets.add(artist_pid, listing_name(body()), -1),
    outputs: [tagged_output(artist_addr(), 6000000, junk_ref)],
    extra_signatories: [artist_key],
  }
  listing.spend(lp(), listing_datum(), Cancel, junk_ref, tx)
}

// ===========================================================================
// 2b. Listing changes / cancel
// ===========================================================================

test atk2_change_pause_to_staked_listing_address() fail {
  let d = listing_datum()
  let new = ListingDatum { ..d, paused: True }
  lspend(
    d,
    Pause { paused: True },
    change_tx(
      new,
      staked(script_address(listing_hash), thief_key),
      [artist_key],
    ),
  )
}

test atk2_change_reprice_negative_price() fail {
  let d = listing_datum()
  let new = ListingDatum { ..d, price: -1, artist_min: -5 }
  lspend(
    d,
    Reprice { price: -1, artist_min: -5 },
    change_tx(new, script_address(listing_hash), [artist_key]),
  )
}

test atk2_change_reprice_floor_above_price() fail {
  let d = listing_datum()
  let new = ListingDatum { ..d, price: 10, artist_min: 11 }
  lspend(
    d,
    Reprice { price: 10, artist_min: 11 },
    change_tx(new, script_address(listing_hash), [artist_key]),
  )
}

/// The old wallet signs after the artist moved the card to a new wallet.
test atk2_change_old_wallet_after_wallet_change() fail {
  let d = listing_datum()
  let new = ListingDatum { ..d, payout: thief_addr() }
  let moved = input(
    oref(901, 0),
    output(
      script_address(cards_pid),
      card_value(),
      CardDatum { ..card_datum(), wallet_key: artist_key2 },
    ),
  )
  let tx = Transaction {
    ..change_tx(new, script_address(listing_hash), [artist_key]),
    reference_inputs: [moved, config_ref()],
  }
  lspend(d, Repoint { payout: thief_addr() }, tx)
}

/// Remeta by artist+gallery keeps the listing paused but tries to slip a
/// payout change in at the same time.
test atk2_change_remeta_sneaks_payout() fail {
  let d = ListingDatum { ..listing_datum(), paused: True }
  let h = metadata_hash(edited().metadata)
  let new = ListingDatum {
    ..d,
    metadata_hash: h,
    artist_min: 1,
    payout: gallery_addr(),
  }
  let tx = Transaction {
    ..change_tx(new, script_address(listing_hash), [artist_key, hot]),
    inputs: [listing_input_with(d)],
  }
  lspend(d, Remeta { metadata_hash: h, artist_min: 1 }, tx)
}

/// Cancel by the gallery with the deposit short by one lovelace.
test atk2_cancel_deposit_short() fail {
  lspend(
    listing_datum(),
    Cancel,
    cancel_tx(
      listing_value(),
      [tagged_output(artist_addr(), deposit - 1, listing_ref())],
      [hot],
    ),
  )
}

/// Cancel signed by the thief with a fake config naming the thief as hot key.
test atk2_cancel_with_fake_config() fail {
  let fake_cfg = input(
    oref(999, 0),
    output(
      script_address(config_pid),
      ada(2) |> assets.add(fake_pid, config_token, 1),
      ConfigDatum { ..config_datum(), hot_key: thief_key },
    ),
  )
  let tx = Transaction {
    ..cancel_tx(
      listing_value(),
      [tagged_output(artist_addr(), deposit, listing_ref())],
      [thief_key],
    ),
    reference_inputs: [fake_cfg],
  }
  lspend(listing_datum(), Cancel, tx)
}

// BUG (fixed, Low): the listing UTxO may hold assets other than ADA and the
// listing token (put there by the artist at listing time or by a later
// Pause/Reprice). Only lovelace is protected: on a gallery Cancel the
// gallery (or, on Purchase, the buyer) takes them. Fix: listing outputs hold
// exactly lovelace + the listing token, no reference script.
fn listing_with_extra() {
  listing_value() |> assets.add(junk_pid, "ArtistsOtherNFT", 1)
}

test atk2_list_output_with_extra_assets() fail {
  // BUG (fixed): accepted before the fix — the artist's own listing output
  // could carry other assets that the contract does not protect.
  let n = listing_name(body_for(seed_x()))
  let tx = Transaction {
    ..base_tx(),
    inputs: [wallet_input(seed_x(), artist_addr(), 10000000)],
    reference_inputs: [config_ref(), card_ref()],
    mint: assets.zero |> assets.add(artist_pid, n, 1),
    outputs: [
      output(
        script_address(listing_hash),
        assets.from_lovelace(deposit)
          |> assets.add(artist_pid, n, 1)
          |> assets.add(junk_pid, "ArtistsOtherNFT", 1),
        ListingDatum { ..listing_datum(), body: body_for(seed_x()) },
      ),
    ],
    extra_signatories: [artist_key, hot],
  }
  artist.mint(ap(), MintListings { seeds: [seed_x()] }, artist_pid, tx)
}

test atk2_change_pause_adds_extra_assets() fail {
  // BUG (fixed): accepted before the fix (same issue via `continues`).
  let d = listing_datum()
  let new = ListingDatum { ..d, paused: True }
  let tx = Transaction {
    ..change_tx(new, script_address(listing_hash), [artist_key]),
    outputs: [output(script_address(listing_hash), listing_with_extra(), new)],
  }
  lspend(d, Pause { paused: True }, tx)
}

test atk2_cancel_gallery_takes_extra_assets() {
  // BUG (residual for listings created before the fix): if a listing UTxO
  // already holds extra assets, a gallery Cancel can take them. Still
  // accepted (the fix prevents such UTxOs from being created).
  lspend(
    listing_datum(),
    Cancel,
    cancel_tx(
      listing_with_extra(),
      [
        tagged_output(artist_addr(), deposit, listing_ref()),
        plain_output(
          gallery_addr(),
          ada(1) |> assets.add(junk_pid, "ArtistsOtherNFT", 1),
        ),
      ],
      [hot],
    ),
  )
}

// ===========================================================================
// 3. Stuck deposits / griefing
// ===========================================================================

/// A card can never leave the cards address or be burned: its ~1.9 ADA is
/// locked for good (BY DESIGN). Moving it to a staked cards address fails.
test atk2_stuck_card_to_staked_address() fail {
  let tx = Transaction {
    ..base_tx(),
    inputs: [
      input(
        oref(901, 0),
        output(script_address(cards_pid), card_value(), card_datum()),
      ),
    ],
    outputs: [
      output(
        staked(script_address(cards_pid), thief_key),
        card_value(),
        card_datum(),
      ),
    ],
    extra_signatories: [artist_key],
  }
  cards.spend(config_pid, card_datum(), ChangePayout, oref(901, 0), tx)
}

/// I4 (fixed in v0.3): ChangePayout with a structurally broken address
/// (3-byte key hash) is refused — such a payout could never be paid by the
/// ledger, so listings pointing there would be stuck.
test atk2_cards_malformed_payout_rejected() fail {
  let bad = address.from_verification_key(#"010203")
  let tx = Transaction {
    ..base_tx(),
    inputs: [
      input(
        oref(901, 0),
        output(script_address(cards_pid), card_value(), card_datum()),
      ),
    ],
    outputs: [
      output(
        script_address(cards_pid),
        card_value(),
        CardDatum { ..card_datum(), payout: bad },
      ),
    ],
    extra_signatories: [artist_key],
  }
  cards.spend(config_pid, card_datum(), ChangePayout, oref(901, 0), tx)
}

/// Junk UTxO at the cards address with a forged datum (victim id, thief
/// wallet) spent together with the real card: refused (one card per tx).
test atk2_cards_junk_spent_with_real_card() fail {
  let forged = CardDatum { ..card_datum(), wallet_key: thief_key }
  let junk = input(
    oref(950, 0),
    output(script_address(cards_pid), ada(2), forged),
  )
  let real = input(
    oref(901, 0),
    output(script_address(cards_pid), card_value(), card_datum()),
  )
  let tx = Transaction {
    ..base_tx(),
    inputs: [junk, real],
    outputs: [
      output(
        script_address(cards_pid),
        card_value(),
        CardDatum { ..forged, payout: thief_addr() },
      ),
    ],
    extra_signatories: [thief_key],
  }
  // the JUNK input's own validation (thief's datum) — the only path for the thief
  cards.spend(config_pid, forged, ChangePayout, oref(950, 0), tx)
}

/// Card change that also lowers the card deposit.
test atk2_cards_change_drains_deposit() fail {
  let tx = Transaction {
    ..base_tx(),
    inputs: [
      input(
        oref(901, 0),
        output(script_address(cards_pid), card_value(), card_datum()),
      ),
    ],
    outputs: [
      output(
        script_address(cards_pid),
        assets.from_lovelace(1) |> assets.add(cards_pid, artist_id, 1),
        CardDatum { ..card_datum(), payout: thief_addr() },
      ),
    ],
    extra_signatories: [artist_key],
  }
  cards.spend(config_pid, card_datum(), ChangePayout, oref(901, 0), tx)
}

/// The CIP-102 (500) token is locked at the vault address: nobody can spend
/// it (BY DESIGN — the deposit stays forever).
test atk2_stuck_royalty500_unspendable() fail {
  let r = bytearray.concat(label_500, royalty102_name)
  let rin = input(
    oref(610, 0),
    output(
      script_address(vault_hash),
      ada(2) |> assets.add(artist_pid, r, 1),
      vault_datum(now + 30 * day),
    ),
  )
  let tx = Transaction {
    ..base_tx(),
    inputs: [rin, holder_in()],
    reference_inputs: [config_ref()],
    outputs: [
      output(
        script_address(vault_hash),
        ada(2) |> assets.add(artist_pid, r, 1),
        vault_datum(now + 30 * day),
      ),
    ],
    extra_signatories: [hot, buyer_key],
  }
  vault.spend(config_pid, vault_datum(now + 30 * day), oref(610, 0), tx)
}

// ===========================================================================
// 4. Metadata after the freeze / without consent
// ===========================================================================

test atk2_vault_upper_bound_equals_freeze() fail {
  vspend(
    vtx([output(script_address(vault_hash), ref_value(), edited())], vfreeze()),
  )
}

test atk2_vault_last_ms_before_freeze_ok() {
  vspend(
    vtx(
      [output(script_address(vault_hash), ref_value(), edited())],
      vfreeze() - 1,
    ),
  )
}

/// (222) only as a REFERENCE input (holder never signed / spent it).
test atk2_vault_222_as_reference_input() fail {
  let tx = Transaction {
    ..good_vtx(),
    inputs: [vault_in()],
    reference_inputs: [config_ref(), holder_in()],
    extra_signatories: [hot],
  }
  vspend(tx)
}

/// The (222) of ANOTHER work of the same artist as "consent".
test atk2_vault_consent_with_other_222() fail {
  let other = input(
    oref(21, 0),
    plain_output(
      buyer_addr(),
      ada(2) |> assets.add(artist_pid, user_name(body_for(seed_x())), 1),
    ),
  )
  vspend(Transaction { ..good_vtx(), inputs: [vault_in(), other] })
}

/// Same-name (222) of a FAKE policy as consent.
test atk2_vault_consent_with_fake_policy_222() fail {
  let other = input(
    oref(21, 0),
    plain_output(
      buyer_addr(),
      ada(2) |> assets.add(fake_pid, user_name(body()), 1),
    ),
  )
  vspend(Transaction { ..good_vtx(), inputs: [vault_in(), other] })
}

/// (100) moved to the vault script under the thief's stake key.
test atk2_vault_move_to_staked_vault() fail {
  vspend(
    vtx(
      [
        output(
          staked(script_address(vault_hash), thief_key),
          ref_value(),
          edited(),
        ),
      ],
      now + day,
    ),
  )
}

test atk2_vault_change_version() fail {
  vspend(
    vtx(
      [
        output(
          script_address(vault_hash),
          ref_value(),
          Cip68Datum { ..edited(), version: 2 },
        ),
      ],
      now + day,
    ),
  )
}

test atk2_vault_change_schema() fail {
  vspend(
    vtx(
      [
        output(
          script_address(vault_hash),
          ref_value(),
          Cip68Datum {
            ..edited(),
            extra: VaultExtra { freeze_after: vfreeze(), schema: "evil/1" },
          },
        ),
      ],
      now + day,
    ),
  )
}

test atk2_vault_reduce_deposit() fail {
  vspend(
    vtx(
      [
        output(
          script_address(vault_hash),
          assets.from_lovelace(1) |> assets.add(artist_pid, ref_name(body()), 1),
          edited(),
        ),
      ],
      now + day,
    ),
  )
}

/// Edit + burn the holder's (222) in the same tx (the pair would break).
test atk2_vault_edit_and_burn_222() fail {
  vspend(
    Transaction {
      ..good_vtx(),
      mint: assets.zero |> assets.add(artist_pid, user_name(body()), -1),
    },
  )
}

/// Two (100) of the vault in one tx (one consent for two works).
test atk2_vault_two_inputs() fail {
  let other = input(
    oref(601, 0),
    output(
      script_address(vault_hash),
      assets.from_lovelace(4500000)
        |> assets.add(artist_pid, ref_name(body_for(seed_x())), 1),
      vault_datum(vfreeze()),
    ),
  )
  let tx = good_vtx()
  vspend(Transaction { ..tx, inputs: [other, ..tx.inputs] })
}

// BUG (fixed, Low): the vault edit output value is not restricted (Purchase
// was fixed in round 1 — L3 — but the edit path was not). A gallery-built
// edit that the holder signs can (a) add any extra token to the (100) UTxO,
// which makes it unspendable for good (the window is lost), or (b) swallow
// the holder's own (222) into the vault, locking the NFT forever.
test atk2_vault_edit_adds_junk_token() fail {
  // BUG (fixed): accepted before the fix.
  vspend(
    vtx(
      [
        output(
          script_address(vault_hash),
          ref_value() |> assets.add(junk_pid, "x", 1),
          edited(),
        ),
      ],
      now + day,
    ),
  )
}

test atk2_vault_edit_swallows_holder_222() fail {
  // BUG (fixed): accepted before the fix — the (222) ends up inside the
  // vault UTxO; that UTxO can then never be spent (2 assets), so the NFT is
  // lost to the holder for ever.
  vspend(
    vtx(
      [
        output(
          script_address(vault_hash),
          ref_value() |> assets.add(artist_pid, user_name(body()), 1),
          edited(),
        ),
      ],
      now + day,
    ),
  )
}

test atk2_vault_edit_adds_reference_script() fail {
  // BUG (fixed, Info): accepted before the fix.
  vspend(
    vtx(
      [
        Output {
          ..output(script_address(vault_hash), ref_value(), edited()),
          reference_script: Some(fake_pid),
        },
      ],
      now + day,
    ),
  )
}

test atk2_vault_swallowed_222_is_lost_forever() fail {
  // follow-up: once (100)+(222) sit in one vault UTxO, nothing can spend it.
  let both = ref_value() |> assets.add(artist_pid, user_name(body()), 1)
  let tx = Transaction {
    ..base_tx(),
    validity_range: interval.between(now, now + day),
    inputs: [
      input(
        vault_ref(),
        output(script_address(vault_hash), both, vault_datum(vfreeze())),
      ),
    ],
    reference_inputs: [config_ref()],
    outputs: [
      output(script_address(vault_hash), ref_value(), edited()),
      plain_output(buyer_addr(), user_value()),
    ],
    extra_signatories: [hot, buyer_key],
  }
  vspend(tx)
}

/// Info: the contract does not require the holder's (222) to come back to
/// the holder — it may leave to any address (here: the gallery). Only the
/// holder's own wallet signature protects it. Accepted.
test atk2_vault_edit_222_leaves_to_gallery_accepted() {
  vspend(
    vtx(
      [
        output(script_address(vault_hash), ref_value(), edited()),
        plain_output(gallery_addr(), user_value()),
      ],
      now + day,
    ),
  )
}

// ===========================================================================
// 5. Config / keys
// ===========================================================================

test atk2_config_hot_key_rotates_itself() fail {
  config.spend(
    config_datum(),
    oref(900, 0),
    cfg_tx(
      [cfg_in()],
      script_address(config_pid),
      ConfigDatum { ..config_datum(), hot_key: thief_key },
      [hot],
    ),
  )
}

test atk2_config_threshold_zero() fail {
  config.spend(
    config_datum(),
    oref(900, 0),
    cfg_tx(
      [cfg_in()],
      script_address(config_pid),
      ConfigDatum { ..config_datum(), cold_threshold: 0 },
      [cold1, cold2],
    ),
  )
}

test atk2_config_threshold_above_keys() fail {
  config.spend(
    config_datum(),
    oref(900, 0),
    cfg_tx(
      [cfg_in()],
      script_address(config_pid),
      ConfigDatum { ..config_datum(), cold_threshold: 4 },
      [cold1, cold2],
    ),
  )
}

test atk2_config_short_hot_key() fail {
  config.spend(
    config_datum(),
    oref(900, 0),
    cfg_tx(
      [cfg_in()],
      script_address(config_pid),
      ConfigDatum { ..config_datum(), hot_key: #"00" },
      [cold1, cold2],
    ),
  )
}

test atk2_config_move_to_staked_address() fail {
  config.spend(
    config_datum(),
    oref(900, 0),
    cfg_tx(
      [cfg_in()],
      staked(script_address(config_pid), thief_key),
      new_hot_cfg(),
      [cold1, cold2],
    ),
  )
}

test atk2_config_burn_token() fail {
  let tx = Transaction {
    ..base_tx(),
    inputs: [cfg_in()],
    mint: assets.zero |> assets.add(config_pid, config_token, -1),
    outputs: [],
    extra_signatories: [cold1, cold2],
  }
  config.spend(config_datum(), oref(900, 0), tx)
}

/// Thief sends a junk UTxO to the config address whose datum names the thief
/// as the only cold key, then spends it together with the real config. The
/// junk input's own check would pass, but the REAL config input is validated
/// with the real datum and needs 2 of 3 cold keys.
test atk2_config_junk_datum_with_real_config() fail {
  let junk_datum = ConfigDatum {
    hot_key: thief_key,
    cold_keys: [thief_key],
    cold_threshold: 1,
  }
  let junk = input(
    oref(980, 0),
    output(script_address(config_pid), ada(2), junk_datum),
  )
  let tx = cfg_tx(
    [junk, cfg_in()],
    script_address(config_pid),
    ConfigDatum { ..config_datum(), hot_key: thief_key },
    [thief_key],
  )
  // the real config input's validation
  config.spend(config_datum(), oref(900, 0), tx)
}

/// Mint a second config token later (seed long gone).
test atk2_config_second_token() fail {
  let tx = Transaction {
    ..base_tx(),
    inputs: [wallet_input(oref(70, 0), thief_addr(), 5000000)],
    mint: assets.zero |> assets.add(config_pid, config_token, 1),
    outputs: [
      output(script_address(config_pid), config_value(), config_datum()),
    ],
  }
  config.mint(oref(71, 0), config_pid, tx)
}

/// I5 (fixed in v0.3): 2 cold keys cannot lower the threshold to 1.
test atk2_config_threshold_1_rejected() fail {
  config.spend(
    config_datum(),
    oref(900, 0),
    cfg_tx(
      [cfg_in()],
      script_address(config_pid),
      ConfigDatum {
        hot_key: hot,
        cold_keys: [cold1, cold2, cold3],
        cold_threshold: 1,
      },
      [cold1, cold2],
    ),
  )
}

/// I5 (fixed in v0.3): the hot key cannot be one of the cold keys.
test atk2_config_hot_is_cold_rejected() fail {
  config.spend(
    config_datum(),
    oref(900, 0),
    cfg_tx(
      [cfg_in()],
      script_address(config_pid),
      ConfigDatum {
        hot_key: cold1,
        cold_keys: [cold1, cold2, cold3],
        cold_threshold: 2,
      },
      [cold1, cold2],
    ),
  )
}

/// Control: raising the threshold to 3 with a valid hot key is fine.
test atk2_config_threshold_3_hot_new_accepted() {
  config.spend(
    config_datum(),
    oref(900, 0),
    cfg_tx(
      [cfg_in()],
      script_address(config_pid),
      ConfigDatum {
        hot_key: hot,
        cold_keys: [cold1, cold2, cold3],
        cold_threshold: 3,
      },
      [cold1, cold2],
    ),
  )
}

// ===========================================================================
// 6. Property-style checks (deterministic loops; no fuzz lib in build/)
// ===========================================================================

/// Purchase is accepted IFF tagged payout >= artist_min + deposit, for many
/// floors and payouts around the boundary.
test atk2_prop_payout_boundary() {
  let floors = [1, 2, 999, 1000000, 19700000, 25000000]
  list.all(
    floors,
    fn(fl) {
      let d = ListingDatum { ..listing_datum(), artist_min: fl }
      list.all(
        [-3, -2, -1, 0, 1, 2, 3, 1000],
        fn(delta) {
          let paid = fl + deposit + delta
          let tx = Transaction {
            ..purchase_with(
              [
                tagged_output(artist_addr(), paid, listing_ref()),
                good_vault_out(),
                plain_output(buyer_addr(), user_value()),
              ],
            ),
            inputs: [
              listing_input_with(d),
              wallet_input(oref(2, 0), buyer_addr(), 30000000),
            ],
          }
          let ok = listing.spend(lp(), d, Purchase, listing_ref(), tx)
          ok == ( delta >= 0 )
        },
      )
    },
  )
}

/// Purchase is accepted IFF ub < freeze_after <= ub + 14 days.
test atk2_prop_freeze_window_boundary() {
  let ub = ub0()
  let cases = [
    ub - day,
    ub - 1,
    ub,
    ub + 1,
    ub + 7 * day,
    ub + max_freeze_window - 1,
    ub + max_freeze_window,
    ub + max_freeze_window + 1,
    ub + 30 * day,
  ]
  list.all(
    cases,
    fn(f) {
      let tx = purchase_with(
        [
          good_payout(),
          output(script_address(vault_hash), ref_value(), vault_datum(f)),
          plain_output(buyer_addr(), user_value()),
        ],
      )
      buy(tx) == ( f > ub && f <= ub + max_freeze_window )
    },
  )
}

/// Vault edit is accepted IFF the tx upper bound is strictly before the freeze.
test atk2_prop_vault_time_boundary() {
  let cases = [
    now,
    now + day,
    vfreeze() - 2,
    vfreeze() - 1,
    vfreeze(),
    vfreeze() + 1,
  ]
  list.all(
    cases,
    fn(at) {
      let ok = vspend(
        vtx([output(script_address(vault_hash), ref_value(), edited())], at),
      )
      ok == ( at < vfreeze() )
    },
  )
}

/// Over 60 seeds: a body made from seed i is valid only for seed i (no
/// cross-seed collisions in the 128-bit suffix; slug never matters).
test atk2_prop_seed_suffix_one_to_one() {
  let seeds = list.concat(
    list.map(list.range(0, 29), fn(i) { oref(1000 + i, 0) }),
    list.map(list.range(0, 29), fn(i) { oref(1000, i + 1) }),
  )
  list.all(
    seeds,
    fn(s) {
      let b = bytearray.concat("Slug_", seed_suffix(s))
      list.all(seeds, fn(t) { valid_body(b, t) == ( s == t ) })
    },
  )
}

/// Reprice is accepted IFF 0 < artist_min <= price.
test atk2_prop_reprice_bounds() {
  let d = listing_datum()
  let pairs = [
    (1, 1),
    (10, 1),
    (10, 10),
    (10, 11),
    (0, 0),
    (-1, -1),
    (10, 0),
    (10, -1),
    (1, 2),
  ]
  list.all(
    pairs,
    fn(pm) {
      let (p, m) = pm
      let new = ListingDatum { ..d, price: p, artist_min: m }
      let ok = lspend(
        d,
        Reprice { price: p, artist_min: m },
        change_tx(new, script_address(listing_hash), [artist_key]),
      )
      ok == ( m > 0 && m <= p )
    },
  )
}

// keep imports referenced
test atk2_unused_refs() {
  ChangeWallet != ChangePayout && cold2 != cold3 && day > 0
}
