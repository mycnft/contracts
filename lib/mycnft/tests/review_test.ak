//// Independent security review (15.11.2026) — regression tests.
//// Each exploit_* was ACCEPTED by v0.1 of the contracts; after the fixes it
//// must be REJECTED (hence `fail`). review_purchase_control shows the same
//// purchase passes when nothing is wrong, so the rejections are not noise.

use aiken/interval
use aiken/primitive/bytearray
use cardano/address
use cardano/assets
use cardano/transaction.{OutputReference, Transaction}
use mycnft/logic/artist.{ArtistParams}
use mycnft/logic/cards
use mycnft/logic/listing.{ListingParams}
use mycnft/logic/vault
use mycnft/tests/fixtures.{
  artist_addr, artist_id, artist_key, artist_pid, base_tx, buyer_addr,
  card_datum, card_value, cards_pid, config_pid, config_ref, day, gallery_addr,
  hot, input, listing_datum, listing_hash, listing_input_with, listing_ref,
  listing_value, now, oref, output, plain_output, ref_value, sample_metadata,
  thief_addr, thief_key, user_value, vault_datum, vault_hash, wallet_input,
}
use mycnft/types.{
  Cancel, CardDatum, Cip68Datum, ConfigDatum, EnableRoyalty102, ListingDatum,
  MintListings, Purchase, Repoint, VaultExtra,
}
use mycnft/utils.{
  config_token, listing_name, metadata_hash, ref_name, script_address,
  seed_suffix, user_name,
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

fn real_params() -> ArtistParams {
  ArtistParams { artist_id, config_pid, cards_pid, listing_hash, vault_hash }
}

fn lparams() -> ListingParams {
  ListingParams { config_pid, cards_pid, vault_hash }
}

fn seed_a() -> OutputReference {
  oref(10, 0)
}

fn listing_out(policy: ByteArray, d: ListingDatum) {
  output(
    script_address(listing_hash),
    assets.from_lovelace(1800000)
      |> assets.add(policy, listing_name(d.body), 1),
    d,
  )
}

const deposit = 1800000

// ---------------------------------------------------------------------------
// M1. Listing terms (payout / artist_min) are not tied to the artist card at
//     mint: a gallery-built listing tx that the artist signs can route the
//     payout (and later the cancelled deposit) to the gallery.
// ---------------------------------------------------------------------------

fn gallery_payout_datum() -> ListingDatum {
  ListingDatum {
    ..listing_datum(),
    body: bytearray.concat("NightGarden_", seed_suffix(seed_a())),
    payout: gallery_addr(),
    artist_min: 0,
  }
}

test exploit_mint_listing_with_gallery_payout() fail {
  let d = gallery_payout_datum()
  let tx =
    Transaction {
      ..base_tx(),
      inputs: [wallet_input(seed_a(), artist_addr(), 10000000)],
      reference_inputs: [config_ref(), fixtures.card_ref()],
      mint: assets.zero |> assets.add(artist_pid, listing_name(d.body), 1),
      outputs: [listing_out(artist_pid, d)],
      extra_signatories: [artist_key, hot],
    }
  artist.mint(real_params(), MintListings { seeds: [seed_a()] }, artist_pid, tx)
}

test exploit_gallery_cancel_takes_deposit() fail {
  // follow-up: gallery alone cancels; the "artist payout" is the gallery.
  let d = gallery_payout_datum()
  let lin =
    input(
      listing_ref(),
      output(
        script_address(listing_hash),
        assets.from_lovelace(deposit)
          |> assets.add(artist_pid, listing_name(d.body), 1),
        d,
      ),
    )
  let tx =
    Transaction {
      ..base_tx(),
      inputs: [lin],
      reference_inputs: [config_ref()],
      mint: assets.zero |> assets.add(artist_pid, listing_name(d.body), -1),
      outputs: [plain_output(gallery_addr(), assets.from_lovelace(deposit))],
      extra_signatories: [hot],
    }
  listing.spend(lparams(), d, Cancel, listing_ref(), tx)
}

// ---------------------------------------------------------------------------
// L1. One seed → many listing tokens (seed list may repeat; slug is free).
// ---------------------------------------------------------------------------

test exploit_one_seed_many_listings() fail {
  let sfx = seed_suffix(seed_a())
  let b1 = bytearray.concat("A_", sfx)
  let b2 = bytearray.concat("B_", sfx)
  let b3 = bytearray.concat("C_", sfx)
  let mk = fn(b) { ListingDatum { ..listing_datum(), body: b } }
  let tx =
    Transaction {
      ..base_tx(),
      inputs: [wallet_input(seed_a(), artist_addr(), 10000000)],
      reference_inputs: [config_ref(), fixtures.card_ref()],
      mint: assets.zero
        |> assets.add(artist_pid, listing_name(b1), 1)
        |> assets.add(artist_pid, listing_name(b2), 1)
        |> assets.add(artist_pid, listing_name(b3), 1),
      outputs: [
        listing_out(artist_pid, mk(b1)),
        listing_out(artist_pid, mk(b2)),
        listing_out(artist_pid, mk(b3)),
      ],
      extra_signatories: [artist_key, hot],
    }
  artist.mint(
    real_params(),
    MintListings { seeds: [seed_a(), seed_a(), seed_a()] },
    artist_pid,
    tx,
  )
}

// ---------------------------------------------------------------------------
// L2. Parallel artist-policy instance for the victim's artist_id with
//     attacker-chosen config/cards parameters: mints "listings" into the real
//     listing address claiming the victim's artist_id; anyone can "buy" them
//     and the resulting (100) sits in the real vault. Nothing on-chain binds
//     ListingDatum.policy_id to artist_id.
// ---------------------------------------------------------------------------

const fake_config_pid =
  #"f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0"

const fake_cards_pid =
  #"f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1"

const fake_pid = #"f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2"

fn fake_params() -> ArtistParams {
  ArtistParams {
    artist_id,
    config_pid: fake_config_pid,
    cards_pid: fake_cards_pid,
    listing_hash,
    vault_hash,
  }
}

fn fake_listing_datum() -> ListingDatum {
  ListingDatum {
    ..listing_datum(),
    policy_id: fake_pid,
    body: bytearray.concat("NightGarden_", seed_suffix(seed_a())),
    payout: thief_addr(),
  }
}

test exploit_fake_instance_lists_as_victim_artist() fail {
  let fake_cfg =
    input(
      oref(77, 0),
      output(
        address.from_verification_key(thief_key),
        assets.from_lovelace(2000000)
          |> assets.add(fake_config_pid, config_token, 1),
        ConfigDatum { hot_key: thief_key, cold_keys: [thief_key], cold_threshold: 1 },
      ),
    )
  let fake_card =
    input(
      oref(78, 0),
      output(
        address.from_verification_key(thief_key),
        assets.from_lovelace(2000000) |> assets.add(fake_cards_pid, artist_id, 1),
        CardDatum { ..card_datum(), wallet_key: thief_key },
      ),
    )
  let d = fake_listing_datum()
  let tx =
    Transaction {
      ..base_tx(),
      inputs: [wallet_input(seed_a(), thief_addr(), 10000000)],
      reference_inputs: [fake_cfg, fake_card],
      mint: assets.zero |> assets.add(fake_pid, listing_name(d.body), 1),
      outputs: [listing_out(fake_pid, d)],
      extra_signatories: [thief_key],
    }
  artist.mint(fake_params(), MintListings { seeds: [seed_a()] }, fake_pid, tx)
}

test exploit_fake_listing_purchasable_at_real_listing_address() fail {
  let d = fake_listing_datum()
  let lin =
    input(
      listing_ref(),
      output(
        script_address(listing_hash),
        assets.from_lovelace(deposit)
          |> assets.add(fake_pid, listing_name(d.body), 1),
        d,
      ),
    )
  let tx =
    Transaction {
      ..base_tx(),
      inputs: [lin, wallet_input(oref(2, 0), buyer_addr(), 30000000)],
      mint: assets.zero
        |> assets.add(fake_pid, ref_name(d.body), 1)
        |> assets.add(fake_pid, user_name(d.body), 1)
        |> assets.add(fake_pid, listing_name(d.body), -1),
      outputs: [
        plain_output(thief_addr(), assets.from_lovelace(d.artist_min + deposit)),
        output(
          script_address(vault_hash),
          assets.from_lovelace(4500000) |> assets.add(fake_pid, ref_name(d.body), 1),
          vault_datum(now + 600000 + 7 * day),
        ),
        plain_output(
          buyer_addr(),
          assets.from_lovelace(1500000) |> assets.add(fake_pid, user_name(d.body), 1),
        ),
      ],
    }
  listing.spend(lparams(), d, Purchase, listing_ref(), tx)
}

test exploit_real_artist_can_repoint_fake_listing() fail {
  // side effect: listing auth uses (real cards_pid, datum.artist_id), not the
  // policy that minted the token — the victim controls the forger's listing.
  let d = fake_listing_datum()
  let lin =
    input(
      listing_ref(),
      output(
        script_address(listing_hash),
        assets.from_lovelace(deposit)
          |> assets.add(fake_pid, listing_name(d.body), 1),
        d,
      ),
    )
  let nd = ListingDatum { ..d, payout: artist_addr() }
  let tx =
    Transaction {
      ..base_tx(),
      inputs: [lin],
      reference_inputs: [fixtures.card_ref()],
      outputs: [listing_out(fake_pid, nd)],
      extra_signatories: [artist_key],
    }
  listing.spend(
    lparams(),
    d,
    Repoint { payout: artist_addr() },
    listing_ref(),
    tx,
  )
}

// ---------------------------------------------------------------------------
// L3. Purchase accepts a vault output with extra assets / arbitrary version;
//     the extra asset makes the (100) UTxO unspendable → the metadata window
//     is lost for good (liveness), CIP-68 version is not enforced.
// ---------------------------------------------------------------------------

const junk_pid = #"0101010101010101010101010101010101010101010101010101010101"

fn purchase_with_vault(vault_value, vdatum: Cip68Datum) -> Transaction {
  let body = listing_datum().body
  Transaction {
    ..base_tx(),
    inputs: [
      listing_input_with(listing_datum()),
      wallet_input(oref(2, 0), buyer_addr(), 30000000),
    ],
    reference_inputs: [fixtures.card_ref()],
    mint: assets.zero
      |> assets.add(artist_pid, ref_name(body), 1)
      |> assets.add(artist_pid, user_name(body), 1)
      |> assets.add(artist_pid, listing_name(body), -1),
    outputs: [
      fixtures.tagged_output(artist_addr(), 19700000 + deposit, listing_ref()),
      output(script_address(vault_hash), vault_value, vdatum),
      plain_output(buyer_addr(), user_value()),
    ],
  }
}

test exploit_purchase_vault_output_with_junk_and_bad_version() fail {
  let v = ref_value() |> assets.add(junk_pid, "x", 1)
  let vd = Cip68Datum { ..vault_datum(now + 600000 + 7 * day), version: 999 }
  listing.spend(
    lparams(),
    listing_datum(),
    Purchase,
    listing_ref(),
    purchase_with_vault(v, vd),
  )
}

test review_vault_update_blocked_by_junk() fail {
  let freeze = now + 7 * day
  let v = ref_value() |> assets.add(junk_pid, "x", 1)
  let tx =
    Transaction {
      ..base_tx(),
      validity_range: interval.between(now, now + day),
      inputs: [
        input(vault_ref_(), output(script_address(vault_hash), v, vault_datum(freeze))),
        input(oref(20, 0), plain_output(buyer_addr(), user_value())),
      ],
      reference_inputs: [config_ref()],
      outputs: [output(script_address(vault_hash), v, vault_datum(freeze))],
      extra_signatories: [hot, fixtures.buyer_key],
    }
  vault.spend(config_pid, vault_datum(freeze), vault_ref_(), tx)
}

fn vault_ref_() {
  oref(600, 0)
}

// ---------------------------------------------------------------------------
// L4. Freeze window is anchored to the tx upper bound chosen by the builder,
//     with no limit on how far in the future it is (ledger horizon ~36h on
//     mainnet is the only practical limit).
// ---------------------------------------------------------------------------

test exploit_freeze_window_anchored_to_far_upper_bound() fail {
  let ub = now + 365 * day
  let tx =
    Transaction {
      ..purchase_with_vault(ref_value(), vault_datum(ub + 14 * day)),
      validity_range: interval.between(now, ub),
    }
  listing.spend(lparams(), listing_datum(), Purchase, listing_ref(), tx)
}

// ---------------------------------------------------------------------------
// L5. EnableRoyalty102 on the card does not require the (500) mint: once the
//     flag flips without the token, MintRoyalty102 is impossible forever.
// ---------------------------------------------------------------------------

test exploit_enable_royalty102_without_mint() fail {
  let before = card_datum()
  let tx =
    Transaction {
      ..base_tx(),
      inputs: [
        input(oref(901, 0), output(script_address(cards_pid), card_value(), before)),
      ],
      reference_inputs: [config_ref()],
      outputs: [
        output(
          script_address(cards_pid),
          card_value(),
          CardDatum { ..before, royalty102: True },
        ),
      ],
      extra_signatories: [artist_key, hot],
    }
  cards.spend(config_pid, before, EnableRoyalty102, oref(901, 0), tx)
}

test review_purchase_control() {
  listing.spend(
    lparams(),
    listing_datum(),
    Purchase,
    listing_ref(),
    purchase_with_vault(ref_value(), vault_datum(now + 600000 + 7 * day)),
  )
}

test exploit_vault_junk_only() fail {
  // only the extra asset differs from the control
  let v = ref_value() |> assets.add(junk_pid, "x", 1)
  listing.spend(lparams(), listing_datum(), Purchase, listing_ref(),
    purchase_with_vault(v, vault_datum(now + 600000 + 7 * day)))
}

test exploit_vault_bad_version_only() fail {
  let vd = Cip68Datum { ..vault_datum(now + 600000 + 7 * day), version: 999 }
  listing.spend(lparams(), listing_datum(), Purchase, listing_ref(),
    purchase_with_vault(ref_value(), vd))
}

test review_unused() {
  listing_value() != assets.zero && sample_metadata() == sample_metadata() && metadata_hash(
    sample_metadata(),
  ) != #"" && VaultExtra { freeze_after: 0, schema: "" } != VaultExtra {
    freeze_after: 1,
    schema: "",
  }
}
