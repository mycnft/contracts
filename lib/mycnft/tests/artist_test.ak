//// Tests: artist minting policy (listing, purchase mint, burns, royalties).

use aiken/primitive/bytearray
use cardano/assets
use cardano/transaction.{OutputReference, Transaction}
use mycnft/logic/artist.{ArtistParams}
use mycnft/tests/fixtures.{
  artist_addr, artist_id, artist_key, artist_pid, base_tx, body_for,
  buyer_addr, card_datum, card_ref, card_value, cards_pid, config_ref, hot,
  listing_datum, listing_hash, oref, output, plain_output, vault_hash,
  wallet_input,
}
use mycnft/types.{
  BurnListing, BurnUser, CardDatum, ListingDatum, MintListings, MintPurchase,
  MintRoyalty102, MintRoyalty27,
}
use mycnft/utils
use mycnft/utils.{
  label_500, listing_name, ref_name, royalty102_name, script_address, user_name,
}

fn params() -> ArtistParams {
  ArtistParams {
    artist_id,
    config_pid: fixtures.config_pid,
    cards_pid,
    listing_hash,
    vault_hash,
  }
}

fn mint(redeemer, tx) {
  artist.mint(params(), redeemer, artist_pid, tx)
}

// ---- Listing ----------------------------------------------------------------------

fn seed_a() -> OutputReference {
  oref(10, 0)
}

fn seed_b() -> OutputReference {
  oref(11, 3)
}

fn listing_out(body: ByteArray, d: ListingDatum) {
  output(
    script_address(listing_hash),
    assets.from_lovelace(1800000) |> assets.add(artist_pid, listing_name(body), 1),
    ListingDatum { ..d, body: body },
  )
}

fn batch_tx(keys: List<ByteArray>) -> Transaction {
  let a = body_for(seed_a())
  let b = body_for(seed_b())
  Transaction {
    ..base_tx(),
    inputs: [
      wallet_input(seed_a(), artist_addr(), 10000000),
      wallet_input(seed_b(), artist_addr(), 3000000),
    ],
    reference_inputs: [config_ref(), card_ref()],
    mint: assets.zero
      |> assets.add(artist_pid, listing_name(a), 1)
      |> assets.add(artist_pid, listing_name(b), 1),
    outputs: [listing_out(a, listing_datum()), listing_out(b, listing_datum())],
    extra_signatories: keys,
  }
}

test list_batch_artist_and_gallery() {
  mint(MintListings { seeds: [seed_a(), seed_b()] }, batch_tx([fixtures.artist_key, hot]))
}

test list_single() {
  let a = body_for(seed_a())
  let tx =
    Transaction {
      ..batch_tx([artist_key, hot]),
      mint: assets.zero |> assets.add(artist_pid, listing_name(a), 1),
      outputs: [listing_out(a, listing_datum())],
    }
  mint(MintListings { seeds: [seed_a()] }, tx)
}

test attack_list_without_gallery() fail {
  mint(MintListings { seeds: [seed_a(), seed_b()] }, batch_tx([artist_key]))
}

test attack_list_without_artist() fail {
  // stolen gallery key alone cannot list in the artist's name
  mint(MintListings { seeds: [seed_a(), seed_b()] }, batch_tx([hot]))
}

test attack_list_name_not_from_seed() fail {
  let fake = bytearray.concat("NightGarden_", "0000000000000000")
  let tx =
    Transaction {
      ..batch_tx([artist_key, hot]),
      mint: assets.zero |> assets.add(artist_pid, listing_name(fake), 1),
      outputs: [listing_out(fake, listing_datum())],
    }
  mint(MintListings { seeds: [seed_a()] }, tx)
}

test attack_list_seed_not_spent() fail {
  // the seed is only referenced → the same name could be minted again later
  let tx = Transaction { ..batch_tx([artist_key, hot]), inputs: [] }
  mint(MintListings { seeds: [seed_a(), seed_b()] }, tx)
}

test attack_list_two_copies() fail {
  let a = body_for(seed_a())
  let tx =
    Transaction {
      ..batch_tx([artist_key, hot]),
      mint: assets.zero |> assets.add(artist_pid, listing_name(a), 2),
      outputs: [listing_out(a, listing_datum())],
    }
  mint(MintListings { seeds: [seed_a()] }, tx)
}

test attack_list_already_paused_or_foreign() fail {
  let a = body_for(seed_a())
  let tx =
    Transaction {
      ..batch_tx([artist_key, hot]),
      mint: assets.zero |> assets.add(artist_pid, listing_name(a), 1),
      outputs: [listing_out(a, ListingDatum { ..listing_datum(), artist_id: #"00" })],
    }
  mint(MintListings { seeds: [seed_a()] }, tx)
}

test attack_list_token_not_to_listing_address() fail {
  let a = body_for(seed_a())
  let tx =
    Transaction {
      ..batch_tx([artist_key, hot]),
      mint: assets.zero |> assets.add(artist_pid, listing_name(a), 1),
      outputs: [
        output(
          artist_addr(),
          assets.from_lovelace(1800000) |> assets.add(artist_pid, listing_name(a), 1),
          ListingDatum { ..listing_datum(), body: a },
        ),
      ],
    }
  mint(MintListings { seeds: [seed_a()] }, tx)
}

test attack_mint_nft_while_listing() fail {
  // sneak a (222) into the listing transaction
  let tx = batch_tx([artist_key, hot])
  let body = body_for(seed_a())
  let tx = Transaction { ..tx, mint: tx.mint |> assets.add(artist_pid, user_name(body), 1) }
  mint(MintListings { seeds: [seed_a(), seed_b()] }, tx)
}

// ---- Purchase / cancel burns --------------------------------------------------

fn body() {
  listing_datum().body
}

test purchase_mint_shape() {
  let tx =
    Transaction {
      ..base_tx(),
      mint: assets.zero
        |> assets.add(artist_pid, ref_name(body()), 1)
        |> assets.add(artist_pid, user_name(body()), 1)
        |> assets.add(artist_pid, listing_name(body()), -1),
    }
  mint(MintPurchase { body: body() }, tx)
}

test attack_purchase_mint_without_burn() fail {
  let tx =
    Transaction {
      ..base_tx(),
      mint: assets.zero
        |> assets.add(artist_pid, ref_name(body()), 1)
        |> assets.add(artist_pid, user_name(body()), 1),
    }
  mint(MintPurchase { body: body() }, tx)
}

test cancel_burn_shape() {
  let tx = Transaction { ..base_tx(), mint: assets.zero |> assets.add(artist_pid, listing_name(body()), -1) }
  mint(BurnListing { body: body() }, tx)
}

test holder_burns_own_nft() {
  let tx = Transaction { ..base_tx(), mint: assets.zero |> assets.add(artist_pid, user_name(body()), -1) }
  mint(BurnUser, tx)
}

test attack_burn_reference_token() fail {
  let tx = Transaction { ..base_tx(), mint: assets.zero |> assets.add(artist_pid, ref_name(body()), -1) }
  mint(BurnUser, tx)
}

test attack_mint_via_burn_redeemer() fail {
  let tx = Transaction { ..base_tx(), mint: assets.zero |> assets.add(artist_pid, user_name(body()), 1) }
  mint(BurnUser, tx)
}

// ---- Royalties -------------------------------------------------------------------

fn registration_tx(card: CardDatum) -> Transaction {
  Transaction {
    ..base_tx(),
    mint: assets.zero
      |> assets.add(artist_pid, "", 1)
      |> assets.add(cards_pid, artist_id, 1),
    outputs: [output(script_address(cards_pid), card_value(), card)],
  }
}

test royalty27_at_registration() {
  mint(MintRoyalty27, registration_tx(card_datum()))
}

test attack_card_names_other_policy() fail {
  // registration writes a foreign policy into the card → rejected here
  mint(MintRoyalty27, registration_tx(CardDatum { ..card_datum(), policy_id: #"f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2" }))
}

test attack_list_payout_not_card_payout() fail {
  // gallery-built listing routing sales to the gallery (review M1)
  let a = body_for(seed_a())
  let tx =
    Transaction {
      ..batch_tx([artist_key, hot]),
      mint: assets.zero |> assets.add(artist_pid, listing_name(a), 1),
      outputs: [listing_out(a, ListingDatum { ..listing_datum(), payout: fixtures.gallery_addr() })],
    }
  mint(MintListings { seeds: [seed_a()] }, tx)
}

test attack_list_zero_floor() fail {
  let a = body_for(seed_a())
  let tx =
    Transaction {
      ..batch_tx([artist_key, hot]),
      mint: assets.zero |> assets.add(artist_pid, listing_name(a), 1),
      outputs: [listing_out(a, ListingDatum { ..listing_datum(), artist_min: 0 })],
    }
  mint(MintListings { seeds: [seed_a()] }, tx)
}

test attack_one_seed_two_listings() fail {
  let sfx = utils_seed_suffix(seed_a())
  let b1 = bytearray.concat("A_", sfx)
  let b2 = bytearray.concat("B_", sfx)
  let tx =
    Transaction {
      ..batch_tx([artist_key, hot]),
      mint: assets.zero
        |> assets.add(artist_pid, listing_name(b1), 1)
        |> assets.add(artist_pid, listing_name(b2), 1),
      outputs: [listing_out(b1, listing_datum()), listing_out(b2, listing_datum())],
    }
  mint(MintListings { seeds: [seed_a(), seed_a()] }, tx)
}

test attack_two_names_one_of_two_seeds() fail {
  // two seeds given, both names use seed A (seed B unused)
  let sfx = utils_seed_suffix(seed_a())
  let b1 = bytearray.concat("A_", sfx)
  let b2 = bytearray.concat("B_", sfx)
  let tx =
    Transaction {
      ..batch_tx([artist_key, hot]),
      mint: assets.zero
        |> assets.add(artist_pid, listing_name(b1), 1)
        |> assets.add(artist_pid, listing_name(b2), 1),
      outputs: [listing_out(b1, listing_datum()), listing_out(b2, listing_datum())],
    }
  mint(MintListings { seeds: [seed_a(), seed_b()] }, tx)
}

fn utils_seed_suffix(s) {
  utils.seed_suffix(s)
}

test attack_royalty27_later() fail {
  // no card minted in this transaction → a second CIP-27 token is impossible
  let tx = Transaction { ..base_tx(), mint: assets.zero |> assets.add(artist_pid, "", 1) }
  mint(MintRoyalty27, tx)
}

fn r102_name() {
  bytearray.concat(label_500, royalty102_name)
}

fn royalty102_tx(before: CardDatum, keys: List<ByteArray>) -> Transaction {
  Transaction {
    ..base_tx(),
    inputs: [
      fixtures.input(oref(901, 0), output(script_address(cards_pid), card_value(), before)),
    ],
    reference_inputs: [config_ref()],
    mint: assets.zero |> assets.add(artist_pid, r102_name(), 1),
    outputs: [
      output(script_address(cards_pid), card_value(), CardDatum { ..before, royalty102: True }),
      plain_output(script_address(vault_hash), assets.from_lovelace(2000000) |> assets.add(artist_pid, r102_name(), 1)),
    ],
    extra_signatories: keys,
  }
}

test royalty102_once() {
  mint(MintRoyalty102, royalty102_tx(card_datum(), [artist_key, hot]))
}

test attack_royalty102_twice() fail {
  mint(MintRoyalty102, royalty102_tx(CardDatum { ..card_datum(), royalty102: True }, [artist_key, hot]))
}

test attack_royalty102_without_artist() fail {
  mint(MintRoyalty102, royalty102_tx(card_datum(), [hot]))
}

test unused_fixture() {
  buyer_addr() != artist_addr() && card_ref() == card_ref()
}
