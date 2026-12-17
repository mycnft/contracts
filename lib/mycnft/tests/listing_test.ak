//// Tests: listing validator (purchase, pause, price, payout, metadata, cancel).
//// `fail` tests = attacks or mistakes that the contract MUST reject.

use aiken/interval
use cardano/address.{Address}
use cardano/assets
use cardano/transaction.{Transaction}
use mycnft/logic/listing.{ListingParams}
use mycnft/tests/fixtures.{
  artist_addr, artist_key, artist_pid, base_tx, buyer_addr, buyer_key,
  card_ref, config_ref, day, gallery_addr, hot, listing_datum, listing_hash,
  listing_input, listing_input_with, listing_ref, listing_value, now, oref,
  output, plain_output, ref_value, signers, tagged_output, thief_addr, user_value,
  vault_datum, vault_hash, wallet_input,
}
use mycnft/types.{
  Cancel, ListingDatum, Pause, Purchase, Remeta, Repoint, Reprice,
}
use mycnft/utils.{listing_name, ref_name, script_address, user_name}

fn params() -> ListingParams {
  ListingParams {
    config_pid: fixtures.config_pid,
    cards_pid: fixtures.cards_pid,
    vault_hash,
  }
}

fn body() -> ByteArray {
  listing_datum().body
}

fn purchase_mint() {
  assets.zero
    |> assets.add(artist_pid, ref_name(body()), 1)
    |> assets.add(artist_pid, user_name(body()), 1)
    |> assets.add(artist_pid, listing_name(body()), -1)
}

const deposit = 1800000

/// A correct purchase: artist gets 19.7 ADA + 1.8 ADA deposit back,
/// (100) to the vault with the listed metadata, freeze in 7 days.
fn purchase_tx(artist_paid: Int, freeze_after: Int) -> Transaction {
  Transaction {
    ..base_tx(),
    inputs: [listing_input(), wallet_input(oref(2, 0), buyer_addr(), 30000000)],
    reference_inputs: [card_ref()],
    mint: purchase_mint(),
    outputs: [
      tagged_output(artist_addr(), artist_paid, listing_ref()),
      output(script_address(vault_hash), ref_value(), vault_datum(freeze_after)),
      plain_output(buyer_addr(), user_value()),
    ],
  }
}

fn good_purchase() -> Transaction {
  purchase_tx(19700000 + deposit, now + 600000 + 7 * day)
}

fn spend(d: ListingDatum, action, tx) {
  listing.spend(params(), d, action, listing_ref(), tx)
}

// ---- Purchase -----------------------------------------------------------------

test purchase_ok() {
  spend(listing_datum(), Purchase, good_purchase())
}

test purchase_needs_no_gallery_signature() {
  // nobody but the buyer signs — still valid (sale works without our server)
  spend(listing_datum(), Purchase, signers(good_purchase(), [buyer_key]))
}

test attack_artist_underpaid() fail {
  spend(listing_datum(), Purchase, purchase_tx(19700000 + deposit - 1, now + 600000 + 7 * day))
}

test attack_deposit_not_returned() fail {
  // artist gets the guaranteed payout but not the listing deposit
  spend(listing_datum(), Purchase, purchase_tx(19700000, now + 600000 + 7 * day))
}

test attack_payment_to_wrong_address() fail {
  let tx = good_purchase()
  let tx =
    Transaction {
      ..tx,
      outputs: [
        tagged_output(thief_addr(), 19700000 + deposit, listing_ref()),
        output(script_address(vault_hash), ref_value(), vault_datum(now + 600000 + 7 * day)),
        plain_output(buyer_addr(), user_value()),
      ],
    }
  spend(listing_datum(), Purchase, tx)
}

test attack_buy_paused_listing() fail {
  spend(ListingDatum { ..listing_datum(), paused: True }, Purchase, good_purchase())
}

test attack_different_metadata() fail {
  // the vault gets other metadata than the buyer saw in the listing
  let d = ListingDatum { ..listing_datum(), metadata_hash: #"0000000000000000000000000000000000000000000000000000000000000000" }
  spend(d, Purchase, good_purchase())
}

test attack_freeze_window_too_long() fail {
  spend(listing_datum(), Purchase, purchase_tx(19700000 + deposit, now + 600000 + 15 * day))
}

test attack_freeze_before_sale() fail {
  spend(listing_datum(), Purchase, purchase_tx(19700000 + deposit, now))
}

test attack_mint_two_nfts() fail {
  let tx = Transaction { ..good_purchase(), mint: purchase_mint() |> assets.add(artist_pid, user_name(body()), 1) }
  spend(listing_datum(), Purchase, tx)
}

test attack_keep_listing_token() fail {
  // mint (100)+(222) without burning the listing token
  let mint =
    assets.zero
      |> assets.add(artist_pid, ref_name(body()), 1)
      |> assets.add(artist_pid, user_name(body()), 1)
  spend(listing_datum(), Purchase, Transaction { ..good_purchase(), mint: mint })
}

test attack_reference_token_not_in_vault() fail {
  let tx =
    Transaction {
      ..good_purchase(),
      outputs: [
        tagged_output(artist_addr(), 19700000 + deposit, listing_ref()),
        output(buyer_addr(), ref_value(), vault_datum(now + 600000 + 7 * day)),
        plain_output(buyer_addr(), user_value()),
      ],
    }
  spend(listing_datum(), Purchase, tx)
}

test attack_two_listings_one_payment() fail {
  // second listing input of the same artist → one payment would count twice
  let other =
    fixtures.input(
      oref(501, 0),
      output(script_address(listing_hash), listing_value(), listing_datum()),
    )
  let tx = Transaction { ..good_purchase(), inputs: [listing_input(), other] }
  spend(listing_datum(), Purchase, tx)
}

test attack_no_time_limit() fail {
  let tx =
    Transaction { ..good_purchase(), validity_range: interval.everything }
  spend(listing_datum(), Purchase, tx)
}

// ---- Artist-only changes --------------------------------------------------------

fn change_tx(new: ListingDatum, keys: List<ByteArray>) -> Transaction {
  Transaction {
    ..base_tx(),
    inputs: [listing_input()],
    reference_inputs: [config_ref(), card_ref()],
    outputs: [output(script_address(listing_hash), listing_value(), new)],
    extra_signatories: keys,
  }
}

test pause_by_artist() {
  let new = ListingDatum { ..listing_datum(), paused: True }
  spend(listing_datum(), Pause { paused: True }, change_tx(new, [artist_key]))
}

test attack_pause_by_gallery_only() fail {
  let new = ListingDatum { ..listing_datum(), paused: True }
  spend(listing_datum(), Pause { paused: True }, change_tx(new, [hot]))
}

test reprice_by_artist() {
  let new = ListingDatum { ..listing_datum(), price: 30000000, artist_min: 24700000 }
  spend(listing_datum(), Reprice { price: 30000000, artist_min: 24700000 }, change_tx(new, [artist_key]))
}

test attack_reprice_by_gallery() fail {
  let new = ListingDatum { ..listing_datum(), price: 1000000, artist_min: 0 }
  spend(listing_datum(), Reprice { price: 1000000, artist_min: 0 }, change_tx(new, [hot]))
}

test attack_reprice_sneaks_other_change() fail {
  // redeemer says "price", but the payout address is swapped too
  let new = ListingDatum { ..listing_datum(), price: 30000000, artist_min: 24700000, payout: thief_addr() }
  spend(listing_datum(), Reprice { price: 30000000, artist_min: 24700000 }, change_tx(new, [artist_key, hot]))
}

test attack_repoint_payout_by_gallery() fail {
  let new = ListingDatum { ..listing_datum(), payout: gallery_addr() }
  spend(listing_datum(), Repoint { payout: gallery_addr() }, change_tx(new, [hot]))
}

test repoint_payout_by_artist() {
  let new = ListingDatum { ..listing_datum(), payout: buyer_addr() }
  spend(listing_datum(), Repoint { payout: buyer_addr() }, change_tx(new, [artist_key]))
}

/// v0.3 (I4): Repoint to an address the ledger cannot pay (3-byte key hash).
test attack_repoint_malformed_payout() fail {
  let bad = address.from_verification_key(#"010203")
  let new = ListingDatum { ..listing_datum(), payout: bad }
  spend(listing_datum(), Repoint { payout: bad }, change_tx(new, [artist_key]))
}

/// v0.3 (I4): stake pointers are not accepted.
test attack_repoint_pointer_stake() fail {
  let ptr = Address {
    ..buyer_addr(),
    stake_credential: Some(address.Pointer(1, 2, 3)),
  }
  let new = ListingDatum { ..listing_datum(), payout: ptr }
  spend(listing_datum(), Repoint { payout: ptr }, change_tx(new, [artist_key]))
}

/// v0.3 control: a script payout with a key stake part is fine.
test repoint_script_payout_with_stake() {
  let a = address.from_script(
    #"22222222222222222222222222222222222222222222222222222222",
  )
    |> address.with_delegation_key(
        #"33333333333333333333333333333333333333333333333333333333",
      )
  let new = ListingDatum { ..listing_datum(), payout: a }
  spend(listing_datum(), Repoint { payout: a }, change_tx(new, [artist_key]))
}

const new_hash = #"1111111111111111111111111111111111111111111111111111111111111111"

test remeta_on_pause_artist_and_gallery() {
  let d = ListingDatum { ..listing_datum(), paused: True }
  let new = ListingDatum { ..d, metadata_hash: new_hash, artist_min: 19500000 }
  spend(d, Remeta { metadata_hash: new_hash, artist_min: 19500000 }, change_tx(new, [artist_key, hot]))
}

test attack_remeta_artist_only() fail {
  let d = ListingDatum { ..listing_datum(), paused: True }
  let new = ListingDatum { ..d, metadata_hash: new_hash, artist_min: 19500000 }
  spend(d, Remeta { metadata_hash: new_hash, artist_min: 19500000 }, change_tx(new, [artist_key]))
}

test attack_remeta_while_on_sale() fail {
  let new = ListingDatum { ..listing_datum(), metadata_hash: new_hash }
  spend(listing_datum(), Remeta { metadata_hash: new_hash, artist_min: 19700000 }, change_tx(new, [artist_key, hot]))
}

test attack_change_steals_deposit() fail {
  // continuing output keeps the token but less ADA
  let new = ListingDatum { ..listing_datum(), paused: True }
  let out_value =
    assets.from_lovelace(1000000)
      |> assets.add(artist_pid, listing_name(body()), 1)
  let tx =
    Transaction {
      ..change_tx(new, [artist_key]),
      outputs: [output(script_address(listing_hash), out_value, new)],
    }
  spend(listing_datum(), Pause { paused: True }, tx)
}

// ---- Cancel -----------------------------------------------------------------------

fn cancel_tx(to: Address, keys: List<ByteArray>) -> Transaction {
  Transaction {
    ..base_tx(),
    inputs: [listing_input(), wallet_input(oref(3, 0), gallery_addr(), 5000000)],
    reference_inputs: [config_ref(), card_ref()],
    mint: assets.zero |> assets.add(artist_pid, listing_name(body()), -1),
    outputs: [tagged_output(to, deposit, listing_ref())],
    extra_signatories: keys,
  }
}

test cancel_by_gallery_deposit_to_artist() {
  spend(listing_datum(), Cancel, cancel_tx(artist_addr(), [hot]))
}

test cancel_by_artist() {
  spend(listing_datum(), Cancel, cancel_tx(artist_addr(), [artist_key]))
}

test cancel_by_gallery_without_card_reference() {
  let tx = Transaction { ..cancel_tx(artist_addr(), [hot]), reference_inputs: [config_ref()] }
  spend(listing_datum(), Cancel, tx)
}

test attack_cancel_deposit_to_gallery() fail {
  spend(listing_datum(), Cancel, cancel_tx(gallery_addr(), [hot]))
}

test attack_cancel_by_stranger() fail {
  spend(listing_datum(), Cancel, cancel_tx(artist_addr(), [fixtures.thief_key]))
}

test attack_cancel_without_burn() fail {
  let tx = Transaction { ..cancel_tx(artist_addr(), [hot]), mint: assets.zero }
  spend(listing_datum(), Cancel, tx)
}

test attack_fake_listing_without_token() fail {
  // a UTxO with a copied datum but no listing token
  let fake =
    fixtures.input(
      listing_ref(),
      output(script_address(listing_hash), assets.from_lovelace(1800000), listing_datum()),
    )
  let tx = Transaction { ..good_purchase(), inputs: [fake] }
  spend(listing_datum(), Purchase, tx)
}

test attack_payment_without_tag() fail {
  // the artist output is not tagged with this listing → could be shared
  // with another contract's check (double satisfaction)
  let tx =
    Transaction {
      ..good_purchase(),
      outputs: [
        plain_output(artist_addr(), assets.from_lovelace(19700000 + deposit)),
        output(script_address(vault_hash), ref_value(), vault_datum(now + 600000 + 7 * day)),
        plain_output(buyer_addr(), user_value()),
      ],
    }
  spend(listing_datum(), Purchase, tx)
}

test attack_purchase_without_card_reference() fail {
  spend(listing_datum(), Purchase, Transaction { ..good_purchase(), reference_inputs: [] })
}

test attack_purchase_long_validity() fail {
  let tx = Transaction { ..good_purchase(), validity_range: interval.between(now, now + 2 * day) }
  spend(listing_datum(), Purchase, tx)
}

test listing_input_used() {
  listing_input_with(listing_datum()) == listing_input()
}
