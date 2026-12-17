//// Listing validator — the "shop of the first sale". Holds listing tokens
//// with their terms (ListingDatum) and the artist's deposit.
//// Anyone can buy (no gallery signature); only the artist changes terms;
//// the artist or the gallery can cancel, the deposit always goes back to
//// the artist's payout address. Spec: contract §1.1, §3, §5.
////
//// Hardened after the independent review (15.11.2026):
////   L2 — every action except a gallery Cancel needs the artist card whose
////        policy_id equals the listing's policy (forged policies can't act);
////   M3 — payments to the artist count only in outputs tagged with this
////        listing's OutputReference (no double satisfaction);
////   L3 — the vault output holds exactly the (100), correct CIP-68 version
////        and schema, no reference script;
////   L4 — purchase transactions have a finite window of at most 1 day.

use aiken/collection/dict
use aiken/crypto.{ScriptHash}
use aiken/primitive/bytearray
use cardano/address.{Script}
use cardano/assets.{PolicyId}
use cardano/transaction.{InlineDatum, Input, OutputReference, Transaction}
use mycnft/types.{
  Cancel, Cip68Datum, ListingAction, ListingDatum, Pause, Purchase,
  Remeta, Repoint, Reprice,
}
use mycnft/utils.{
  card_for_policy, cip68_version, count_script_inputs, gallery_signed,
  listing_name, max_freeze_window, metadata_hash, output_with, own_input,
  paid_to, ref_name, schema_tag, script_address, short_window_end, signed_by,
  user_name, valid_address,
}

pub type ListingParams {
  config_pid: PolicyId,
  cards_pid: PolicyId,
  vault_hash: ScriptHash,
}

/// The listing stays at the same address with the same token, at least the
/// same deposit, and exactly the new datum.
fn continues(tx: Transaction, input: Input, d: ListingDatum, new: ListingDatum) {
  let new_data: Data = new
  expect Some(out) =
    output_with(tx, input.output.address, d.policy_id, listing_name(d.body))
  and {
    out.datum == InlineDatum(new_data),
    assets.lovelace_of(out.value) >= assets.lovelace_of(input.output.value),
    // round 2: only ADA + the listing token, no script
    assets.without_lovelace(out.value) == assets.from_asset(
      d.policy_id,
      listing_name(d.body),
      1,
    ),
    out.reference_script == None,
    // nothing is minted or burned under the artist policy
    assets.tokens(tx.mint, d.policy_id) == dict.empty,
  }
}

fn artist_ok(p: ListingParams, tx: Transaction, d: ListingDatum) -> Bool {
  when card_for_policy(tx, p.cards_pid, d.artist_id, d.policy_id) is {
    Some(card) -> signed_by(tx, card.wallet_key)
    None -> False
  }
}

pub fn spend(
  p: ListingParams,
  datum: ListingDatum,
  action: ListingAction,
  own_ref: OutputReference,
  tx: Transaction,
) -> Bool {
  let d = datum
  let input = own_input(tx, own_ref)
  expect Script(own_hash) = input.output.address.payment_credential
  let lname = listing_name(d.body)
  let deposit = assets.lovelace_of(input.output.value)
  // Guards for every action: a real listing (token present), and only one
  // listing per transaction (no "one payment counted for two listings").
  expect and {
      assets.quantity_of(input.output.value, d.policy_id, lname) == 1,
      count_script_inputs(tx, own_hash) == 1,
    }
  when action is {
    // ---- First sale: buyer only, no gallery signature -------------------
    Purchase -> {
      let ub = short_window_end(tx)
      // the listing belongs to a genuine artist policy (card reference);
      // `expect` is always evaluated (a discarded `let` would not be)
      expect Some(_) =
        card_for_policy(tx, p.cards_pid, d.artist_id, d.policy_id)
      expect Some(vault_out) =
        output_with(
          tx,
          script_address(p.vault_hash),
          d.policy_id,
          ref_name(d.body),
        )
      expect InlineDatum(vault_data) = vault_out.datum
      expect meta: Cip68Datum = vault_data
      and {
        d.paused == False,
        // exactly: burn listing, mint (100) + (222)
        dict.to_pairs(assets.tokens(tx.mint, d.policy_id)) == [
          Pair(ref_name(d.body), 1),
          Pair(user_name(d.body), 1),
          Pair(lname, -1),
        ],
        // artist gets the guaranteed payout + the listing deposit back,
        // in outputs tagged with this listing
        paid_to(tx, d.payout, own_ref) >= d.artist_min + deposit,
        // vault output: only the (100), well-formed CIP-68, no script
        assets.without_lovelace(vault_out.value) == assets.from_asset(
          d.policy_id,
          ref_name(d.body),
          1,
        ),
        vault_out.reference_script == None,
        meta.version == cip68_version,
        meta.extra.schema == schema_tag,
        // buyer receives exactly what was listed
        metadata_hash(meta.metadata) == d.metadata_hash,
        // freeze: after the sale, at most 14 days later
        meta.extra.freeze_after > ub,
        meta.extra.freeze_after <= ub + max_freeze_window,
      }
    }

    // ---- Artist-only changes (terms) ------------------------------------
    Pause { paused } -> and {
        artist_ok(p, tx, d),
        continues(tx, input, d, ListingDatum { ..d, paused: paused }),
      }

    Reprice { price, artist_min } -> and {
        price > 0,
        artist_min > 0,
        artist_min <= price,
        artist_ok(p, tx, d),
        continues(
          tx,
          input,
          d,
          ListingDatum { ..d, price: price, artist_min: artist_min },
        ),
      }

    Repoint { payout } -> and {
        // v0.3 (I4): only a payable address
        valid_address(payout),
        artist_ok(p, tx, d),
        continues(tx, input, d, ListingDatum { ..d, payout: payout }),
      }

    // New metadata (files / text replaced on pause): artist AND gallery.
    Remeta { metadata_hash: hash, artist_min } -> and {
        d.paused == True,
        bytearray.length(hash) == 32,
        artist_min > 0,
        artist_min <= d.price,
        artist_ok(p, tx, d),
        gallery_signed(tx, p.config_pid),
        continues(
          tx,
          input,
          d,
          ListingDatum { ..d, metadata_hash: hash, artist_min: artist_min },
        ),
      }

    // ---- Cancel: artist or gallery; deposit back to the artist ----------
    Cancel -> and {
        or {
          artist_ok(p, tx, d),
          gallery_signed(tx, p.config_pid),
        },
        dict.to_pairs(assets.tokens(tx.mint, d.policy_id)) == [Pair(lname, -1)],
        paid_to(tx, d.payout, own_ref) >= deposit,
      }
  }
}
