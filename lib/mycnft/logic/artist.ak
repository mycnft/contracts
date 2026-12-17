//// Artist minting policy — one per artist (parameter artist_id).
//// Mints: listing tokens (listing), (100)+(222) at the first sale, CIP-27
//// royalty token (registration), CIP-102 (500) token (once, later).
//// Spec: contract §2, §3, §5; stage 3 §2.
////
//// Hardened after the independent review (15.11.2026):
////   M1 — a new listing must pay to the payout address of the artist card,
////        with 0 < artist_min <= price;
////   L1 — seeds are distinct and matched one-to-one with listing names;
////   L2 — the card created at registration must name THIS policy (checked
////        here, inside the CIP-27 mint that registration always performs).

use aiken/collection/dict
use aiken/collection/list
use aiken/crypto.{ScriptHash}
use aiken/primitive/bytearray
use cardano/assets.{PolicyId}
use cardano/transaction.{InlineDatum, Transaction}
use mycnft/types.{
  ArtistMint, BurnListing, BurnUser, CardDatum, ListingDatum, MintListings,
  MintPurchase, MintRoyalty102, MintRoyalty27,
}
use mycnft/utils.{
  card_for_policy, find_card, gallery_signed, label_222, label_500, label_listing,
  listing_name, max_body_len, output_with, ref_name, royalty102_name,
  script_address, signed_by, spends, user_name, valid_body,
}

pub type ArtistParams {
  artist_id: ByteArray,
  config_pid: PolicyId,
  cards_pid: PolicyId,
  listing_hash: ScriptHash,
  vault_hash: ScriptHash,
}

/// The listing output for `name`: at the listing address, with a fresh,
/// well-formed datum belonging to this artist and this policy.
fn listing_output_ok(
  p: ArtistParams,
  tx: Transaction,
  own_pid: PolicyId,
  card: CardDatum,
  body: ByteArray,
) -> Bool {
  expect Some(out) =
    output_with(tx, script_address(p.listing_hash), own_pid, listing_name(body))
  expect InlineDatum(data) = out.datum
  expect d: ListingDatum = data
  and {
    // round 2: only ADA + this listing token, no script
    assets.without_lovelace(out.value) == assets.from_asset(
      own_pid,
      listing_name(body),
      1,
    ),
    out.reference_script == None,
    d.artist_id == p.artist_id,
    d.policy_id == own_pid,
    d.body == body,
    d.paused == False,
    d.price > 0,
    d.artist_min > 0,
    d.artist_min <= d.price,
    // payout = the address the artist set on their own card
    d.payout == card.payout,
    bytearray.length(d.metadata_hash) == 32,
  }
}

fn matches(name: ByteArray, seed) -> Bool {
  valid_body(bytearray.drop(name, 4), seed)
}

pub fn mint(
  p: ArtistParams,
  redeemer: ArtistMint,
  own_pid: PolicyId,
  tx: Transaction,
) -> Bool {
  let own = dict.to_pairs(assets.tokens(tx.mint, own_pid))
  when redeemer is {
    // Listing (one or a batch). Every minted name is a listing token whose
    // body ends with the hash of a seed spent here; artist + gallery signed.
    MintListings { seeds } -> {
      expect Some(card) =
        card_for_policy(tx, p.cards_pid, p.artist_id, own_pid)
      and {
        own != [],
        list.length(own) == list.length(seeds),
        // distinct seeds, each spent and used by a listing name
        list.length(list.unique(seeds)) == list.length(seeds),
        list.all(
          seeds,
          fn(s) {
            spends(tx, s) && list.any(own, fn(Pair(name, _)) { matches(name, s) })
          },
        ),
        list.all(
          own,
          fn(Pair(name, qty)) {
            and {
              qty == 1,
              bytearray.starts_with(name, label_listing),
              list.any(seeds, fn(s) { matches(name, s) }),
              listing_output_ok(p, tx, own_pid, card, bytearray.drop(name, 4)),
            }
          },
        ),
        signed_by(tx, card.wallet_key),
        gallery_signed(tx, p.config_pid),
      }
    }

    // First sale: exactly burn the listing token, mint one (100) and one
    // (222) of the same body. Payment, vault output and the rest are checked
    // by the listing validator, which must run (the burned token is there).
    MintPurchase { body } -> and {
        bytearray.length(body) <= max_body_len,
        own == [
          Pair(ref_name(body), 1),
          Pair(user_name(body), 1),
          Pair(listing_name(body), -1),
        ],
      }

    // Listing cancelled: only the burn of its listing token (the listing
    // validator decides who may cancel and where the deposit goes).
    BurnListing { body } -> own == [Pair(listing_name(body), -1)]

    // The holder burns their own (222): only negative (222) entries.
    BurnUser -> and {
        own != [],
        list.all(
          own,
          fn(Pair(name, qty)) { qty < 0 && bytearray.starts_with(name, label_222) },
        ),
      }

    // CIP-27: token with an empty name, only in the registration
    // transaction of this artist (the card is minted right here — once).
    MintRoyalty27 -> {
      expect Some(card_out) =
        list.find(
          tx.outputs,
          fn(o) { assets.quantity_of(o.value, p.cards_pid, p.artist_id) == 1 },
        )
      expect InlineDatum(card_data) = card_out.datum
      expect card: CardDatum = card_data
      and {
        own == [Pair("", 1)],
        assets.quantity_of(tx.mint, p.cards_pid, p.artist_id) == 1,
        // the new card names this very policy
        card.policy_id == own_pid,
        card.artist_id == p.artist_id,
      }
    }

    // CIP-102: (500)Royalty, once — the card flips royalty102 False → True
    // in the same transaction; the token is locked at the vault address.
    MintRoyalty102 -> {
      let name = bytearray.concat(label_500, royalty102_name)
      expect Some(before): Option<CardDatum> =
        find_card(tx.inputs, p.cards_pid, p.artist_id)
      expect Some(card_out) =
        list.find(
          tx.outputs,
          fn(o) { assets.quantity_of(o.value, p.cards_pid, p.artist_id) == 1 },
        )
      expect InlineDatum(after_data) = card_out.datum
      expect after: CardDatum = after_data
      and {
        own == [Pair(name, 1)],
        before.policy_id == own_pid,
        before.royalty102 == False,
        after.royalty102 == True,
        output_with(tx, script_address(p.vault_hash), own_pid, name) != None,
        gallery_signed(tx, p.config_pid),
        artist_signed_spent(tx, before),
      }
    }
  }
}

/// For the CIP-102 case the card is spent, not referenced.
fn artist_signed_spent(tx: Transaction, card: CardDatum) -> Bool {
  signed_by(tx, card.wallet_key)
}
