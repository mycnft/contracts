//// Artist cards: one token per artist (name = artist_id), at the cards
//// address. Registration needs the artist AND the gallery (hot key);
//// afterwards only the artist can change the card. Spec: contract §2.

use aiken/collection/dict
use aiken/collection/list
use aiken/primitive/bytearray
use cardano/address.{Script}
use cardano/assets.{PolicyId}
use cardano/transaction.{InlineDatum, Output, OutputReference, Transaction}
use mycnft/types.{
  CardAction, CardDatum, ChangePayout, ChangeWallet, EnableRoyalty102,
}
use mycnft/utils.{
  artist_id_of, count_script_inputs, gallery_signed, label_500, own_input,
  royalty102_name, signed_by, spends, valid_address,
}

/// The card output (token + inline CardDatum) at the cards address.
fn card_output(
  tx: Transaction,
  own_pid: PolicyId,
  artist_id: ByteArray,
) -> (Output, CardDatum) {
  expect Some(out) =
    list.find(
      tx.outputs,
      fn(o) { assets.quantity_of(o.value, own_pid, artist_id) == 1 },
    )
  expect InlineDatum(data) = out.datum
  expect card: CardDatum = data
  expect and {
      out.address.payment_credential == Script(own_pid),
      out.address.stake_credential == None,
      // v0.3 (I4): the payout address must be payable
      valid_address(card.payout),
    }
  (out, card)
}

/// Register: seed spent → artist_id; card created; artist and gallery signed.
pub fn mint(
  config_pid: PolicyId,
  seed: OutputReference,
  own_pid: PolicyId,
  tx: Transaction,
) -> Bool {
  let artist_id = artist_id_of(seed)
  let (_, card) = card_output(tx, own_pid, artist_id)
  and {
    spends(tx, seed),
    dict.to_pairs(assets.tokens(tx.mint, own_pid)) == [Pair(artist_id, 1)],
    card.artist_id == artist_id,
    // registration always mints the CIP-27 token under the artist policy;
    // that policy checks card.policy_id == itself (review L2)
    assets.quantity_of(tx.mint, card.policy_id, "") == 1,
    card.royalty102 == False,
    bytearray.length(card.wallet_key) == 28,
    signed_by(tx, card.wallet_key),
    gallery_signed(tx, config_pid),
  }
}

/// Spend: only the artist (current wallet) changes the card; the gallery
/// cannot. One card per transaction; the token is never burned.
pub fn spend(
  config_pid: PolicyId,
  datum: CardDatum,
  action: CardAction,
  own_ref: OutputReference,
  tx: Transaction,
) -> Bool {
  let input = own_input(tx, own_ref)
  expect Script(own_pid) = input.output.address.payment_credential
  let (out, new) = card_output(tx, own_pid, datum.artist_id)
  let common =
    and {
      count_script_inputs(tx, own_pid) == 1,
      assets.tokens(tx.mint, own_pid) == dict.empty,
      signed_by(tx, datum.wallet_key),
      new.artist_id == datum.artist_id,
      new.policy_id == datum.policy_id,
      assets.lovelace_of(out.value) >= assets.lovelace_of(input.output.value),
    }
  common && when action is {
    // New wallet must sign too (proves the artist controls it).
    ChangeWallet -> and {
        bytearray.length(new.wallet_key) == 28,
        signed_by(tx, new.wallet_key),
        new.payout == datum.payout,
        new.royalty102 == datum.royalty102,
      }
    ChangePayout -> and {
        new.wallet_key == datum.wallet_key,
        new.royalty102 == datum.royalty102,
      }
    // Once, together with the (500) mint under the artist policy.
    EnableRoyalty102 -> and {
        datum.royalty102 == False,
        // only together with the (500) mint (review L5)
        assets.quantity_of(
          tx.mint,
          datum.policy_id,
          bytearray.concat(label_500, royalty102_name),
        ) == 1,
        new.royalty102 == True,
        new.wallet_key == datum.wallet_key,
        new.payout == datum.payout,
        gallery_signed(tx, config_pid),
      }
  }
}
