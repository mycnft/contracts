//// Vault of (100) reference tokens (CIP-68 metadata).
//// The only allowed change: new metadata, before `freeze_after`, signed by
//// the gallery AND with the holder's (222) in the transaction (consent).
//// After the freeze nothing can ever leave or change. Spec: contract §4.

use aiken/collection/dict
use aiken/collection/list
use aiken/interval.{Finite}
use aiken/primitive/bytearray
use cardano/address.{Script}
use cardano/assets.{PolicyId}
use cardano/transaction.{InlineDatum, OutputReference, Transaction}
use mycnft/types.{Cip68Datum}
use mycnft/utils.{
  count_script_inputs, gallery_signed, label_100, own_input, user_name,
}

pub fn spend(
  config_pid: PolicyId,
  datum: Cip68Datum,
  own_ref: OutputReference,
  tx: Transaction,
) -> Bool {
  let input = own_input(tx, own_ref)
  expect Script(own_hash) = input.output.address.payment_credential
  // Exactly one non-ADA asset here: a (100) token.
  expect [(policy, name, 1)] =
    input.output.value |> assets.without_lovelace |> assets.flatten
  expect bytearray.starts_with(name, label_100)
  let body = bytearray.drop(name, 4)
  // Must finish strictly before the freeze.
  expect Finite(ub) = tx.validity_range.upper_bound.bound_type
  expect Some(out) =
    list.find(
      tx.outputs,
      fn(o) { assets.quantity_of(o.value, policy, name) == 1 },
    )
  expect InlineDatum(new_data) = out.datum
  expect new: Cip68Datum = new_data
  and {
    ub < datum.extra.freeze_after,
    count_script_inputs(tx, own_hash) == 1,
    gallery_signed(tx, config_pid),
    // holder's consent: their (222) is spent in this transaction
    list.any(
      tx.inputs,
      fn(i) { assets.quantity_of(i.output.value, policy, user_name(body)) >= 1 },
    ),
    // back to the same address, same deposit, same freeze date and version
    out.address == input.output.address,
    assets.lovelace_of(out.value) >= assets.lovelace_of(input.output.value),
    // round 2: exactly the same (100) and nothing else, no script
    assets.without_lovelace(out.value) == assets.without_lovelace(
      input.output.value,
    ),
    out.reference_script == None,
    new.version == datum.version,
    new.extra == datum.extra,
    // nothing minted / burned under this policy at the same time
    assets.tokens(tx.mint, policy) == dict.empty,
  }
}
