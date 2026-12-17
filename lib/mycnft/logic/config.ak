//// Gallery config: one token "config", minted once (seed), lives at the
//// config script address. Only the cold keys (threshold, 2 of 3 on mainnet)
//// can rewrite it. Spec: contract §0.1, §8.

use aiken/collection/dict
use aiken/collection/list
use aiken/primitive/bytearray
use cardano/address.{Script}
use cardano/assets.{PolicyId}
use cardano/transaction.{InlineDatum, OutputReference, Transaction}
use mycnft/types.{ConfigDatum}
use mycnft/utils.{config_token, own_input, signed_by, spends}

fn sane(cfg: ConfigDatum) -> Bool {
  and {
    bytearray.length(cfg.hot_key) == 28,
    // v0.3 (I5): at least 2 cold keys to act, hot key never one of them
    cfg.cold_threshold >= 2,
    !list.has(cfg.cold_keys, cfg.hot_key),
    cfg.cold_threshold <= list.length(cfg.cold_keys),
    list.all(cfg.cold_keys, fn(k) { bytearray.length(k) == 28 }),
    // no duplicate cold keys (otherwise one key could count twice)
    list.length(list.unique(cfg.cold_keys)) == list.length(cfg.cold_keys),
  }
}

/// The config token goes to the config address with a sane datum.
fn config_output_ok(tx: Transaction, own_hash: PolicyId) -> Bool {
  expect Some(out) =
    list.find(
      tx.outputs,
      fn(o) { assets.quantity_of(o.value, own_hash, config_token) == 1 },
    )
  expect InlineDatum(data) = out.datum
  expect cfg: ConfigDatum = data
  and {
    out.address.payment_credential == Script(own_hash),
    out.address.stake_credential == None,
    sane(cfg),
  }
}

/// Mint: exactly one "config" token, only in the transaction that spends the seed.
pub fn mint(seed: OutputReference, own_pid: PolicyId, tx: Transaction) -> Bool {
  and {
    spends(tx, seed),
    dict.to_pairs(assets.tokens(tx.mint, own_pid)) == [Pair(config_token, 1)],
    config_output_ok(tx, own_pid),
  }
}

/// Spend: enough cold keys signed; the token stays at the address with a sane datum.
pub fn spend(
  datum: ConfigDatum,
  own_ref: OutputReference,
  tx: Transaction,
) -> Bool {
  let input = own_input(tx, own_ref)
  expect Script(own_hash) = input.output.address.payment_credential
  let signatures = list.count(datum.cold_keys, fn(k) { signed_by(tx, k) })
  and {
    signatures >= datum.cold_threshold,
    // the token is never burned
    assets.tokens(tx.mint, own_hash) == dict.empty,
    config_output_ok(tx, own_hash),
  }
}
