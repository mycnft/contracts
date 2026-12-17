//// MyCNFT — shared helpers and constants.

use aiken/cbor
use aiken/collection/list
use aiken/crypto.{ScriptHash, VerificationKeyHash, blake2b_224, blake2b_256}
use aiken/interval.{Finite}
use aiken/primitive/bytearray
use cardano/address.{
  Address, Inline, PaymentCredential, Script, VerificationKey,
}
use cardano/assets.{AssetName, PolicyId}
use cardano/transaction.{InlineDatum, Input, Output, OutputReference, Transaction}
use mycnft/types.{CardDatum, ConfigDatum}

// CIP-67 labels (4 bytes in front of the 28-byte body).
pub const label_100: ByteArray = #"000643b0"

pub const label_222: ByteArray = #"000de140"

pub const label_500: ByteArray = #"001f4d70"

/// Our own label for the listing token: "MLST".
pub const label_listing: ByteArray = #"4d4c5354"

pub const config_token: AssetName = "config"

pub const royalty102_name: ByteArray = "Royalty"

/// The longest window between a purchase and the metadata freeze: 14 days.
pub const max_freeze_window: Int = 1209600000

/// Body = <slug, 0..11 bytes> "_" <16 raw hash bytes> (128 bits, review M2).
pub const suffix_len: Int = 17

/// CIP-68 datum version and our schema tag in `extra` (review L3).
pub const cip68_version: Int = 1

pub const schema_tag: ByteArray = "mycnft/1"

/// Purchase transactions may be valid for at most 1 day (review L4).
pub const max_validity: Int = 86400000

pub const max_body_len: Int = 28

// ---------------------------------------------------------------------------
// Transaction queries
// ---------------------------------------------------------------------------

pub fn signed_by(tx: Transaction, key: VerificationKeyHash) -> Bool {
  list.has(tx.extra_signatories, key)
}

pub fn spends(tx: Transaction, ref: OutputReference) -> Bool {
  list.any(tx.inputs, fn(i) { i.output_reference == ref })
}

pub fn own_input(tx: Transaction, ref: OutputReference) -> Input {
  expect Some(i) = list.find(tx.inputs, fn(i) { i.output_reference == ref })
  i
}

/// How many inputs sit at this script (any stake part).
pub fn count_script_inputs(tx: Transaction, hash: ScriptHash) -> Int {
  list.count(
    tx.inputs,
    fn(i) { i.output.address.payment_credential == Script(hash) },
  )
}

pub fn script_address(hash: ScriptHash) -> Address {
  address.from_script(hash)
}

/// Total lovelace paid to an exact address in outputs tagged with
/// `tag` (inline datum = the spent listing's OutputReference). The tag stops
/// one output from satisfying two contracts at once (review M3).
pub fn paid_to(tx: Transaction, to: Address, tag: OutputReference) -> Int {
  let tag_data: Data = tag
  list.foldl(
    tx.outputs,
    0,
    fn(o, acc) {
      if o.address == to && o.datum == InlineDatum(tag_data) {
        acc + assets.lovelace_of(o.value)
      } else {
        acc
      }
    },
  )
}

/// The transaction must end at a known time (finite upper bound).
pub fn upper_bound(tx: Transaction) -> Int {
  expect Finite(ub) = tx.validity_range.upper_bound.bound_type
  ub
}

/// Finite and short validity window: returns the upper bound (review L4).
pub fn short_window_end(tx: Transaction) -> Int {
  expect Finite(lb) = tx.validity_range.lower_bound.bound_type
  expect Finite(ub) = tx.validity_range.upper_bound.bound_type
  expect ub - lb <= max_validity
  ub
}

// ---------------------------------------------------------------------------
// Gallery config and artist cards
// ---------------------------------------------------------------------------

/// Config datum from the reference input holding the unique config token.
pub fn gallery_config(tx: Transaction, config_pid: PolicyId) -> ConfigDatum {
  expect Some(i) =
    list.find(
      tx.reference_inputs,
      fn(i) { assets.quantity_of(i.output.value, config_pid, config_token) == 1 },
    )
  expect InlineDatum(data) = i.output.datum
  expect cfg: ConfigDatum = data
  cfg
}

/// The gallery hot key signed. False (not an error) when the config
/// reference input is missing.
pub fn gallery_signed(tx: Transaction, config_pid: PolicyId) -> Bool {
  let has_config =
    list.any(
      tx.reference_inputs,
      fn(i) { assets.quantity_of(i.output.value, config_pid, config_token) == 1 },
    )
  has_config && signed_by(tx, gallery_config(tx, config_pid).hot_key)
}

/// Card datum of an artist from a list of inputs (reference or spent).
pub fn find_card(
  utxos: List<Input>,
  cards_pid: PolicyId,
  artist_id: ByteArray,
) -> Option<CardDatum> {
  when
    list.find(
      utxos,
      fn(i) { assets.quantity_of(i.output.value, cards_pid, artist_id) == 1 },
    )
  is {
    Some(i) ->
      when i.output.datum is {
        InlineDatum(data) -> {
          expect card: CardDatum = data
          Some(card)
        }
        _ -> None
      }
    None -> None
  }
}

/// The artist signed, according to their card (reference input).
pub fn artist_signed(
  tx: Transaction,
  cards_pid: PolicyId,
  artist_id: ByteArray,
) -> Bool {
  when find_card(tx.reference_inputs, cards_pid, artist_id) is {
    Some(card) -> signed_by(tx, card.wallet_key)
    None -> False
  }
}

/// The card (reference input) belongs to this artist AND this policy
/// (rejects listings made by forged policy instances — review L2).
pub fn card_for_policy(
  tx: Transaction,
  cards_pid: PolicyId,
  artist_id: ByteArray,
  policy_id: PolicyId,
) -> Option<CardDatum> {
  when find_card(tx.reference_inputs, cards_pid, artist_id) is {
    Some(card) ->
      if card.policy_id == policy_id {
        Some(card)
      } else {
        None
      }
    None -> None
  }
}

// ---------------------------------------------------------------------------
// Names
// ---------------------------------------------------------------------------

/// artist_id = blake2b-224 of the CBOR of the registration seed.
pub fn artist_id_of(seed: OutputReference) -> ByteArray {
  let d: Data = seed
  blake2b_224(cbor.serialise(d))
}

/// First 16 raw bytes (128 bits) of blake2b-256(seed). Raw, not hex: a
/// 64-bit suffix could be ground into a collision (review M2).
pub fn seed_suffix(seed: OutputReference) -> ByteArray {
  let d: Data = seed
  d
    |> cbor.serialise
    |> blake2b_256
    |> bytearray.take(16)
}

/// body = <slug 0..11 bytes> "_" <seed_suffix>; the slug is not checked.
pub fn valid_body(body: ByteArray, seed: OutputReference) -> Bool {
  let n = bytearray.length(body)
  and {
    n >= suffix_len,
    n <= max_body_len,
    bytearray.drop(body, n - suffix_len) == bytearray.concat(
      "_",
      seed_suffix(seed),
    ),
  }
}

pub fn listing_name(body: ByteArray) -> AssetName {
  bytearray.concat(label_listing, body)
}

pub fn ref_name(body: ByteArray) -> AssetName {
  bytearray.concat(label_100, body)
}

pub fn user_name(body: ByteArray) -> AssetName {
  bytearray.concat(label_222, body)
}

/// Hash of the CIP-68 metadata field, as recorded in the listing.
pub fn metadata_hash(metadata: Data) -> ByteArray {
  blake2b_256(cbor.serialise(metadata))
}

/// Find exactly the output at `addr` that carries (policy, name).
pub fn output_with(
  tx: Transaction,
  addr: Address,
  policy: PolicyId,
  name: AssetName,
) -> Option<Output> {
  list.find(
    tx.outputs,
    fn(o) {
      o.address == addr && assets.quantity_of(o.value, policy, name) == 1
    },
  )
}

/// v0.3 (review round 2, I4): an address the ledger can actually pay to —
/// 28-byte payment hash, and no stake part or an inline 28-byte one
/// (stake pointers are not accepted).
pub fn valid_address(a: Address) -> Bool {
  let hash_ok =
    fn(c: PaymentCredential) {
      when c is {
        VerificationKey(h) -> bytearray.length(h) == 28
        Script(h) -> bytearray.length(h) == 28
      }
    }
  hash_ok(a.payment_credential) && when a.stake_credential is {
    None -> True
    Some(Inline(c)) -> hash_ok(c)
    Some(_) -> False
  }
}
