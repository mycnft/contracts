//// Test fixtures: keys, script hashes, inputs and a base transaction.

use aiken/collection/list
use aiken/interval
use aiken/primitive/bytearray
use cardano/address.{Address}
use cardano/assets.{Value}
use cardano/transaction.{
  InlineDatum, Input, NoDatum, Output, OutputReference, Transaction,
}
use mycnft/types.{
  CardDatum, Cip68Datum, ConfigDatum, ListingDatum, VaultExtra,
}
use mycnft/utils.{
  config_token, listing_name, metadata_hash, ref_name, script_address,
  seed_suffix, user_name,
}

// ---- keys (28 bytes) and ids ----------------------------------------------

pub fn key(n: Int) -> ByteArray {
  bytearray.from_int_big_endian(n, 28)
}

pub fn txid(n: Int) -> ByteArray {
  bytearray.from_int_big_endian(n, 32)
}

pub fn oref(n: Int, ix: Int) -> OutputReference {
  OutputReference { transaction_id: txid(n), output_index: ix }
}

pub const hot = #"11111111111111111111111111111111111111111111111111111111"

pub const cold1 = #"c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1"

pub const cold2 = #"c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2"

pub const cold3 = #"c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3"

pub const artist_key = #"a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"

pub const artist_key2 = #"a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2"

pub const buyer_key = #"b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1"

pub const thief_key = #"dededededededededededededededededededededededededededede"

pub const config_pid = #"0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c"

pub const cards_pid = #"cacacacacacacacacacacacacacacacacacacacacacacacacacacaca"

pub const listing_hash = #"1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e"

pub const vault_hash = #"7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a"

pub const artist_pid = #"aaaa0000aaaa0000aaaa0000aaaa0000aaaa0000aaaa0000aaaa0000"

pub const artist_id = #"1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d"

pub fn artist_addr() -> Address {
  address.from_verification_key(artist_key)
}

pub fn gallery_addr() -> Address {
  address.from_verification_key(hot)
}

pub fn buyer_addr() -> Address {
  address.from_verification_key(buyer_key)
}

pub fn thief_addr() -> Address {
  address.from_verification_key(thief_key)
}

pub fn ada(n: Int) -> Value {
  assets.from_lovelace(n * 1000000)
}

// ---- generic inputs / outputs ---------------------------------------------

pub fn output(addr: Address, value: Value, datum: Data) -> Output {
  Output { address: addr, value, datum: InlineDatum(datum), reference_script: None }
}

pub fn plain_output(addr: Address, value: Value) -> Output {
  Output { address: addr, value, datum: NoDatum, reference_script: None }
}

pub fn input(ref: OutputReference, out: Output) -> Input {
  Input { output_reference: ref, output: out }
}

/// A wallet input (e.g. the buyer's ADA, or a seed).
pub fn wallet_input(ref: OutputReference, addr: Address, lovelace: Int) -> Input {
  input(ref, plain_output(addr, assets.from_lovelace(lovelace)))
}

// ---- gallery config and artist card (reference inputs) ---------------------

pub fn config_datum() -> ConfigDatum {
  ConfigDatum { hot_key: hot, cold_keys: [cold1, cold2, cold3], cold_threshold: 2 }
}

pub fn config_value() -> Value {
  ada(2) |> assets.add(config_pid, config_token, 1)
}

pub fn config_ref() -> Input {
  input(
    oref(900, 0),
    output(script_address(config_pid), config_value(), config_datum()),
  )
}

pub fn card_datum() -> CardDatum {
  CardDatum {
    artist_id,
    policy_id: artist_pid,
    wallet_key: artist_key,
    payout: artist_addr(),
    royalty102: False,
  }
}

pub fn card_value() -> Value {
  ada(2) |> assets.add(cards_pid, artist_id, 1)
}

pub fn card_ref() -> Input {
  input(oref(901, 0), output(script_address(cards_pid), card_value(), card_datum()))
}

// ---- metadata / listing ----------------------------------------------------

pub fn sample_metadata() -> Data {
  let m: Data = [Pair("name", "Night Garden"), Pair("image", "ipfs://bafy...")]
  m
}

pub const now = 1767225600000

pub const day = 86400000

pub fn vault_datum(freeze_after: Int) -> Cip68Datum {
  Cip68Datum {
    metadata: sample_metadata(),
    version: 1,
    extra: VaultExtra { freeze_after, schema: "mycnft/1" },
  }
}

/// Body for a seed: "NightGarden_" + 16 hex.
pub fn body_for(seed: OutputReference) -> ByteArray {
  bytearray.concat("NightGarden_", seed_suffix(seed))
}

pub fn listing_seed() -> OutputReference {
  oref(1, 0)
}

pub fn listing_body() -> ByteArray {
  body_for(listing_seed())
}

pub fn listing_datum() -> ListingDatum {
  ListingDatum {
    artist_id,
    policy_id: artist_pid,
    body: listing_body(),
    price: 25000000,
    artist_min: 19700000,
    payout: artist_addr(),
    metadata_hash: metadata_hash(sample_metadata()),
    paused: False,
  }
}

pub fn listing_value() -> Value {
  assets.from_lovelace(1800000)
    |> assets.add(artist_pid, listing_name(listing_body()), 1)
}

pub fn listing_ref() -> OutputReference {
  oref(500, 0)
}

pub fn listing_input_with(d: ListingDatum) -> Input {
  input(listing_ref(), output(script_address(listing_hash), listing_value(), d))
}

pub fn listing_input() -> Input {
  listing_input_with(listing_datum())
}

// ---- vault -----------------------------------------------------------------

pub fn vault_ref() -> OutputReference {
  oref(600, 0)
}

pub fn ref_value() -> Value {
  assets.from_lovelace(4500000)
    |> assets.add(artist_pid, ref_name(listing_body()), 1)
}

pub fn user_value() -> Value {
  assets.from_lovelace(1500000)
    |> assets.add(artist_pid, user_name(listing_body()), 1)
}

// ---- base transaction --------------------------------------------------------

pub fn base_tx() -> Transaction {
  Transaction {
    ..transaction.placeholder,
    validity_range: interval.between(now - 60000, now + 600000),
  }
}

pub fn signers(tx: Transaction, keys: List<ByteArray>) -> Transaction {
  Transaction { ..tx, extra_signatories: keys }
}

pub fn has(xs: List<a>, x: a) -> Bool {
  list.has(xs, x)
}

/// Payment to the artist tagged with the spent listing (anti double satisfaction).
pub fn tagged_output(addr: Address, lovelace: Int, tag: OutputReference) -> Output {
  let t: Data = tag
  output(addr, assets.from_lovelace(lovelace), t)
}
