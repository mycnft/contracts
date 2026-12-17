//// Tests: vault (metadata window), artist cards, gallery config.

use aiken/interval
use cardano/assets
use cardano/transaction.{Transaction}
use mycnft/logic/cards
use mycnft/logic/config
use mycnft/logic/vault
use mycnft/tests/fixtures.{
  artist_addr, artist_key, artist_key2, base_tx, buyer_addr, card_datum,
  card_value, cards_pid, cold1, cold2, cold3, config_datum, config_pid,
  config_ref, config_value, day, hot, now, oref, output, ref_value,
  sample_metadata, thief_key, user_value, vault_datum, vault_hash, vault_ref,
  wallet_input,
}
use mycnft/types.{
  CardDatum, ChangePayout, ChangeWallet, Cip68Datum, ConfigDatum,
  EnableRoyalty102, VaultExtra,
}
use aiken/primitive/bytearray
use mycnft/utils.{
  artist_id_of, config_token, label_500, royalty102_name, script_address,
}

// ---- Vault: edits in the 7-day window with the holder's consent --------------------

fn freeze() {
  now + 7 * day
}

fn new_meta() -> Data {
  let m: Data = [Pair("name", "Night Garden (fixed typo)")]
  m
}

fn vault_tx(new: Cip68Datum, keys: List<ByteArray>, with_holder: Bool, at: Int) {
  let holder =
    fixtures.input(oref(20, 0), fixtures.plain_output(buyer_addr(), user_value()))
  Transaction {
    ..base_tx(),
    validity_range: interval.between(at - 60000, at),
    inputs: [
      fixtures.input(vault_ref(), output(script_address(vault_hash), ref_value(), vault_datum(freeze()))),
      ..if with_holder {
        [holder]
      } else {
        []
      }
    ],
    reference_inputs: [config_ref()],
    outputs: [output(script_address(vault_hash), ref_value(), new)],
    extra_signatories: keys,
  }
}

fn edited() {
  Cip68Datum { ..vault_datum(freeze()), metadata: new_meta() }
}

fn vspend(tx) {
  vault.spend(config_pid, vault_datum(freeze()), vault_ref(), tx)
}

test vault_edit_in_window() {
  vspend(vault_tx(edited(), [hot, fixtures.buyer_key], True, now + day))
}

test attack_vault_edit_after_freeze() fail {
  vspend(vault_tx(edited(), [hot, fixtures.buyer_key], True, freeze() + 1))
}

test attack_vault_edit_without_holder() fail {
  vspend(vault_tx(edited(), [hot], False, now + day))
}

test attack_vault_edit_without_gallery() fail {
  vspend(vault_tx(edited(), [fixtures.buyer_key], True, now + day))
}

test attack_vault_extend_freeze() fail {
  let new = Cip68Datum { ..edited(), extra: VaultExtra { freeze_after: freeze() + 30 * day, schema: "mycnft/1" } }
  vspend(vault_tx(new, [hot, fixtures.buyer_key], True, now + day))
}

test attack_vault_take_token_out() fail {
  let tx = vault_tx(edited(), [hot, fixtures.buyer_key], True, now + day)
  let tx = Transaction { ..tx, outputs: [output(buyer_addr(), ref_value(), edited())] }
  vspend(tx)
}

test attack_vault_no_time_limit() fail {
  let tx = vault_tx(edited(), [hot, fixtures.buyer_key], True, now + day)
  vspend(Transaction { ..tx, validity_range: interval.everything })
}

// ---- Cards -------------------------------------------------------------------

fn reg_seed() {
  oref(30, 1)
}

fn new_card() -> CardDatum {
  CardDatum { ..card_datum(), artist_id: artist_id_of(reg_seed()) }
}

fn register_tx(card: CardDatum, keys: List<ByteArray>) {
  let id = artist_id_of(reg_seed())
  Transaction {
    ..base_tx(),
    inputs: [wallet_input(reg_seed(), artist_addr(), 10000000)],
    reference_inputs: [config_ref()],
    mint: assets.zero
      |> assets.add(cards_pid, id, 1)
      |> assets.add(card.policy_id, "", 1),
    outputs: [output(script_address(cards_pid), assets.from_lovelace(2000000) |> assets.add(cards_pid, id, 1), card)],
    extra_signatories: keys,
  }
}

test register_artist() {
  cards.mint(config_pid, reg_seed(), cards_pid, register_tx(new_card(), [artist_key, hot]))
}

test attack_register_without_gallery() fail {
  cards.mint(config_pid, reg_seed(), cards_pid, register_tx(new_card(), [artist_key]))
}

test attack_register_without_artist_wallet() fail {
  cards.mint(config_pid, reg_seed(), cards_pid, register_tx(new_card(), [hot]))
}

test attack_register_seed_not_spent() fail {
  let tx = Transaction { ..register_tx(new_card(), [artist_key, hot]), inputs: [] }
  cards.mint(config_pid, reg_seed(), cards_pid, tx)
}

fn card_ref_spend() {
  oref(901, 0)
}

fn card_change_tx(new: CardDatum, keys: List<ByteArray>) {
  Transaction {
    ..base_tx(),
    inputs: [fixtures.input(card_ref_spend(), output(script_address(cards_pid), card_value(), card_datum()))],
    reference_inputs: [config_ref()],
    outputs: [output(script_address(cards_pid), card_value(), new)],
    extra_signatories: keys,
  }
}

fn cspend(action, tx) {
  cards.spend(config_pid, card_datum(), action, card_ref_spend(), tx)
}

test artist_changes_wallet() {
  cspend(ChangeWallet, card_change_tx(CardDatum { ..card_datum(), wallet_key: artist_key2 }, [artist_key, artist_key2]))
}

test attack_gallery_changes_artist_wallet() fail {
  // hot key + all cold keys: still impossible (decision 15)
  cspend(ChangeWallet, card_change_tx(CardDatum { ..card_datum(), wallet_key: thief_key }, [hot, cold1, cold2, cold3, thief_key]))
}

test attack_wallet_change_new_key_not_signing() fail {
  cspend(ChangeWallet, card_change_tx(CardDatum { ..card_datum(), wallet_key: artist_key2 }, [artist_key]))
}

test artist_changes_payout() {
  cspend(ChangePayout, card_change_tx(CardDatum { ..card_datum(), payout: buyer_addr() }, [artist_key]))
}

test attack_payout_change_flips_royalty_flag() fail {
  cspend(ChangePayout, card_change_tx(CardDatum { ..card_datum(), payout: buyer_addr(), royalty102: True }, [artist_key]))
}

test enable_royalty102() {
  let tx = card_change_tx(CardDatum { ..card_datum(), royalty102: True }, [artist_key, hot])
  let tx = Transaction { ..tx, mint: assets.zero |> assets.add(fixtures.artist_pid, bytearray.concat(label_500, royalty102_name), 1) }
  cspend(EnableRoyalty102, tx)
}

test attack_register_without_cip27() fail {
  // no CIP-27 mint → the artist policy (which checks the card) did not run
  let tx = register_tx(new_card(), [artist_key, hot])
  let tx = Transaction { ..tx, mint: assets.zero |> assets.add(cards_pid, artist_id_of(reg_seed()), 1) }
  cards.mint(config_pid, reg_seed(), cards_pid, tx)
}

test attack_wallet_change_swaps_policy() fail {
  cspend(ChangeWallet, card_change_tx(CardDatum { ..card_datum(), wallet_key: artist_key2, policy_id: #"f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2" }, [artist_key, artist_key2]))
}

// ---- Config -------------------------------------------------------------------

fn config_change_tx(new: ConfigDatum, keys: List<ByteArray>) {
  Transaction {
    ..base_tx(),
    inputs: [config_ref()],
    outputs: [output(script_address(config_pid), config_value(), new)],
    extra_signatories: keys,
  }
}

fn new_hot() {
  ConfigDatum { ..config_datum(), hot_key: #"22222222222222222222222222222222222222222222222222222222" }
}

fn cfg_spend(tx) {
  config.spend(config_datum(), oref(900, 0), tx)
}

test new_hot_key_two_of_three() {
  cfg_spend(config_change_tx(new_hot(), [cold1, cold3]))
}

test attack_new_hot_key_one_cold() fail {
  cfg_spend(config_change_tx(new_hot(), [cold2]))
}

test attack_new_hot_key_by_hot_key() fail {
  // a thief with the server key cannot lock us out
  cfg_spend(config_change_tx(new_hot(), [hot, thief_key]))
}

test attack_config_duplicate_cold_keys() fail {
  // writing the same key three times would let one key rule alone
  let bad = ConfigDatum { ..config_datum(), cold_keys: [thief_key, thief_key, thief_key] }
  cfg_spend(config_change_tx(bad, [cold1, cold2]))
}

test create_config_once() {
  let seed = oref(40, 0)
  let tx =
    Transaction {
      ..base_tx(),
      inputs: [wallet_input(seed, artist_addr(), 5000000)],
      mint: assets.zero |> assets.add(config_pid, config_token, 1),
      outputs: [output(script_address(config_pid), config_value(), config_datum())],
    }
  config.mint(seed, config_pid, tx)
}

test attack_create_second_config() fail {
  let tx =
    Transaction {
      ..base_tx(),
      mint: assets.zero |> assets.add(config_pid, config_token, 1),
      outputs: [output(script_address(config_pid), config_value(), config_datum())],
    }
  config.mint(oref(40, 0), config_pid, tx)
}

test sample_metadata_used() {
  sample_metadata() != new_meta()
}
