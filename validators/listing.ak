//// Listing contract — shared by all artists ("shop of the first sale").
use aiken/crypto.{ScriptHash}
use cardano/assets.{PolicyId}
use cardano/script_context.{ScriptContext}
use cardano/transaction.{OutputReference, Transaction}
use mycnft/logic/listing.{ListingParams} as logic
use mycnft/types.{ListingAction, ListingDatum}

validator listing(
  config_pid: PolicyId,
  cards_pid: PolicyId,
  vault_hash: ScriptHash,
) {
  spend(
    datum: Option<ListingDatum>,
    redeemer: ListingAction,
    own_ref: OutputReference,
    tx: Transaction,
  ) {
    expect Some(d) = datum
    logic.spend(
      ListingParams { config_pid, cards_pid, vault_hash },
      d,
      redeemer,
      own_ref,
      tx,
    )
  }

  else(_ctx: ScriptContext) {
    fail
  }
}
