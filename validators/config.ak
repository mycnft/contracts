//// Gallery config token (one-shot). Parameter: the seed UTxO spent at creation.
use cardano/assets.{PolicyId}
use cardano/script_context.{ScriptContext}
use cardano/transaction.{OutputReference, Transaction}
use mycnft/logic/config as logic
use mycnft/types.{ConfigAction, ConfigDatum, ConfigMint}

validator config(seed: OutputReference) {
  mint(_redeemer: ConfigMint, own_pid: PolicyId, tx: Transaction) {
    logic.mint(seed, own_pid, tx)
  }

  spend(
    datum: Option<ConfigDatum>,
    _redeemer: ConfigAction,
    own_ref: OutputReference,
    tx: Transaction,
  ) {
    expect Some(d) = datum
    logic.spend(d, own_ref, tx)
  }

  else(_ctx: ScriptContext) {
    fail
  }
}
