//// Vault of (100) reference tokens — shared by all artists.
use cardano/assets.{PolicyId}
use cardano/script_context.{ScriptContext}
use cardano/transaction.{OutputReference, Transaction}
use mycnft/logic/vault as logic
use mycnft/types.{Cip68Datum, VaultAction}

validator vault(config_pid: PolicyId) {
  spend(
    datum: Option<Cip68Datum>,
    _redeemer: VaultAction,
    own_ref: OutputReference,
    tx: Transaction,
  ) {
    expect Some(d) = datum
    logic.spend(config_pid, d, own_ref, tx)
  }

  else(_ctx: ScriptContext) {
    fail
  }
}
