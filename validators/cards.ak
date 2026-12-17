//// Artist cards. Parameter: the config policy id (gallery hot key lookup).
use cardano/assets.{PolicyId}
use cardano/script_context.{ScriptContext}
use cardano/transaction.{OutputReference, Transaction}
use mycnft/logic/cards as logic
use mycnft/types.{CardAction, CardDatum, CardMint, Register}

validator cards(config_pid: PolicyId) {
  mint(redeemer: CardMint, own_pid: PolicyId, tx: Transaction) {
    let Register { seed } = redeemer
    logic.mint(config_pid, seed, own_pid, tx)
  }

  spend(
    datum: Option<CardDatum>,
    redeemer: CardAction,
    own_ref: OutputReference,
    tx: Transaction,
  ) {
    expect Some(d) = datum
    logic.spend(config_pid, d, redeemer, own_ref, tx)
  }

  else(_ctx: ScriptContext) {
    fail
  }
}
