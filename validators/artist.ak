//// Artist minting policy — one per artist (different artist_id → different Policy ID).
use aiken/crypto.{ScriptHash}
use cardano/assets.{PolicyId}
use cardano/script_context.{ScriptContext}
use cardano/transaction.{Transaction}
use mycnft/logic/artist.{ArtistParams} as logic
use mycnft/types.{ArtistMint}

validator artist(
  artist_id: ByteArray,
  config_pid: PolicyId,
  cards_pid: PolicyId,
  listing_hash: ScriptHash,
  vault_hash: ScriptHash,
) {
  mint(redeemer: ArtistMint, own_pid: PolicyId, tx: Transaction) {
    logic.mint(
      ArtistParams { artist_id, config_pid, cards_pid, listing_hash, vault_hash },
      redeemer,
      own_pid,
      tx,
    )
  }

  else(_ctx: ScriptContext) {
    fail
  }
}
