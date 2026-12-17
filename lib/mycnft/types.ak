//// MyCNFT — on-chain data types (datums and redeemers).

use aiken/crypto.{VerificationKeyHash}
use cardano/address.{Address}
use cardano/assets.{PolicyId}
use cardano/transaction.{OutputReference}

// ---------------------------------------------------------------------------
// Datums
// ---------------------------------------------------------------------------

/// "MyCNFT Config" — the single gallery settings token.
/// hot_key   — the server key: approves listings, cancels listings, edits
///             metadata inside the post-sale edit window (0–14 days, set per
///             sale; with the holder's consent).
/// cold_keys — offline keys; any `cold_threshold` of them can rewrite this
///             datum (new hot key, replace a lost cold key). 2 of 3 on mainnet.
pub type ConfigDatum {
  hot_key: VerificationKeyHash,
  cold_keys: List<VerificationKeyHash>,
  cold_threshold: Int,
}

/// Artist card — one per artist, token name = artist_id.
/// Only the artist (wallet_key) can change it; the gallery has no say.
/// policy_id — the artist's own minting policy; verified on-chain at
/// registration (the CIP-27 mint under it must run and checks it), so a
/// forged policy instance can never act as this artist (review L2).
/// payout — every new listing must pay here (review M1).
pub type CardDatum {
  artist_id: ByteArray,
  policy_id: PolicyId,
  wallet_key: VerificationKeyHash,
  payout: Address,
  royalty102: Bool,
}

/// A listing — the "offer to sell" kept at the listing address next to the
/// listing token (label MLST + body).
/// price       — what the buyer pays (informational for wallets / the site).
/// artist_min  — guaranteed payout to the artist = price − (100) deposit −
///               network fee cap. The contract enforces only this floor.
pub type ListingDatum {
  artist_id: ByteArray,
  policy_id: PolicyId,
  body: ByteArray,
  price: Int,
  artist_min: Int,
  payout: Address,
  metadata_hash: ByteArray,
  paused: Bool,
}

/// Our part of the CIP-68 `extra` field.
pub type VaultExtra {
  freeze_after: Int,
  schema: ByteArray,
}

/// CIP-68 reference datum: #6.121([metadata, version, extra]).
pub type Cip68Datum {
  metadata: Data,
  version: Int,
  extra: VaultExtra,
}

// ---------------------------------------------------------------------------
// Redeemers
// ---------------------------------------------------------------------------

pub type ConfigMint {
  CreateConfig
}

pub type ConfigAction {
  UpdateConfig
}

pub type CardMint {
  Register { seed: OutputReference }
}

pub type CardAction {
  ChangeWallet
  ChangePayout
  EnableRoyalty102
}

pub type ArtistMint {
  /// New listings (one or a batch); one seed per listing.
  MintListings { seeds: List<OutputReference> }
  /// First sale: burn the listing token, mint (100) + (222).
  MintPurchase { body: ByteArray }
  /// Listing cancelled (artist or gallery): burn the listing token.
  BurnListing { body: ByteArray }
  /// The holder burns their own (222) tokens.
  BurnUser
  /// CIP-27 royalty token — only in the registration transaction.
  MintRoyalty27
  /// CIP-102 royalty token (500) — once, later, if ever needed.
  MintRoyalty102
}

pub type ListingAction {
  Purchase
  Pause { paused: Bool }
  Reprice { price: Int, artist_min: Int }
  Repoint { payout: Address }
  Remeta { metadata_hash: ByteArray, artist_min: Int }
  Cancel
}

pub type VaultAction {
  UpdateMetadata
}
