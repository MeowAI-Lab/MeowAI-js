/**
 * Cryptographic Primitives re-exported from `@meowai/core` (UTF-16 JCS, HMAC, Ed25519, AES-256-GCM).
 */

export {
  Aes256GcmVaultCipher,
  b64urlDecode,
  b64urlEncode,
  canonicalizeJcs,
  type KeyRole,
  type PinnedKeyEntry,
  PinnedKeyRegistry,
  sha256JcsHex,
  signApprovalHmacArray,
  signDualAuthorityReceipt,
  type SignedExecutionReceipt,
  verifyApprovalHmacArray,
  verifyDualAuthorityReceipt,
} from "@meowai/core";
