// The Dojang Playground on GIWA Sepolia: the request the wallet signed, and the
// payAndIssueEAS() transaction the SAME key sent to the Playground faucet --
// the checks of ../dojang-playground, unchanged -- plus the constants its
// status statement must name.

use std;
use coinbase_libs::signed_message::signed_digest;
use coinbase_libs::ethereum::derive_address_from_pubkey;
use coinbase_libs::signed_tx::{parse_signed_tx, MAX_TX_LEN};

/// keccak256("dojang_playground"): the statement kind.
pub global CIRCUIT_TAG: [u8; 32] = [
    0x3e, 0x28, 0x69, 0xcc, 0xf9, 0x1d, 0x1b, 0xce, 0x22, 0xfb, 0x34, 0xa3, 0x24, 0xb4, 0x35, 0xf3,
    0x7e, 0xd3, 0x12, 0xbf, 0x71, 0x23, 0x47, 0x67, 0x82, 0x43, 0xe9, 0x98, 0xe3, 0x3f, 0xab, 0xfe,
];

/// The Playground's EAS schema on GIWA Sepolia (read on chain 2026-11-27).
pub global SCHEMA: [u8; 32] = [
    0x07, 0x2d, 0x75, 0xe1, 0x8b, 0x2b, 0xe4, 0xf8, 0x9a, 0x13, 0xa7, 0x14, 0x72, 0x40, 0x47, 0x74,
    0x81, 0xc4, 0xb5, 0x26, 0xd5, 0x79, 0x58, 0x02, 0xac, 0xba, 0x59, 0x04, 0x6b, 0x42, 0x6e, 0x08,
];

/// GIWAFaucetExtension, the Playground faucet: the issuance's target and the
/// EAS attester of what it issues (read on chain 2026-11-27).
/// 0x63CCe2b569A7bC35895ee24306c1512fefc06121
pub global ATTESTER: [u8; 20] = [
    0x63, 0xcc, 0xe2, 0xb5, 0x69, 0xa7, 0xbc, 0x35, 0x89, 0x5e, 0xe2, 0x43, 0x06, 0xc1, 0x51, 0x2f,
    0xef, 0xc0, 0x61, 0x21,
];

/// GIWA Sepolia.
global GIWA_SEPOLIA_CHAIN_ID: u64 = 91342;

/// payAndIssueEAS() -- 0xb19e5904. No arguments: the recipient is the sender.
global PAY_AND_ISSUE_SELECTOR: [u8; 4] = [0xb1, 0x9e, 0x59, 0x04];

pub global TX_MAX_LEN: u32 = MAX_TX_LEN;

/// The wallet signed THIS request, and the same key sent payAndIssueEAS() to
/// the faucet on GIWA Sepolia. Returns the digest the wallet signed.
pub fn check_request_and_tx(
    signal_hash: [u8; 32],
    domain_separator: [u8; 32],
    action_hash: [u8; 32],
    user_address: [u8; 20],
    user_signature: [u8; 64],
    user_pubkey_x: [u8; 32],
    user_pubkey_y: [u8; 32],
    raw_transaction: [u8; MAX_TX_LEN],
    tx_length: u32,
) -> [u8; 32] {
    let derived_user_address = derive_address_from_pubkey(user_pubkey_x, user_pubkey_y);
    assert(derived_user_address == user_address, "User pubkey does not match address");

    let message_hash = signed_digest(signal_hash, domain_separator, action_hash);
    let valid_user_sig = std::ecdsa_secp256k1::verify_signature(
        user_pubkey_x,
        user_pubkey_y,
        user_signature,
        message_hash,
    );
    assert(valid_user_sig, "Invalid user signature on the signed message");

    let tx = parse_signed_tx(raw_transaction, tx_length, GIWA_SEPOLIA_CHAIN_ID);
    let valid_tx_sig = std::ecdsa_secp256k1::verify_signature(
        user_pubkey_x,
        user_pubkey_y,
        tx.signature,
        tx.unsigned_hash,
    );
    assert(valid_tx_sig, "Issuance transaction was not signed by this wallet");
    assert(tx.to == ATTESTER, "Transaction is not to the Playground faucet");
    assert(tx.data_length == 4, "Calldata is not a bare payAndIssueEAS() call");
    assert(tx.selector == PAY_AND_ISSUE_SELECTOR, "Transaction does not call payAndIssueEAS()");

    message_hash
}
