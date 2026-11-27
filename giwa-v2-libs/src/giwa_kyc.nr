// GIWA KYC on GIWA Sepolia: the request the wallet signed, and the
// attestAccount(wallet) transaction the GIWA attester sent -- the checks of
// ../giwa-attestation, unchanged -- plus the constants its status statement
// must name.

use std;
use keccak256::keccak256;
use coinbase_libs::eip1559_tx_parser;
use coinbase_libs::merkle;
use coinbase_libs::signed_message::signed_digest;
use coinbase_libs::ethereum::derive_address_from_pubkey;

/// keccak256("giwa_attestation"): the statement kind.
pub global CIRCUIT_TAG: [u8; 32] = [
    0xbb, 0xe9, 0xbf, 0x6a, 0x49, 0x13, 0xc0, 0xc3, 0x02, 0xcb, 0x2a, 0x16, 0x28, 0x8d, 0xcc, 0x91,
    0x73, 0x08, 0xee, 0x9a, 0x2a, 0xc3, 0x7b, 0xb6, 0xc8, 0x23, 0xb8, 0x60, 0xe1, 0x5c, 0x79, 0x13,
];

/// The GIWA Verified Account schema on GIWA Sepolia.
pub global SCHEMA: [u8; 32] = [
    0xbd, 0xa8, 0xdd, 0x64, 0xef, 0xa4, 0xc5, 0x37, 0x51, 0x4c, 0xfe, 0x4c, 0x96, 0xab, 0x5d, 0x5f,
    0x14, 0xa8, 0xec, 0x0c, 0x91, 0x05, 0xb7, 0x99, 0xb4, 0x7a, 0x01, 0x0e, 0x89, 0xc0, 0xc7, 0x2d,
];

/// MockGiwaAttester on GIWA Sepolia: the attestAccount target, and the EAS
/// attester of what it issues (read on chain 2026-11-27).
/// 0x6646d970499BBeD728636823A5A7e551E811b414
pub global ATTESTER: [u8; 20] = [
    0x66, 0x46, 0xd9, 0x70, 0x49, 0x9b, 0xbe, 0xd7, 0x28, 0x63, 0x68, 0x23, 0xa5, 0xa7, 0xe5, 0x51,
    0xe8, 0x11, 0xb4, 0x14,
];

/// "attestAccount(address)" -- 0x56feed5e
global ATTEST_ACCOUNT_SELECTOR: [u8; 4] = [0x56, 0xfe, 0xed, 0x5e];

/// The wallet signed THIS request, and the attester sent attestAccount(this
/// wallet) in a transaction signed by a key in the dApp's attester list.
/// Returns the digest the wallet signed (the statement must name it).
pub fn check_request_and_tx(
    signal_hash: [u8; 32],
    domain_separator: [u8; 32],
    action_hash: [u8; 32],
    signer_list_merkle_root: [u8; 32],
    user_address: [u8; 20],
    user_signature: [u8; 64],
    user_pubkey_x: [u8; 32],
    user_pubkey_y: [u8; 32],
    raw_transaction: [u8; 300],
    tx_length: u32,
    attester_pubkey_x: [u8; 32],
    attester_pubkey_y: [u8; 32],
    signer_merkle_proof: [[u8; 32]; 8],
    signer_leaf_index: u32,
    merkle_proof_depth: u32,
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

    let unsigned_tx_hash = eip1559_tx_parser::create_unsigned_tx_hash(raw_transaction, tx_length);
    let tx_signature = eip1559_tx_parser::extract_signature_from_tx(raw_transaction);
    let mut attester_signature: [u8; 64] = [0; 64];
    for i in 0..64 {
        attester_signature[i] = tx_signature[i];
    }
    let valid_attester_sig = std::ecdsa_secp256k1::verify_signature(
        attester_pubkey_x,
        attester_pubkey_y,
        attester_signature,
        unsigned_tx_hash,
    );
    assert(valid_attester_sig, "Invalid TX signature");

    let derived_signer_address = derive_address_from_pubkey(attester_pubkey_x, attester_pubkey_y);
    let leaf_hash = keccak256(derived_signer_address, 20);
    let calculated_root = merkle::verify_merkle_proof(
        leaf_hash,
        signer_leaf_index,
        signer_merkle_proof,
        merkle_proof_depth,
    );
    assert(calculated_root == signer_list_merkle_root, "Signer not in valid list");

    let to_address = eip1559_tx_parser::extract_to_address(raw_transaction);
    assert(to_address == ATTESTER, "TX sent to wrong contract");
    let calldata = eip1559_tx_parser::extract_calldata(raw_transaction);
    let mut selector: [u8; 4] = [0; 4];
    for i in 0..4 {
        selector[i] = calldata[i];
    }
    assert(selector == ATTEST_ACCOUNT_SELECTOR, "Invalid function selector");
    let calldata_address = eip1559_tx_parser::extract_address_from_calldata(calldata);
    assert(calldata_address == user_address, "Calldata address does not match user_address");

    message_hash
}
