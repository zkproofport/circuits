// Binance Account Bound Token (BABT) on BNB Smart Chain: the request the
// wallet signed, and the attest(wallet) transaction a Binance operator sent to
// the token contract -- plus the constants its holding statement must name.

use std;
use keccak256::keccak256;
use coinbase_libs::merkle;
use coinbase_libs::signed_message::signed_digest;
use coinbase_libs::signed_tx::{parse_signed_tx, MAX_TX_LEN, SignedTx};
use coinbase_libs::ethereum::derive_address_from_pubkey;

/// keccak256("binance_attestation"): the statement kind.
pub global CIRCUIT_TAG: [u8; 32] = [
    0x93, 0x7e, 0x73, 0x32, 0xee, 0x86, 0xd2, 0x26, 0x11, 0x1b, 0xc2, 0x5c, 0xe1, 0x99, 0x8d, 0x09,
    0x6a, 0x62, 0xb6, 0xda, 0xf4, 0xf9, 0x3e, 0x3f, 0x87, 0x47, 0x78, 0x84, 0xaa, 0x98, 0x8f, 0x5f,
];

/// BNB Smart Chain mainnet.
pub global BSC_CHAIN_ID: u64 = 56;

/// The BABT contract (proxy), developers.binance.com/docs/babt/apis-spec:
/// 0x2B09d47D550061f995A3b5C6F0Fd58005215D7c8
pub global BABT: [u8; 20] = [
    0x2b, 0x09, 0xd4, 0x7d, 0x55, 0x00, 0x61, 0xf9, 0x95, 0xa3, 0xb5, 0xc6, 0xf0, 0xfd, 0x58, 0x00,
    0x52, 0x15, 0xd7, 0xc8,
];

/// "attest(address)" -- 0xeb31403f. batchAttest(address[]) is another shape
/// and is refused.
global ATTEST_SELECTOR: [u8; 4] = [0xeb, 0x31, 0x40, 0x3f];
/// The selector and one ABI-encoded address.
global ATTEST_CALL_LEN: u32 = 36;

pub global TX_MAX_LEN: u32 = MAX_TX_LEN;

/// The issuing transaction alone: `issuer` signed attest(`wallet`) to the BABT
/// contract on BNB Smart Chain.
pub fn check_mint_tx(
    wallet: [u8; 20],
    raw_transaction: [u8; MAX_TX_LEN],
    tx_length: u32,
    issuer_pubkey_x: [u8; 32],
    issuer_pubkey_y: [u8; 32],
) {
    let tx: SignedTx<ATTEST_CALL_LEN> = parse_signed_tx(raw_transaction, tx_length, BSC_CHAIN_ID);
    let valid_tx_sig = std::ecdsa_secp256k1::verify_signature(
        issuer_pubkey_x,
        issuer_pubkey_y,
        tx.signature,
        tx.unsigned_hash,
    );
    assert(valid_tx_sig, "Mint transaction was not signed by this issuer key");
    assert(tx.to == BABT, "Mint transaction is not to the BABT contract");
    let mut selector: [u8; 4] = [0; 4];
    for i in 0..4 {
        selector[i] = tx.calldata[i];
    }
    assert(selector == ATTEST_SELECTOR, "Mint transaction does not call attest(address)");
    assert(tx.data_length == ATTEST_CALL_LEN, "Calldata is not a bare attest(address) call");
    let mut padding: u32 = 0;
    for i in 4..16 {
        padding += tx.calldata[i] as u32;
    }
    assert(padding == 0, "Mint address has nonzero padding");
    let mut minted_to: [u8; 20] = [0; 20];
    for i in 0..20 {
        minted_to[i] = tx.calldata[16 + i];
    }
    assert(minted_to == wallet, "BABT was minted to another wallet");
}

/// The wallet signed THIS request, and an issuer key in the public signer list
/// sent attest(this wallet). Returns the digest the wallet signed (the
/// statement must name it).
pub fn check_request_and_tx(
    signal_hash: [u8; 32],
    domain_separator: [u8; 32],
    action_hash: [u8; 32],
    signer_list_merkle_root: [u8; 32],
    user_address: [u8; 20],
    user_signature: [u8; 64],
    user_pubkey_x: [u8; 32],
    user_pubkey_y: [u8; 32],
    raw_transaction: [u8; MAX_TX_LEN],
    tx_length: u32,
    issuer_pubkey_x: [u8; 32],
    issuer_pubkey_y: [u8; 32],
    issuer_merkle_proof: [[u8; 32]; 8],
    issuer_leaf_index: u32,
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

    check_mint_tx(user_address, raw_transaction, tx_length, issuer_pubkey_x, issuer_pubkey_y);

    let issuer = derive_address_from_pubkey(issuer_pubkey_x, issuer_pubkey_y);
    let calculated_root = merkle::verify_merkle_proof(
        keccak256(issuer, 20),
        issuer_leaf_index,
        issuer_merkle_proof,
        merkle_proof_depth,
    );
    assert(calculated_root == signer_list_merkle_root, "Signer not in valid list");

    message_hash
}
