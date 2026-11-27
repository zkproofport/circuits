// giwa_attestation v2 (giwa-attestation-v2-android) -- GIWA KYC whose revocation AND expiry
// are bound by a signed status statement, signed by an Android phone (key attestation under Google's pinned roots, Remote Key Provisioning), through ../statement-signer verify_statement_android.
//
// The issuing transaction proves the attestation was once made. It stays
// provable after the attestation is revoked or expires (the Playground's
// expire 30 days after issue). So the app reads the record from GIWA Sepolia's
// EAS right before proving and, only if revocationTime == 0 and the expiry
// (if any) is later, has a key the circuit trusts sign a 233-byte statement
// saying so, bound to this wallet, this time, this request and this scope
// (../giwa-v2-libs/src/statement.nr). The verifier enforces that the public
// attested_at is recent. Decided 2026-11-27 (.omc/plans/giwa-dojang-statement-binding.md).
//
// The statement kind is keccak256("giwa_attestation"), the canonical id, not this
// package's name.

use oprf_nullifier_libs::{OprfAnswer, verify_oprf_nullifier};
use giwa_v2_libs::giwa_kyc::{check_request_and_tx, ATTESTER, CIRCUIT_TAG, SCHEMA};
use giwa_v2_libs::statement::{STATEMENT_LEN, check_status_statement};
use statement_signer::{
    AndroidChain, ATT_TBS_MAX_LEN, CA2_TBS_MAX_LEN, CA3_TBS_MAX_LEN, LEAF_TBS_MAX_LEN,
    verify_statement_android,
};

fn main(
    // ============ Public Inputs (giwa_attestation's, in its order) ============
    signal_hash: pub [u8; 32],
    domain_separator: pub [u8; 32],
    action_hash: pub [u8; 32],
    signer_list_merkle_root: pub [u8; 32],
    // The OPRF nullifier (../oprf-nullifier-libs): the hash of the OPRF key the
    // verifier pins for this proof type, the nullifier's domain and scope
    // (keccak256(string) mod p each), and the nullifier -- one per wallet per
    // (domain, scope) under that key, which nobody without the key can compute
    // from an address.
    oprf_key_hash: pub Field,
    domain: pub Field,
    scope: pub Field,
    nullifier: pub Field,
    // ============ Public Input (the statement's time) ============
    // When the signer saw the attestation unrevoked (unix seconds). The
    // verifier enforces freshness against its own clock.
    attested_at: pub u64,
    // ============ Private Inputs ============
    user_address: [u8; 20],
    user_signature: [u8; 64],
    user_pubkey_x: [u8; 32],
    user_pubkey_y: [u8; 32],
    raw_transaction: [u8; 300],
    tx_length: u32,
    coinbase_attester_pubkey_x: [u8; 32],
    coinbase_attester_pubkey_y: [u8; 32],
    coinbase_signer_merkle_proof: [[u8; 32]; 8],
    coinbase_signer_leaf_index: u32,
    merkle_proof_depth: u32,
    // The statement, and who signed it.
    client_data: [u8; STATEMENT_LEN],
    // P-256 r || s, s in low form: an Android key's SHA256withECDSA
    // signature over client_data, and the Android key attestation chain below
    // Google's pinned root that vouches for that key
    // (../statement-signer verify_statement_android).
    statement_sig: [u8; 64],
    ca2_tbs: [u8; CA2_TBS_MAX_LEN],
    ca2_tbs_len: u32,
    ca2_sig: [u8; 96],
    ca3_tbs: [u8; CA3_TBS_MAX_LEN],
    ca3_tbs_len: u32,
    ca3_sig: [u8; 96],
    att_tbs: [u8; ATT_TBS_MAX_LEN],
    att_tbs_len: u32,
    att_sig: [u8; 64],
    leaf_tbs: [u8; LEAF_TBS_MAX_LEN],
    leaf_tbs_len: u32,
    leaf_sig: [u8; 64],
    // The OPRF nodes' answer for this wallet's query, and the blinding factor
    // (private; ../oprf-nullifier-libs checks them).
    oprf_public_key_x: Field,
    oprf_public_key_y: Field,
    oprf_beta: Field,
    oprf_dlog_e: Field,
    oprf_dlog_s: Field,
    oprf_response_x: Field,
    oprf_response_y: Field,
) {
    // PARTS 1-2: this wallet signed THIS request; the issuing transaction (../giwa-v2-libs)
    let message_hash = check_request_and_tx(
        signal_hash,
        domain_separator,
        action_hash,
        signer_list_merkle_root,
        user_address,
        user_signature,
        user_pubkey_x,
        user_pubkey_y,
        raw_transaction,
        tx_length,
        coinbase_attester_pubkey_x,
        coinbase_attester_pubkey_y,
        coinbase_signer_merkle_proof,
        coinbase_signer_leaf_index,
        merkle_proof_depth,
    );

    // PART 3: an Android phone running our app said, at attested_at, that
    //         this wallet's attestation was neither revoked nor expired
    check_status_statement(
        client_data,
        CIRCUIT_TAG,
        SCHEMA,
        ATTESTER,
        user_address,
        attested_at,
        message_hash,
        scope.to_be_bytes::<32>(),
    );
    verify_statement_android(
        client_data,
        statement_sig,
        AndroidChain {
            ca2_tbs,
            ca2_tbs_len,
            ca2_sig,
            ca3_tbs,
            ca3_tbs_len,
            ca3_sig,
            att_tbs,
            att_tbs_len,
            att_sig,
            leaf_tbs,
            leaf_tbs_len,
            leaf_sig,
        },
        attested_at,
    );

    // PART 4: one nullifier per wallet per (domain, scope), from the OPRF
    verify_oprf_nullifier(
        user_address,
        domain,
        scope,
        oprf_key_hash,
        nullifier,
        OprfAnswer {
            public_key_x: oprf_public_key_x,
            public_key_y: oprf_public_key_y,
            beta: oprf_beta,
            dlog_e: oprf_dlog_e,
            dlog_s: oprf_dlog_s,
            response_x: oprf_response_x,
            response_y: oprf_response_y,
        },
    );
}
