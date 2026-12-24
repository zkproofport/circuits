// binance_attestation -- Binance KYC, proven from the Binance Account Bound
// Token (BABT) on BNB Smart Chain, with the token still held.
//
// Binance mints one BABT to the wallet of a user who completed identity
// verification: an operator key sends attest(wallet) to the token contract.
// That transaction stays provable after the token is revoked or burned, so the
// app reads the contract right before proving and, only if the wallet holds
// one, has a key the circuit trusts (Apple App Attest, or the server;
// ../statement-signer verify_statement) sign a 201-byte statement saying so,
// bound to this wallet, this time, this request and this scope
// (../binance-libs/src/statement.nr). The verifier enforces that the public
// attested_at is recent.
//
// The operator keys are a public Merkle root, as in giwa_attestation: the
// verifier decides which list it accepts. The nullifier is one per WALLET: a
// person can revoke the token and mint it again to another wallet.

use oprf_nullifier_libs::{OprfAnswer, verify_oprf_nullifier};
use binance_libs::babt::{check_request_and_tx, BABT, BSC_CHAIN_ID, CIRCUIT_TAG, TX_MAX_LEN};
use binance_libs::statement::{STATEMENT_LEN, check_holding_statement};
use statement_signer::{
    ASSERT_AUTH_DATA_MAX_LEN, ATT_AUTH_DATA_MAX_LEN, CREDENTIAL_TBS_MAX_LEN, SignerChain,
    verify_statement,
};

fn main(
    // ============ Public Inputs (giwa_attestation v2's, in its order) ============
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
    // When the signer saw the wallet holding the token (unix seconds). The
    // verifier enforces freshness against its own clock.
    attested_at: pub u64,

    // ============ Private Inputs ============
    user_address: [u8; 20],
    user_signature: [u8; 64],
    user_pubkey_x: [u8; 32],
    user_pubkey_y: [u8; 32],

    raw_transaction: [u8; TX_MAX_LEN],
    tx_length: u32,
    issuer_pubkey_x: [u8; 32],
    issuer_pubkey_y: [u8; 32],
    issuer_merkle_proof: [[u8; 32]; 8],
    issuer_leaf_index: u32,
    merkle_proof_depth: u32,

    // The statement, and who signed it.
    client_data: [u8; STATEMENT_LEN],
    signer_kind: u8,
    // P-256 r || s, s in low form: the App Attest assertion signature (app)
    // or the server's signature (server).
    statement_sig: [u8; 64],

    // App Attest chain below the pinned intermediate. The server kind passes
    // zeros for all of these.
    credential_tbs: [u8; CREDENTIAL_TBS_MAX_LEN],
    credential_tbs_len: u32,
    credential_sig: [u8; 96],
    att_auth_data: [u8; ATT_AUTH_DATA_MAX_LEN],
    att_auth_data_len: u32,
    att_client_data_hash: [u8; 32],
    assertion_auth_data: [u8; ASSERT_AUTH_DATA_MAX_LEN],
    assertion_auth_data_len: u32,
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
    // ===================================================================
    // PARTS 1-2: this wallet signed THIS request; the mint
    //            transaction (../binance-libs)
    // ===================================================================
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
        issuer_pubkey_x,
        issuer_pubkey_y,
        issuer_merkle_proof,
        issuer_leaf_index,
        merkle_proof_depth,
    );

    // ===================================================================
    // PART 3: a trusted signer said, at attested_at, that this wallet held
    //         one BABT -- for this request
    // ===================================================================
    check_holding_statement(
        client_data,
        CIRCUIT_TAG,
        BSC_CHAIN_ID,
        BABT,
        user_address,
        attested_at,
        message_hash,
        scope.to_be_bytes::<32>(),
    );
    verify_statement(
        client_data,
        signer_kind,
        statement_sig,
        SignerChain {
            credential_tbs,
            credential_tbs_len,
            credential_sig,
            att_auth_data,
            att_auth_data_len,
            att_client_data_hash,
            assertion_auth_data,
            assertion_auth_data_len,
        },
    );

    // ===================================================================
    // PART 4: one nullifier per wallet per (domain, scope), from the OPRF
    // ===================================================================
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
