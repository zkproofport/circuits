// The holding statement the app has a trusted key sign, right after it read the
// token contract on BNB Smart Chain and found the wallet holding one BABT.
//
// BABT has no expiry and no attestation record: revoking or burning it removes
// the token, so what is stated is the balance read, not a revoked flag. Fixed
// length, fixed positions, binary; every field has exactly one size.
//
//   off  len  field
//     0   16  MAGIC "ZKProofport/TH/1" (token holding)
//    16   32  circuit tag -- keccak256(canonical circuit id)
//    48   20  wallet -- must equal the circuit's user_address
//    68    8  attested_at, unix seconds, big-endian -- must equal the public one
//    76    8  chain id the contract was read on, big-endian
//    84   20  token contract
//   104   32  token id (tokenIdOf), big-endian -- what the app found; carried,
//             not checked here
//   136    1  balance (balanceOf) -- must be 1; a wallet holds 0 or 1 BABT
//   137   32  request digest -- the digest the wallet signed
//   169   32  scope -- the public scope Field, 32 bytes big-endian
//   201       total
//
// Another circuit's statement cannot stand in for this one, nor this one for
// it: the magic, the tag and the length all differ from the EAS status
// statements' ("ZKProofport/AA/1", 225 / 227 / 233 bytes), and the signature
// covers the whole statement.

pub global STATEMENT_LEN: u32 = 201;

/// "ZKProofport/TH/1"
global MAGIC: [u8; 16] = [
    0x5a, 0x4b, 0x50, 0x72, 0x6f, 0x6f, 0x66, 0x70, 0x6f, 0x72, 0x74, 0x2f, 0x54, 0x48, 0x2f, 0x31,
];

fn same<let N: u32, let M: u32>(buf: [u8; N], pos: u32, want: [u8; M]) -> bool {
    let mut ok = true;
    for i in 0..M {
        ok &= buf[pos + i] == want[i];
    }
    ok
}

fn u64_be(x: u64) -> [u8; 8] {
    let mut out: [u8; 8] = [0; 8];
    let mut v = x;
    for j in 0..8 {
        out[7 - j] = v as u8;
        v = v >> 8;
    }
    out
}

/// Every field the circuit can check, checked.
pub fn check_holding_statement(
    statement: [u8; STATEMENT_LEN],
    circuit_tag: [u8; 32],
    chain_id: u64,
    token: [u8; 20],
    user_address: [u8; 20],
    attested_at: u64,
    request_digest: [u8; 32],
    scope: [u8; 32],
) {
    assert(same(statement, 0, MAGIC), "statement is not a ZKProofport token holding statement");
    assert(same(statement, 16, circuit_tag), "statement is for another circuit");
    assert(same(statement, 48, user_address), "statement wallet is not the proven wallet");
    assert(same(statement, 68, u64_be(attested_at)), "statement timestamp is not the public timestamp");
    assert(same(statement, 76, u64_be(chain_id)), "statement was read on another chain");
    assert(same(statement, 84, token), "statement names another token contract");
    assert(statement[136] == 1, "statement does not say the wallet holds the token");
    assert(same(statement, 137, request_digest), "statement does not bind this request");
    assert(same(statement, 169, scope), "statement does not bind this scope");
}

// ---- the statement check, case by case --------------------------------------

global T_TAG: [u8; 32] = [7; 32];
global T_TOKEN: [u8; 20] = [9; 20];
global T_WALLET: [u8; 20] = [10; 20];
global T_DIGEST: [u8; 32] = [11; 32];
global T_SCOPE: [u8; 32] = [12; 32];
global T_AT: u64 = 1_800_000_000;
global T_CHAIN: u64 = 56;

fn put<let M: u32>(buf: &mut [u8; STATEMENT_LEN], pos: u32, v: [u8; M]) {
    for i in 0..M {
        buf[pos + i] = v[i];
    }
}

fn statement_with(balance: u8, token_id: [u8; 32]) -> [u8; STATEMENT_LEN] {
    let mut s: [u8; STATEMENT_LEN] = [0; STATEMENT_LEN];
    put(&mut s, 0, MAGIC);
    put(&mut s, 16, T_TAG);
    put(&mut s, 48, T_WALLET);
    put(&mut s, 68, u64_be(T_AT));
    put(&mut s, 76, u64_be(T_CHAIN));
    put(&mut s, 84, T_TOKEN);
    put(&mut s, 104, token_id);
    s[136] = balance;
    put(&mut s, 137, T_DIGEST);
    put(&mut s, 169, T_SCOPE);
    s
}

fn check(s: [u8; STATEMENT_LEN]) {
    check_holding_statement(s, T_TAG, T_CHAIN, T_TOKEN, T_WALLET, T_AT, T_DIGEST, T_SCOPE);
}

/// A held statement with the byte at `pos` changed.
fn check_changed(pos: u32) {
    let mut s = statement_with(1, [5; 32]);
    s[pos] = s[pos] ^ 1;
    check(s);
}

#[test]
fn accepts_a_held_token_whatever_its_id() {
    check(statement_with(1, [0; 32]));
    check(statement_with(1, [5; 32]));
    check(statement_with(1, [0xff; 32]));
}

#[test(should_fail_with = "statement does not say the wallet holds the token")]
fn refuses_balance_zero() {
    check(statement_with(0, [5; 32]));
}

#[test(should_fail_with = "statement does not say the wallet holds the token")]
fn refuses_balance_two() {
    check(statement_with(2, [5; 32]));
}

#[test(should_fail_with = "statement does not say the wallet holds the token")]
fn refuses_balance_255() {
    check(statement_with(0xff, [5; 32]));
}

#[test(should_fail_with = "statement is not a ZKProofport token holding statement")]
fn refuses_another_magic_first_byte() {
    check_changed(0);
}

#[test(should_fail_with = "statement is not a ZKProofport token holding statement")]
fn refuses_another_magic_last_byte() {
    check_changed(15);
}

#[test(should_fail_with = "statement is for another circuit")]
fn refuses_another_circuit_tag() {
    check_changed(16);
}

#[test(should_fail_with = "statement is for another circuit")]
fn refuses_another_circuit_tag_last_byte() {
    check_changed(47);
}

#[test(should_fail_with = "statement wallet is not the proven wallet")]
fn refuses_another_wallet() {
    check_changed(48);
}

#[test(should_fail_with = "statement wallet is not the proven wallet")]
fn refuses_another_wallet_last_byte() {
    check_changed(67);
}

#[test(should_fail_with = "statement timestamp is not the public timestamp")]
fn refuses_another_timestamp() {
    check_changed(68);
}

#[test(should_fail_with = "statement timestamp is not the public timestamp")]
fn refuses_another_timestamp_last_byte() {
    check_changed(75);
}

#[test(should_fail_with = "statement was read on another chain")]
fn refuses_another_chain() {
    check_changed(76);
}

#[test(should_fail_with = "statement was read on another chain")]
fn refuses_another_chain_last_byte() {
    check_changed(83);
}

#[test(should_fail_with = "statement names another token contract")]
fn refuses_another_token() {
    check_changed(84);
}

#[test(should_fail_with = "statement names another token contract")]
fn refuses_another_token_last_byte() {
    check_changed(103);
}

#[test(should_fail_with = "statement does not bind this request")]
fn refuses_another_request() {
    check_changed(137);
}

#[test(should_fail_with = "statement does not bind this request")]
fn refuses_another_request_last_byte() {
    check_changed(168);
}

#[test(should_fail_with = "statement does not bind this scope")]
fn refuses_another_scope() {
    check_changed(169);
}

#[test(should_fail_with = "statement does not bind this scope")]
fn refuses_another_scope_last_byte() {
    check_changed(200);
}
