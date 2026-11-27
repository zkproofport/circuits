// The status statement the app has a trusted key sign, right after it read the
// attestation from GIWA Sepolia's EAS and found it neither revoked nor expired.
//
// The Coinbase v2 statement (../coinbase-v2-libs/src/client_data.nr) with the
// same field positions, and the attestation's expirationTime appended. Fixed
// length, fixed positions, binary; every field has exactly one size.
//
//   off  len  field
//     0   16  MAGIC "ZKProofport/AA/1"
//    16   32  circuit tag -- keccak256(canonical circuit id)
//    48   20  wallet -- must equal the circuit's user_address
//    68    8  attested_at, unix seconds, big-endian -- must equal the public one
//    76   32  EAS schema uid -- must be the circuit's schema
//   108   20  EAS attester -- must be the circuit's attester
//   128   32  attestation uid -- what the app found; carried, not checked here
//   160    1  revoked -- 0x00 = the app found revocationTime == 0
//   161   32  request digest -- the digest the wallet signed
//   193   32  scope -- the public scope Field, 32 bytes big-endian
//   225    8  expirationTime, unix seconds, big-endian; 0 = never expires --
//             must be 0 or later than attested_at
//   233       total
//
// Why the expiry is checked here: EAS records carry their own expiry (the
// Dojang Playground's is 30 days after issue), and a record past it is no
// longer a credential. The verifier enforces that attested_at is recent, so
// "not expired at attested_at" is "not expired now" within that window.

pub global STATEMENT_LEN: u32 = 233;

/// "ZKProofport/AA/1"
global MAGIC: [u8; 16] =
    [0x5a, 0x4b, 0x50, 0x72, 0x6f, 0x6f, 0x66, 0x70, 0x6f, 0x72, 0x74, 0x2f, 0x41, 0x41, 0x2f, 0x31];

fn same<let N: u32, let M: u32>(buf: [u8; N], pos: u32, want: [u8; M]) -> bool {
    let mut ok = true;
    for i in 0..M {
        ok &= buf[pos + i] == want[i];
    }
    ok
}

pub fn u64_be(x: u64) -> [u8; 8] {
    let mut out: [u8; 8] = [0; 8];
    let mut v = x;
    for j in 0..8 {
        out[7 - j] = v as u8;
        v = v >> 8;
    }
    out
}

fn read_u64_be<let N: u32>(buf: [u8; N], pos: u32) -> u64 {
    let mut v: u64 = 0;
    for i in 0..8 {
        v = (v << 8) + (buf[pos + i] as u64);
    }
    v
}

/// Every field the circuit can check, checked.
pub fn check_status_statement(
    statement: [u8; STATEMENT_LEN],
    circuit_tag: [u8; 32],
    schema: [u8; 32],
    attester: [u8; 20],
    user_address: [u8; 20],
    attested_at: u64,
    request_digest: [u8; 32],
    scope: [u8; 32],
) {
    assert(same(statement, 0, MAGIC), "statement is not a ZKProofport status statement");
    assert(same(statement, 16, circuit_tag), "statement is for another circuit");
    assert(same(statement, 48, user_address), "statement wallet is not the proven wallet");
    assert(same(statement, 68, u64_be(attested_at)), "statement timestamp is not the public timestamp");
    assert(same(statement, 76, schema), "statement names another EAS schema");
    assert(same(statement, 108, attester), "statement names another attester");
    assert(statement[160] == 0, "statement says the attestation is revoked");
    assert(same(statement, 161, request_digest), "statement does not bind this request");
    assert(same(statement, 193, scope), "statement does not bind this scope");
    let expiration = read_u64_be(statement, 225);
    assert((expiration == 0) | (expiration > attested_at), "statement says the attestation had expired");
}

#[test]
fn reads_and_writes_big_endian() {
    let b = u64_be(0x0102030405060708);
    assert(b == [1, 2, 3, 4, 5, 6, 7, 8]);
    let mut buf: [u8; 16] = [0; 16];
    for i in 0..8 {
        buf[3 + i] = b[i];
    }
    assert(read_u64_be(buf, 3) == 0x0102030405060708);
}

// ---- the statement check, case by case --------------------------------------

global T_TAG: [u8; 32] = [7; 32];
global T_SCHEMA: [u8; 32] = [8; 32];
global T_ATTESTER: [u8; 20] = [9; 20];
global T_WALLET: [u8; 20] = [10; 20];
global T_DIGEST: [u8; 32] = [11; 32];
global T_SCOPE: [u8; 32] = [12; 32];
global T_AT: u64 = 1_800_000_000;

fn put<let M: u32>(buf: &mut [u8; STATEMENT_LEN], pos: u32, v: [u8; M]) {
    for i in 0..M {
        buf[pos + i] = v[i];
    }
}

fn statement_with(revoked: u8, expiration: u64) -> [u8; STATEMENT_LEN] {
    let mut s: [u8; STATEMENT_LEN] = [0; STATEMENT_LEN];
    put(&mut s, 0, MAGIC);
    put(&mut s, 16, T_TAG);
    put(&mut s, 48, T_WALLET);
    put(&mut s, 68, u64_be(T_AT));
    put(&mut s, 76, T_SCHEMA);
    put(&mut s, 108, T_ATTESTER);
    put(&mut s, 128, [5; 32]);
    s[160] = revoked;
    put(&mut s, 161, T_DIGEST);
    put(&mut s, 193, T_SCOPE);
    put(&mut s, 225, u64_be(expiration));
    s
}

fn check(s: [u8; STATEMENT_LEN]) {
    check_status_statement(s, T_TAG, T_SCHEMA, T_ATTESTER, T_WALLET, T_AT, T_DIGEST, T_SCOPE);
}

#[test]
fn accepts_a_record_with_no_expiry() {
    check(statement_with(0, 0));
}

#[test]
fn accepts_a_record_expiring_one_second_after_the_lookup() {
    check(statement_with(0, T_AT + 1));
}

#[test(should_fail_with = "statement says the attestation had expired")]
fn refuses_a_record_expiring_at_the_lookup() {
    check(statement_with(0, T_AT));
}

#[test(should_fail_with = "statement says the attestation had expired")]
fn refuses_a_record_that_expired_before_the_lookup() {
    check(statement_with(0, T_AT - 1));
}

#[test(should_fail_with = "statement says the attestation had expired")]
fn refuses_a_record_that_expired_at_one() {
    check(statement_with(0, 1));
}

#[test(should_fail_with = "statement says the attestation is revoked")]
fn refuses_a_revoked_record() {
    check(statement_with(1, 0));
}

#[test(should_fail_with = "statement says the attestation is revoked")]
fn refuses_any_nonzero_revoked_byte() {
    check(statement_with(0xff, T_AT + 100));
}

#[test(should_fail_with = "statement is not a ZKProofport status statement")]
fn refuses_another_magic() {
    let mut s = statement_with(0, 0);
    s[15] = 0x32;
    check(s);
}

#[test(should_fail_with = "statement is for another circuit")]
fn refuses_another_circuit_tag() {
    let mut s = statement_with(0, 0);
    s[16] = 0;
    check(s);
}

#[test(should_fail_with = "statement wallet is not the proven wallet")]
fn refuses_another_wallet() {
    let mut s = statement_with(0, 0);
    s[67] = 0;
    check(s);
}

#[test(should_fail_with = "statement timestamp is not the public timestamp")]
fn refuses_another_timestamp() {
    let mut s = statement_with(0, 0);
    s[75] = s[75] ^ 1;
    check(s);
}

#[test(should_fail_with = "statement names another EAS schema")]
fn refuses_another_schema() {
    let mut s = statement_with(0, 0);
    s[76] = 0;
    check(s);
}

#[test(should_fail_with = "statement names another attester")]
fn refuses_another_attester() {
    let mut s = statement_with(0, 0);
    s[127] = 0;
    check(s);
}

#[test(should_fail_with = "statement does not bind this request")]
fn refuses_another_request() {
    let mut s = statement_with(0, 0);
    s[192] = 0;
    check(s);
}

#[test(should_fail_with = "statement does not bind this scope")]
fn refuses_another_scope() {
    let mut s = statement_with(0, 0);
    s[224] = 0;
    check(s);
}

#[test]
fn the_carried_uid_is_not_checked() {
    let mut s = statement_with(0, 0);
    s[128] = 0xee;
    check(s);
}
