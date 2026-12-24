/**
 * The binance_attestation profile (Binance KYC, the BABT token on BNB Smart
 * Chain) for the statement-signer fixture generator
 * (../coinbase-attestation-v2/generate-prover-toml.js), which merges PROFILES
 * into its table.
 *
 * Everything here is SYNTHETIC: a real BABT holder's key is not ours to use,
 * so the wallet and the operator keys are derived from public strings. They
 * control nothing and must never be used for anything else. The real mint
 * transactions' format is checked by real-mint-check.sh.
 *
 * The constants the circuit pins are read back from ../../binance-libs; this
 * file refuses to load when they are not the ones named here.
 */
const fs = require('fs');
const path = require('path');
const { ethers } = require('../node_modules/ethers');

const LIB = path.join(__dirname, '../../binance-libs/src/babt.nr');
const CIRCUIT_ID = 'binance_attestation';
const CHAIN_ID = 56;
const BABT = '0x2B09d47D550061f995A3b5C6F0Fd58005215D7c8';
const MAGIC = Buffer.from('ZKProofport/TH/1');
const STATEMENT_LEN = 201;
const TX_MAX = 300;
const MAX_DEPTH = 8;

const nr = fs.readFileSync(LIB, 'utf8');
function readNr(name) {
  const m = nr.match(new RegExp(`global ${name}: \\[u8; (\\d+)\\] = \\[([^\\]]*)\\]`));
  if (!m) throw new Error(`${name} not found in binance-libs/src/babt.nr`);
  const bytes = m[2].split(',').map(s => s.trim()).filter(Boolean).map(Number);
  if (bytes.length !== Number(m[1])) throw new Error(`${name} is not ${m[1]} bytes`);
  return ethers.hexlify(Uint8Array.from(bytes));
}
const ATTEST = ethers.id('attest(address)').slice(0, 10);
for (const [name, want] of Object.entries({
  CIRCUIT_TAG: ethers.id(CIRCUIT_ID), BABT: BABT.toLowerCase(), ATTEST_SELECTOR: ATTEST,
})) {
  if (readNr(name) !== want) throw new Error(`binance-libs ${name} is ${readNr(name)}, not ${want}`);
}
if (!nr.includes(`BSC_CHAIN_ID: u64 = ${CHAIN_ID};`)) throw new Error(`binance-libs BSC_CHAIN_ID is not ${CHAIN_ID}`);

const insecureKey = label => new ethers.SigningKey(ethers.id(`ZKProofport INSECURE fixture key/babt/${label}`));
const addressOf = key => ethers.computeAddress(key.publicKey);

const uint = (v, len) => Buffer.from(ethers.getBytes(ethers.toBeHex(BigInt(v), len)));

/** The holding statement (../../binance-libs/src/statement.nr). */
function statement({ tag, wallet, timestamp, digest, scope }, o = {}) {
  const s = Buffer.concat([
    MAGIC, Buffer.from(tag), Buffer.from(wallet), uint(timestamp, 8),
    uint(o.chainId ?? CHAIN_ID, 8), Buffer.from(ethers.getBytes(o.token ?? BABT)),
    uint(o.tokenId ?? 1234567, 32), Buffer.from([o.balance ?? 1]), Buffer.from(digest), Buffer.from(scope),
  ]);
  if (s.length !== STATEMENT_LEN) throw new Error(`holding statement is ${s.length} bytes`);
  return s;
}

// ---- the signer list ---------------------------------------------------------
// keccak256(20-byte address) leaves, padded with zero leaves (no address hashes
// to zero) to a power of two.
const keccak = (...parts) => ethers.getBytes(ethers.keccak256(ethers.concat(parts)));
function signerList(addresses, index) {
  const depth = Math.ceil(Math.log2(addresses.length));
  if (depth > MAX_DEPTH) throw new Error(`${addresses.length} signers do not fit ${1 << MAX_DEPTH} leaves`);
  let level = Array.from({ length: 1 << depth }, (_, i) => (i < addresses.length ? keccak(addresses[i]) : new Uint8Array(32)));
  const proof = [];
  for (let i = index; level.length > 1; i >>= 1) {
    proof.push(level[i ^ 1]);
    level = Array.from({ length: level.length / 2 }, (_, j) => keccak(level[2 * j], level[2 * j + 1]));
  }
  while (proof.length < MAX_DEPTH) proof.push(new Uint8Array(32));
  return { signer_list_merkle_root: level[0], issuer_merkle_proof: proof, issuer_leaf_index: index, merkle_proof_depth: depth };
}

// ---- mint transactions ---------------------------------------------------------
const calldata = (selector, address) => ethers.concat([selector, ethers.zeroPadValue(address, 32)]);
/** What the operators send: legacy, EIP-155, 5 gwei, gas 1,000,000. `o` changes fields. */
function signedTx(key, o) {
  const t = ethers.Transaction.from({
    type: 0, chainId: CHAIN_ID, nonce: 41234, gasPrice: 5000000000n, gasLimit: 1000000n, to: BABT, value: 0n, ...o,
  });
  t.signature = key.sign(t.unsignedHash);
  return ethers.getBytes(t.serialized);
}
/** The same mint with a nonce whose signature has a leading zero byte, which RLP drops. */
function shortScalarTx(key, data) {
  for (let nonce = 0; nonce < 100000; nonce++) {
    const t = ethers.Transaction.from({ type: 0, chainId: CHAIN_ID, nonce, gasPrice: 5000000000n, gasLimit: 1000000n, to: BABT, value: 0n, data });
    const sig = key.sign(t.unsignedHash);
    if (sig.r.startsWith('0x00') || sig.s.startsWith('0x00')) return signedTx(key, { nonce, data });
  }
  throw new Error('no short scalar found');
}

function txFields(raw, key, list, length = raw.length) {
  if (raw.length > TX_MAX) throw new Error(`transaction is ${raw.length} bytes`);
  const pub = ethers.getBytes(key.publicKey);
  const padded = new Uint8Array(TX_MAX);
  padded.set(raw);
  return { raw_transaction: padded, tx_length: length, issuer_pubkey_x: pub.slice(1, 33), issuer_pubkey_y: pub.slice(33), ...list };
}

/** Every mint the fixtures use, for `wallet`: the accepted one and the cases. */
function mints(wallet) {
  const operators = Array.from({ length: 10 }, (_, i) => insecureKey(`operator/${i}`));
  const at = 6;
  const op = operators[at];
  const list = signerList(operators.map(addressOf), at);
  const data = calldata(ATTEST, wallet);
  const stranger = insecureKey('stranger');
  const good = signedTx(op, { data });
  const signed = o => ({ tx: txFields(signedTx(op, { data, ...o }), op, list) });
  const listOf = (n, i) => {
    const all = Array.from({ length: n }, (_, j) => (j === i ? addressOf(op) : addressOf(insecureKey(`listed/${j}`))));
    return { tx: txFields(good, op, signerList(all, i)) };
  };
  const dirty = ethers.getBytes(data);
  dirty[4] = 1;
  const dirtyLast = ethers.getBytes(data);
  dirtyLast[15] = 1;
  const batch = ethers.concat([
    ethers.id('batchAttest(address[])').slice(0, 10),
    ethers.AbiCoder.defaultAbiCoder().encode(['address[]'], [[wallet]]),
  ]);
  return {
    accepted: txFields(good, op, list),
    cases: {
      // accepted
      tx_eip1559: signed({ type: 2, gasPrice: null, maxFeePerGas: 5000000000n, maxPriorityFeePerGas: 1n }),
      tx_short_scalar: { tx: txFields(shortScalarTx(op, data), op, list) },
      signer_list_one: listOf(1, 0),
      signer_list_three: listOf(3, 2),
      signer_list_256: listOf(256, 255),
      // refused
      tx_unlisted_signer: { tx: txFields(signedTx(stranger, { data }), stranger, list) },
      tx_signed_by_other_key: { tx: txFields(signedTx(stranger, { data }), op, list) },
      tx_signed_by_wallet: { tx: txFields(signedTx(insecureKey('wallet'), { data }), insecureKey('wallet'), list) },
      tx_wrong_contract: signed({ to: addressOf(stranger) }),
      tx_contract_creation: signed({ to: null }),
      tx_revoke: signed({ data: calldata(ethers.id('revoke(address)').slice(0, 10), wallet) }),
      tx_batch_attest: signed({ data: batch }),
      tx_empty_calldata: signed({ data: '0x' }),
      tx_short_calldata: signed({ data: ethers.dataSlice(data, 0, 35) }),
      tx_extra_calldata: signed({ data: ethers.concat([data, '0x00']) }),
      tx_dirty_padding_first: signed({ data: ethers.hexlify(dirty) }),
      tx_dirty_padding_last: signed({ data: ethers.hexlify(dirtyLast) }),
      tx_other_wallet: signed({ data: calldata(ATTEST, addressOf(stranger)) }),
      tx_wrong_chain: signed({ chainId: 97 }),
      tx_wrong_chain_eip1559: signed({ type: 2, chainId: 97, gasPrice: null, maxFeePerGas: 5000000000n, maxPriorityFeePerGas: 1n }),
      tx_no_chain: signed({ chainId: 0 }),
      tx_type_1: signed({ type: 1 }),
      tx_length_overstated: { tx: txFields(good, op, list, good.length + 1) },
    },
  };
}

const PROFILES = {
  [CIRCUIT_ID]: {
    clientDataLen: STATEMENT_LEN,
    country: false,
    expiry: false,
    holding: true,
    tx: 'mint',
    label: 'Binance KYC',
    walletKey: insecureKey('wallet').privateKey,
  },
};

module.exports = { PROFILES, MAGIC, STATEMENT_LEN, statement, mints };
