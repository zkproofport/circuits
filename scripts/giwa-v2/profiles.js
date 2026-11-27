/**
 * The status-statement profiles of the GIWA Sepolia credential circuits v2
 * (giwa_attestation, dojang_playground), for the statement-signer fixture
 * generators (../coinbase-attestation-v2/generate-prover-toml.js for the
 * iPhone/server packages, ../coinbase-attestation-v2-android/generate-prover-toml.js
 * for the Android ones), which merge these rows into their PROFILES table.
 *
 * The statement (../../giwa-v2-libs/src/statement.nr) is Coinbase v2's 225
 * bytes with the attestation's expirationTime appended as 8 big-endian bytes
 * at 225; 0 means the record never expires.
 *
 * Every constant here is read back from the circuit library, never restated:
 * readNr() parses the byte arrays in giwa-v2-libs and the generator refuses to
 * run when the table below disagrees with them.
 */
const fs = require('fs');
const path = require('path');
const { ethers } = require('../node_modules/ethers');

const LIBS = path.join(__dirname, '../../giwa-v2-libs/src');
const DAY = 86400;

/** `pub global NAME: [u8; N] = [ ... ];` from a Noir source file, as bytes. */
function readNr(file, name) {
  const text = fs.readFileSync(path.join(LIBS, file), 'utf8');
  const m = text.match(new RegExp(`pub global ${name}: \\[u8; (\\d+)\\] = \\[([^\\]]*)\\]`));
  if (!m) throw new Error(`${name} not found in giwa-v2-libs/src/${file}`);
  const bytes = m[2].split(',').map(s => s.trim()).filter(Boolean).map(s => Number(s));
  if (bytes.length !== Number(m[1]) || bytes.some(b => !(b >= 0 && b <= 255))) {
    throw new Error(`${name} in giwa-v2-libs/src/${file} is not ${m[1]} bytes`);
  }
  return Buffer.from(bytes);
}

const tagOf = id => Buffer.from(ethers.getBytes(ethers.keccak256(ethers.toUtf8Bytes(id))));

// Read from GIWA Sepolia's EAS on 2026-11-27 (.omc/plans/giwa-dojang-statement-binding.md).
//   tx:  how the issuing transaction is proven -- 'merkle' (an attester key in
//        the dApp's signer list sent attestAccount(wallet); the Coinbase shape)
//        or 'self' (the wallet itself sent payAndIssueEAS() to the faucet).
//   defaultExpiration(t): the accepted fixtures' expirationTime for a lookup
//        at t. GIWA KYC's MockGiwaAttester issues without an expiry; the
//        Playground's records expire 30 days after issue.
const ROWS = {
  giwa_attestation: {
    file: 'giwa_kyc.nr',
    schema: '0xbda8dd64efa4c537514cfe4c96ab5d5f14a8ec0c9105b799b47a010e89c0c72d',
    attester: '0x6646d970499BBeD728636823A5A7e551E811b414',
    tx: 'merkle',
    label: 'GIWA KYC v2',
    defaultExpiration: () => 0,
    sibling: 'dojang_playground',
  },
  dojang_playground: {
    file: 'dojang.nr',
    schema: '0x072d75e18b2be4f89a13a7147240477481c4b526d5795802acba59046b426e08',
    attester: '0x63CCe2b569A7bC35895ee24306c1512fefc06121',
    tx: 'self',
    label: 'Dojang Playground v2',
    defaultExpiration: t => t + 30 * DAY,
    sibling: 'giwa_attestation',
  },
};

const PROFILES = {};
for (const [id, r] of Object.entries(ROWS)) {
  const schema = Buffer.from(ethers.getBytes(r.schema));
  const attester = Buffer.from(ethers.getBytes(r.attester));
  const pinned = { CIRCUIT_TAG: tagOf(id), SCHEMA: schema, ATTESTER: attester };
  for (const [name, want] of Object.entries(pinned)) {
    if (!readNr(r.file, name).equals(want)) {
      throw new Error(`giwa-v2-libs/src/${r.file} ${name} is not ${id}'s ${name.toLowerCase()} 0x${want.toString('hex')}`);
    }
  }
  PROFILES[id] = {
    schema,
    attester,
    clientDataLen: 233,
    country: false,
    expiry: true,
    tx: r.tx,
    label: r.label,
    defaultExpiration: r.defaultExpiration,
    sibling: r.sibling,
  };
}

const u64be = v => {
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(BigInt(v));
  return b;
};

module.exports = { PROFILES, tagOf, u64be, DAY };
