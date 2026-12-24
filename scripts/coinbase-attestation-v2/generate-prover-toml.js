#!/usr/bin/env node
/**
 * Fixtures for coinbase_attestation_v2: a REAL Coinbase attestation, and
 * statements signed by SYNTHETIC App Attest material or by the server test key.
 *
 *   node generate-prover-toml.js --coinbase <coinbase-attestation Prover.toml> \
 *        --synthetic-dir <synthetic-anchors copy> --real-dir <coinbase-attestation-v2>
 *        [--circuit coinbase_attestation|coinbase_country_attestation|giwa_attestation|dojang_playground]
 *
 * --circuit picks the statement the fixtures carry (default
 * coinbase_attestation). coinbase_country_attestation (package
 * coinbase-country-attestation-v2) takes --coinbase from
 * coinbase-country-attestation/Prover.toml (a real attestCountry transaction),
 * writes the 227-byte statement (the attestation's country appended), the
 * country-list public inputs, and the country cases on top of every KYC case;
 * its kyc_tx case needs --kyc-coinbase <coinbase-attestation Prover.toml> for
 * the same wallet.
 *
 * giwa_attestation / dojang_playground (packages giwa-attestation-v2,
 * dojang-playground-v2; profiles in ../giwa-v2/profiles.js): --coinbase is
 * the v1 package's Prover.toml (a real GIWA Sepolia issuance), the statement
 * is 233 bytes (expirationTime appended), and the expiry / issuer / sibling
 * circuit cases are written on top of every shared case.
 * dojang_playground also takes --dojang-no-action <dojang-playground
 * Prover.no-action.toml> (its EIP-1559 issuance, accepted) and
 * --dojang-vectors <dojang-playground/test-vectors> (v1's signed-never-sent
 * transactions, each refused for its own reason). ../giwa-v2/make-fixtures.sh
 * passes all of them.
 *
 * binance_attestation (package binance-attestation; profile and mint
 * transactions in ../binance/profile.js): wallet, operators and mints are
 * synthetic, so neither --coinbase nor ATTESTED_WALLET_KEY is used; the
 * statement is the 201-byte holding statement.
 *
 * Needs ATTESTED_WALLET_KEY in the environment: the key of the wallet the
 * Coinbase fixture is for (make-fixtures.sh reads it from proofport-ai/.env.test
 * and never prints it).
 *
 * TWO TARGETS.
 *   --synthetic-dir  the synthetic-anchors copy of the circuit (make-fixtures.sh
 *                    makes it): Apple's CA 1 replaced by the SYNTHETIC CA
 *                    (anchors.js), the server key by the test key. Every
 *                    acceptance and refusal case runs here, because no fixture
 *                    can carry an Apple-signed credential certificate for our
 *                    App ID together with that device's private key.
 *                    Writes Prover.toml (app kind, EIP-712 action),
 *                    Prover.no-action.toml, and test-vectors/*.toml.
 *   --real-dir       the real circuit, Apple's CA 1 pinned. Writes
 *                    test-vectors/real_*.toml: a server-kind statement (accepted
 *                    while the test key is pinned, refused after the swap), the
 *                    synthetic chain (refused: not signed by Apple's CA 1), and
 *                    a REAL credential certificate CA 1 signed (zkPassport's
 *                    vector), which must pass the P-384 check and stop at the
 *                    App ID.
 *
 * WHAT IS REAL. raw_transaction, the attester key, the signer Merkle proof
 * and root come from coinbase-attestation/Prover.toml, which
 * proofport-ai/scripts/gen-prover-toml.ts builds from Base. apple-vector.json
 * is a real Apple chain. The wallet signs a fresh request here.
 *
 * HOW THE SYNTHETIC CHAIN DIFFERS FROM APPLE'S. The intermediate is only a
 * key (anchors.js syntheticCa, pinned in the copy as CA 1 is in the circuit).
 * The credential certificate copies the real
 * one's structure (field order, attribute types, extensions and OIDs; the 8.5
 * items with our App ID; the 8.7 extension verbatim; the nonce computed).
 * Assertion flags are 0x00; no CBOR extensions in either authData.
 */
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { ethers } = require('../node_modules/ethers');
const anchors = require('../statement-signer/anchors');
const oprf = require('../oprf-nullifier/oprf');
const { signalHash: signalHashOf, FIXTURE_REQUEST_ID } = require('../lib/signal-hash');
const {
  APP_ID, KIND_APP, KIND_SERVER, TBS_MAX, ATT_AUTH_MAX, ASSERT_AUTH_MAX, AAGUID_PROD, AAGUID_DEV,
  N_P256, N_P384, SIG_ALG_SHA256, sha256, tlv, seq, credentialTbs, ecKey, toLowS, signLowS, highS,
  p1363ToDer, certDer, attestationAuthData, assertionAuthData, serverSign, arr, pad,
} = require('../statement-signer/signers');

const opt = name => {
  const args = process.argv.slice(2);
  const i = args.indexOf(name);
  if (i === -1 || !args[i + 1]) throw new Error(`${name} is required`);
  return args[i + 1];
};

// ---- constants that must match the circuit ---------------------------------
const MAGIC = Buffer.from('ZKProofport/AA/1');
const KYC_SCHEMA = ethers.getBytes('0xf8b05c79f090979bf4a80270aba232dff11a10d9ca55c4f88de95317970f0de9');
const COUNTRY_SCHEMA = ethers.getBytes('0x1801901fabd0e6189356b4fb52bb0ab855276d84f7ec140839fbd1f6801ca065');
const tagOf = id => ethers.getBytes(ethers.keccak256(ethers.toUtf8Bytes(id)));
const COINBASE_ATTESTER = ethers.getBytes('0x357458739F90461b99789350868CD7CF330Dd7EE');
const GIWA_V2 = require('../giwa-v2/profiles');
const BINANCE = require('../binance/profile');
// What differs between the circuit ids sharing this generator. An unknown id
// is an error, never the KYC row. `tx` names how the issuing transaction is
// proven (merkle: attester key in a signer list; self: the wallet's own
// payAndIssueEAS()); `expiry` appends expirationTime to the statement.
const PROFILES = {
  coinbase_attestation: { schema: KYC_SCHEMA, attester: COINBASE_ATTESTER, clientDataLen: 225, country: false, expiry: false, tx: 'merkle', label: 'Coinbase KYC v2' },
  coinbase_country_attestation: { schema: COUNTRY_SCHEMA, attester: COINBASE_ATTESTER, clientDataLen: 227, country: true, expiry: false, tx: 'merkle', label: 'Coinbase Country v2' },
  ...GIWA_V2.PROFILES,
  ...BINANCE.PROFILES,
};
const flagOr = (name, fallback) => {
  const args = process.argv.slice(2);
  const i = args.indexOf(name);
  return i === -1 ? fallback : args[i + 1];
};
const CIRCUIT_ID = flagOr('--circuit', 'coinbase_attestation');
if (!Object.prototype.hasOwnProperty.call(PROFILES, CIRCUIT_ID)) {
  throw new Error(`Unknown --circuit ${CIRCUIT_ID}. Known: ${Object.keys(PROFILES).join(', ')}.`);
}
const PROFILE = PROFILES[CIRCUIT_ID];
const CIRCUIT_TAG = tagOf(CIRCUIT_ID);
const SCOPE_STRING = 'proofport';

// ---- the Coinbase half ------------------------------------------------------
// Byte arrays written as 0x.. literals (the GIWA / Dojang v1 generators) as
// JSON numbers; the Coinbase fixtures are decimal already.
const hexToDecimal = body => body.replace(/0x[0-9a-fA-F]+/g, h => String(parseInt(h, 16)));
function parseToml(text) {
  const out = {};
  const re = /^(\w+)\s*=\s*/gm;
  let m;
  while ((m = re.exec(text))) {
    let i = re.lastIndex;
    if (text[i] === '[') {
      let depth = 0;
      let j = i;
      for (; j < text.length; j++) {
        if (text[j] === '[') depth++;
        if (text[j] === ']' && --depth === 0) break;
      }
      const body = text.slice(i, j + 1);
      out[m[1]] = JSON.parse(hexToDecimal(body.replace(/,\s*\]/g, ']')));
      re.lastIndex = j + 1;
    } else {
      out[m[1]] = text.slice(i).split('\n')[0].trim();
    }
  }
  return out;
}

/** attestCountry(uint256)'s country: calldata bytes 14-15 of the raw EIP-1559 tx. */
function txCountry(cb) {
  const raw = ethers.hexlify(Uint8Array.from(cb.raw_transaction.slice(0, Number(cb.tx_length))));
  const data = ethers.getBytes(ethers.Transaction.from(raw).data);
  return Buffer.from(data.subarray(14, 16));
}
const countryRows = list => {
  const rows = list.map(c => (typeof c === 'string' ? Array.from(Buffer.from(c, 'ascii')) : Array.from(c)));
  while (rows.length < 10) rows.push([0, 0]);
  return rows;
};

// ---- TOML -------------------------------------------------------------------
function main() {
  const COINBASE_TOML = PROFILE.holding ? null : path.resolve(opt('--coinbase'));
  const SYN_DIR = path.resolve(opt('--synthetic-dir'));
  const REAL_DIR = path.resolve(opt('--real-dir'));
  const walletKey = PROFILE.holding ? PROFILE.walletKey : process.env.ATTESTED_WALLET_KEY;
  if (!walletKey) throw new Error('ATTESTED_WALLET_KEY is required');
  const wallet = new ethers.Wallet(walletKey);
  const mints = PROFILE.holding ? BINANCE.mints(wallet.address) : null;
  const cb = PROFILE.holding
    ? { user_address: Array.from(ethers.getBytes(wallet.address)), ...mints.accepted }
    : parseToml(fs.readFileSync(COINBASE_TOML, 'utf8'));
  const issuanceLabel = PROFILE.holding
    ? 'SYNTHETIC mint transaction (scripts/binance/profile.js)'
    : `real (from ${path.basename(path.dirname(COINBASE_TOML))}/Prover.toml)`;
  const userAddress = Buffer.from(cb.user_address);
  if (ethers.getAddress(ethers.hexlify(userAddress)) !== wallet.address) {
    throw new Error(`${COINBASE_TOML} is for ${ethers.hexlify(userAddress)}, the key is for ${wallet.address}`);
  }
  // The country the proven transaction attests (Country only), and the public
  // list the accepted fixtures use: inclusion of that country after one other.
  const country = PROFILE.country ? txCountry(cb) : null;
  if (PROFILE.country && !/^[A-Z]{2}$/.test(country.toString('ascii'))) {
    throw new Error(`${COINBASE_TOML}'s transaction attests '${country.toString('hex')}', not two ASCII capitals`);
  }
  const otherCountry = PROFILE.country ? (country.toString('ascii') === 'US' ? 'JP' : 'US') : null;
  const LIST = PROFILE.country ? { list: [otherCountry, country.toString('ascii')], length: 2, included: true } : null;
  const pub = ethers.getBytes(wallet.signingKey.publicKey);
  // The OPRF nullifier (../oprf-nullifier): the circuit id's test key, the
  // nodes' answer computed locally. The statement binds the scope Field's 32
  // bytes big-endian (keccak256(SCOPE_STRING) mod p).
  const oprfValues = oprf.values({ circuitId: CIRCUIT_ID, address: ethers.hexlify(userAddress), scopeString: SCOPE_STRING });
  const scope = oprf.fieldBytes(oprfValues.scope);
  const ZERO32 = new Uint8Array(32);

  // The two requests a wallet can sign.
  // signal_hash by the app's rule (../lib/signal-hash.js): no wallet in it.
  const signalHash = signalHashOf({ scope: SCOPE_STRING, circuitId: CIRCUIT_ID, requestId: FIXTURE_REQUEST_ID });
  const domain = { name: `ZKProofport ${PROFILE.label} fixture`, version: '1', chainId: 8453, verifyingContract: '0x0000000000000000000000000000000000000001' };
  const types = { Join: [{ name: 'group', type: 'string' }, { name: 'nonce', type: 'string' }] };
  const message = { group: 'ZKProofport fixture group', nonce: 'coinbase-attestation-v2-1' };
  const requests = {
    action: {
      signal: ZERO32,
      domainSeparator: ethers.getBytes(ethers.TypedDataEncoder.hashDomain(domain)),
      actionHash: ethers.getBytes(ethers.TypedDataEncoder.hashStruct('Join', types, message)),
      digest: ethers.getBytes(ethers.TypedDataEncoder.hash(domain, types, message)),
    },
    noAction: {
      signal: signalHash,
      domainSeparator: ZERO32,
      actionHash: ZERO32,
      digest: ethers.getBytes(ethers.hashMessage(signalHash)),
    },
  };
  for (const r of Object.values(requests)) {
    const sig = wallet.signingKey.sign(r.digest);
    r.userSignature = ethers.getBytes(ethers.concat([sig.r, sig.s]));
  }

  // ---- anchors: the synthetic CA and the server test key ---------------------
  const inter = anchors.syntheticCa();
  const otherInter = ecKey('secp384r1');
  const server = anchors.testServerKey();
  const otherServer = ecKey('prime256v1');
  const syntheticCaXY = Buffer.concat([inter.x, inter.y]);
  // The real circuit must pin Apple's CA 1, never the synthetic one.
  if (anchors.readAppleCa().equals(syntheticCaXY)) throw new Error('the real circuit pins the synthetic CA');

  // ---- one synthetic device ---------------------------------------------------
  const cred = ecKey('prime256v1');
  const otherCred = ecKey('prime256v1');

  const keyId = sha256(Buffer.from([4]), cred.x, cred.y);
  const serial = Buffer.concat([Buffer.from([0x01]), crypto.randomBytes(5)]);
  const attCdh = sha256(crypto.randomBytes(32));
  const device = (aaguid = AAGUID_PROD, appId = APP_ID) => {
    const attAuth = attestationAuthData(cred, APP_ID, aaguid);
    const nonce = sha256(attAuth, attCdh);
    const tbs = credentialTbs({ x: cred.x, y: cred.y, keyId, nonce, appId, serial });
    const sig = signLowS('sha256', tbs, inter, N_P384, 48);
    return { attAuth, tbs, sig };
  };
  const dev = device();
  const x509 = new crypto.X509Certificate(certDer(dev.tbs, SIG_ALG_SHA256, dev.sig, 48));
  if (!x509.verify(crypto.createPublicKey({ key: { kty: 'EC', crv: 'P-384', x: inter.x.toString('base64url'), y: inter.y.toString('base64url') }, format: 'jwk' }))) {
    throw new Error('synthetic credential certificate does not verify');
  }
  if (dev.tbs.length > TBS_MAX) throw new Error(`TBS is ${dev.tbs.length} bytes`);

  const attestedAt = Math.floor(Date.now() / 1000);
  const easUid = crypto.randomBytes(32); // what the signer found; not checked in-circuit

  function clientData(req, o = {}) {
    if (PROFILE.holding) {
      return BINANCE.statement({
        tag: o.tag ?? CIRCUIT_TAG, wallet: o.wallet ?? userAddress, timestamp: o.timestamp ?? attestedAt,
        digest: o.digest ?? req.digest, scope: o.scope ?? scope,
      }, o);
    }
    const t = Buffer.alloc(8);
    t.writeBigUInt64BE(BigInt(o.timestamp ?? attestedAt));
    const cd = Buffer.concat([
      MAGIC, Buffer.from(o.tag ?? CIRCUIT_TAG), Buffer.from(o.wallet ?? userAddress), t,
      Buffer.from(o.schema ?? PROFILE.schema), Buffer.from(o.attester ?? PROFILE.attester), easUid,
      Buffer.from([o.revoked ?? 0]), Buffer.from(o.digest ?? req.digest), Buffer.from(o.scope ?? scope),
      ...(PROFILE.country ? [Buffer.from(o.country ?? country)] : []),
      ...(PROFILE.expiry ? [GIWA_V2.u64be(o.expiration ?? PROFILE.defaultExpiration(o.timestamp ?? attestedAt))] : []),
    ]);
    if (cd.length !== PROFILE.clientDataLen) throw new Error(`clientData is ${cd.length} bytes`);
    return cd;
  }
  function assertion(cd, o = {}) {
    const auth = assertionAuthData(o.rpId ?? APP_ID, o.counter ?? 1);
    const nonce = sha256(auth, sha256(cd));
    const sig = signLowS('sha256', nonce, o.key ?? cred, N_P256, 32);
    if (!crypto.verify('sha256', nonce, { key: (o.key ?? cred).publicKey, dsaEncoding: 'ieee-p1363' }, sig)) {
      throw new Error('synthetic assertion does not verify');
    }
    return { auth, sig };
  }

  const EMPTY_CHAIN = {
    tbs: Buffer.alloc(0), certSig: Buffer.alloc(96),
    attAuth: Buffer.alloc(0), attCdh: Buffer.alloc(32), assertAuth: Buffer.alloc(0),
  };

  // The issuing transaction's inputs, by how the circuit proves it.
  const TX_TOML = {
    merkle: {
      pub: tx => `signer_list_merkle_root = ${arr(tx.signer_list_merkle_root)}\n`,
      priv: tx => `raw_transaction = ${arr(tx.raw_transaction)}
tx_length = ${tx.tx_length}
coinbase_attester_pubkey_x = ${arr(tx.coinbase_attester_pubkey_x)}
coinbase_attester_pubkey_y = ${arr(tx.coinbase_attester_pubkey_y)}
coinbase_signer_merkle_proof = [
${tx.coinbase_signer_merkle_proof.map(row => arr(row)).join(',\n')}
]
coinbase_signer_leaf_index = ${tx.coinbase_signer_leaf_index}
merkle_proof_depth = ${tx.merkle_proof_depth}`,
    },
    mint: {
      pub: tx => `signer_list_merkle_root = ${arr(tx.signer_list_merkle_root)}\n`,
      priv: tx => `raw_transaction = ${arr(tx.raw_transaction)}
tx_length = ${tx.tx_length}
issuer_pubkey_x = ${arr(tx.issuer_pubkey_x)}
issuer_pubkey_y = ${arr(tx.issuer_pubkey_y)}
issuer_merkle_proof = [
${tx.issuer_merkle_proof.map(row => arr(row)).join(',\n')}
]
issuer_leaf_index = ${tx.issuer_leaf_index}
merkle_proof_depth = ${tx.merkle_proof_depth}`,
    },
    self: {
      pub: () => '',
      priv: tx => `raw_transaction = ${arr(tx.raw_transaction)}
tx_length = ${tx.tx_length}`,
    },
  };
  if (!Object.prototype.hasOwnProperty.call(TX_TOML, PROFILE.tx)) {
    throw new Error(`Unknown transaction kind ${PROFILE.tx} for ${CIRCUIT_ID}. Known: ${Object.keys(TX_TOML).join(', ')}.`);
  }
  const txToml = TX_TOML[PROFILE.tx];

  /** One Prover TOML. kind 'app' builds the chain unless overridden; 'server'
   *  passes zeros for every App Attest input, exactly as README.md says. */
  function toml(req, o = {}) {
    const tx = o.tx ?? cb;
    const list = o.list ?? LIST;
    const countryToml = list
      ? `country_list = [\n${countryRows(list.list).map(r => '  ' + JSON.stringify(r).replace(/,/g, ', ')).join(',\n')},\n]
country_list_length = ${list.length}
is_included = ${list.included}
`
      : '';
    const kindName = o.kind ?? 'app';
    const cd = o.clientData ?? clientData(req);
    let chain;
    let statementSig;
    if (kindName === 'app') {
      const as = o.assertion ?? assertion(cd);
      chain = {
        tbs: o.tbs ?? dev.tbs, certSig: o.certSig ?? dev.sig,
        attAuth: o.attAuth ?? dev.attAuth, attCdh: o.attCdh ?? attCdh, assertAuth: as.auth,
      };
      statementSig = o.statementSig ?? as.sig;
    } else if (kindName === 'server') {
      chain = o.chain ?? EMPTY_CHAIN;
      statementSig = o.statementSig ?? serverSign(cd, o.serverKey ?? server);
    } else {
      throw new Error(`Unknown fixture kind ${kindName}. Known: app, server.`);
    }
    const kindByte = o.kindByte ?? { app: KIND_APP, server: KIND_SERVER }[kindName];
    return `# Generated by scripts/coinbase-attestation-v2/generate-prover-toml.js
# Issuance part: ${o.txLabel ?? issuanceLabel}.
# Circuit: ${CIRCUIT_ID} (${PROFILE.label}).
# Statement: ${kindName} kind${kindName === 'app' ? ', SYNTHETIC App Attest chain' : ', INSECURE test server key'}.
# Case: ${o.label ?? 'accepted'}

signal_hash = ${arr(req.signal)}
domain_separator = ${arr(req.domainSeparator)}
action_hash = ${arr(req.actionHash)}
${txToml.pub(tx)}${countryToml}${oprf.publicToml(o.oprf ?? oprfValues, o.oprfPublic ?? {})}
attested_at = ${o.attestedAt ?? attestedAt}

user_address = ${arr(userAddress)}
user_signature = ${arr(req.userSignature)}
user_pubkey_x = ${arr(pub.slice(1, 33))}
user_pubkey_y = ${arr(pub.slice(33, 65))}
${txToml.priv(tx)}

client_data = ${arr(cd)}
signer_kind = ${kindByte}
statement_sig = ${arr(statementSig)}

credential_tbs = ${arr(pad(chain.tbs, TBS_MAX, 'TBS'))}
credential_tbs_len = ${chain.tbs.length}
credential_sig = ${arr(chain.certSig)}
att_auth_data = ${arr(pad(chain.attAuth, ATT_AUTH_MAX, 'attestation authData'))}
att_auth_data_len = ${chain.attAuth.length}
att_client_data_hash = ${arr(chain.attCdh)}
assertion_auth_data = ${arr(pad(chain.assertAuth, ASSERT_AUTH_MAX, 'assertion authData'))}
assertion_auth_data_len = ${chain.assertAuth.length}

${oprf.privateToml(o.oprf ?? oprfValues)}
`;
  }

  const A = requests.action;
  const writer = dir => (file, text) => {
    fs.mkdirSync(path.dirname(path.join(dir, file)), { recursive: true });
    fs.writeFileSync(path.join(dir, file), text);
    console.log('wrote', path.relative(path.dirname(dir), path.join(dir, file)));
  };
  const syn = writer(SYN_DIR);
  syn('Prover.toml', toml(A));
  syn('Prover.no-action.toml', toml(requests.noAction));

  // ---- the synthetic-anchors cases. Each changes ONE thing. ------------------
  const otherAppId = APP_ID.slice(0, -1) + 's'; // same length, so only the comparison can refuse
  const otherWallet = ethers.getBytes(ethers.Wallet.createRandom().address);
  const reSignCred = tbs => signLowS('sha256', tbs, inter, N_P384, 48);
  const otherCredTbs = credentialTbs({ x: cred.x, y: cred.y, keyId, nonce: sha256(dev.attAuth, attCdh), appId: APP_ID, serial: Buffer.from('02aabbccddee', 'hex') });
  const appCd = clientData(A);
  const devEnv = device(AAGUID_DEV);
  const otherApp = device(AAGUID_PROD, otherAppId);

  // oidc_domain_attestation's provider-key statement (oidc-domain-attestation/
  // src/provider_key.nr): "ZKProofport/PK/1" || keccak256(id) || provider ||
  // now || 256-byte modulus.
  const oidcNow = Buffer.alloc(8);
  oidcNow.writeBigUInt64BE(BigInt(attestedAt));
  const oidcStatement = Buffer.concat([
    Buffer.from('ZKProofport/PK/1'), ethers.getBytes(ethers.keccak256(ethers.toUtf8Bytes('oidc_domain_attestation'))),
    Buffer.from([0]), oidcNow, Buffer.concat([Buffer.from([0x80]), crypto.randomBytes(255)]),
  ]);
  if (oidcStatement.length !== 313) throw new Error(`OIDC statement is ${oidcStatement.length} bytes`);

  // Country only: the list rule (v1's, unchanged), the statement's country,
  // and another Coinbase circuit's material. Each changes ONE thing; where a
  // change needs the statement to follow it (kyc_tx), the statement is
  // re-made so that only the named check can refuse.
  function countryCases() {
    const c = country.toString('ascii');
    const ten = ['AA', 'AB', 'AC', 'AD', 'AE', 'AF', 'AG', 'AH', 'AI', c];
    const kycTomlPath = flagOr('--kyc-coinbase', null);
    if (!kycTomlPath) throw new Error('--kyc-coinbase <coinbase-attestation Prover.toml> is required for coinbase_country_attestation');
    const kyc = parseToml(fs.readFileSync(path.resolve(kycTomlPath), 'utf8'));
    if (Buffer.compare(Buffer.from(kyc.user_address), userAddress) !== 0) throw new Error(`${kycTomlPath} is for another wallet`);
    const kycTxCountry = txCountry(kyc);
    const kycTag = tagOf('coinbase_attestation');
    // The same wallet's nullifier in the same (domain, scope) under the KYC
    // circuit's key.
    const kycOprf = oprf.values({ circuitId: 'coinbase_attestation', address: ethers.hexlify(userAddress), scopeString: SCOPE_STRING });
    if (kycOprf.nullifier === oprfValues.nullifier) throw new Error('KYC and Country fixture keys give one nullifier');
    const kycStatement = Buffer.concat([clientData(A, { tag: kycTag, schema: KYC_SCHEMA }).subarray(0, 225), country]);
    return {
      // accepted
      exclusion_accepted: { list: { list: [otherCountry], length: 1, included: false } },
      list_full_ten: { list: { list: ten, length: 10, included: true } },
      list_single: { list: { list: [c], length: 1, included: true } },
      server_exclusion: { kind: 'server', list: { list: [otherCountry], length: 1, included: false } },
      // the list
      exclusion_refused: { list: { list: [otherCountry, c], length: 2, included: false } },
      not_in_inclusion_list: { list: { list: [otherCountry, 'ZZ'], length: 2, included: true } },
      match_past_length: { list: { list: [otherCountry, c], length: 1, included: true } },
      // Exclusion mode, so that without the emptiness check nothing else refuses it.
      list_length_zero: { list: { list: [c], length: 0, included: false } },
      list_length_eleven: { list: { list: ten, length: 11, included: true } },
      // the statement's country
      client_other_country: { clientData: clientData(A, { country: Buffer.from(otherCountry, 'ascii') }) },
      client_lowercase_country: { clientData: clientData(A, { country: Buffer.from(c.toLowerCase(), 'ascii') }) },
      server_other_country: { kind: 'server', clientData: clientData(A, { country: Buffer.from(otherCountry, 'ascii') }) },
      // another Coinbase circuit's material
      client_kyc_tag: { clientData: clientData(A, { tag: kycTag }) },
      client_kyc_schema: { clientData: clientData(A, { schema: KYC_SCHEMA }) },
      kyc_statement_replay: { kind: 'server', clientData: kycStatement },
      kyc_nullifier: { oprfPublic: { nullifier: kycOprf.nullifier } },
      kyc_tx: {
        tx: kyc,
        list: { list: [kycTxCountry], length: 1, included: true },
        clientData: clientData(A, { country: kycTxCountry }),
      },
    };
  }

  // giwa_attestation / dojang_playground only (../giwa-v2/profiles.js): the
  // record's expiry and revoked byte, another issuer, the sibling GIWA
  // circuit's and Coinbase's statements signed by the same key, and (Dojang)
  // v1's issuance transactions. Each changes ONE thing.
  function statusCases() {
    const { DAY } = GIWA_V2;
    const sib = PROFILES[PROFILE.sibling];
    const sibTag = tagOf(PROFILE.sibling);
    const kycTag = tagOf('coinbase_attestation');
    // A Coinbase KYC v2 statement for this wallet and request, as the server
    // key signs it (225 bytes); a replayer must append 8 bytes to reach 233.
    const kyc225 = clientData(A, { tag: kycTag, schema: KYC_SCHEMA, attester: COINBASE_ATTESTER }).subarray(0, 225);
    const out = {
      // accepted
      expiry_none: { clientData: clientData(A, { expiration: 0 }) },
      expiry_one_second_after: { clientData: clientData(A, { expiration: attestedAt + 1 }) },
      server_expiry_in_a_year: { kind: 'server', clientData: clientData(A, { expiration: attestedAt + 365 * DAY }) },
      // the record's status
      expired_at_attested_at: { clientData: clientData(A, { expiration: attestedAt }) },
      expired_one_second_before: { clientData: clientData(A, { expiration: attestedAt - 1 }) },
      expired_thirty_days_before: { clientData: clientData(A, { expiration: attestedAt - 30 * DAY }) },
      server_expired: { kind: 'server', clientData: clientData(A, { expiration: attestedAt - 1 }) },
      client_revoked_ff: { clientData: clientData(A, { revoked: 0xff }) },
      // another issuer, another circuit
      client_sibling_attester: { clientData: clientData(A, { attester: sib.attester }) },
      client_coinbase_attester: { clientData: clientData(A, { attester: COINBASE_ATTESTER }) },
      client_sibling_schema: { clientData: clientData(A, { schema: sib.schema }) },
      client_sibling_tag: { clientData: clientData(A, { tag: sibTag }) },
      client_coinbase_tag: { clientData: clientData(A, { tag: kycTag }) },
      sibling_statement_replay: {
        kind: 'server',
        clientData: clientData(A, { tag: sibTag, schema: sib.schema, attester: sib.attester, expiration: sib.defaultExpiration(attestedAt) }),
      },
      coinbase_statement_replay: { kind: 'server', clientData: Buffer.concat([kyc225, Buffer.alloc(8)]), statementSig: serverSign(kyc225, server) },
    };
    if (PROFILE.tx === 'self') Object.assign(out, dojangTxCases());
    return out;
  }

  // dojang_playground: v1's issuance transactions with this wallet's v2
  // request and statement unchanged, so only the transaction checks
  // (../../giwa-v2-libs/src/dojang.nr) can refuse.
  function dojangTxCases() {
    const noAction = flagOr('--dojang-no-action', null);
    const vectors = flagOr('--dojang-vectors', null);
    if (!noAction || !vectors) throw new Error('--dojang-no-action <toml> and --dojang-vectors <dir> are required for dojang_playground');
    const txOf = file => {
      const text = fs.readFileSync(path.resolve(file), 'utf8');
      const t = parseToml(text);
      if (Buffer.compare(Buffer.from(t.user_address), userAddress) !== 0) throw new Error(`${file} is for another wallet`);
      const issuance = (text.match(/^# Issuance: (.*)$/m) || [])[1];
      if (!issuance) throw new Error(`${file} does not say which issuance it holds`);
      return { tx: { raw_transaction: t.raw_transaction, tx_length: t.tx_length }, txLabel: `v1 ${path.basename(file)}: ${issuance}` };
    };
    const v = name => txOf(path.join(vectors, `${name}.toml`));
    return {
      tx_eip1559: txOf(noAction),
      tx_short_scalar: v('short_scalar'),
      tx_other_signer: v('tx_other_signer'),
      tx_wrong_contract: v('tx_wrong_contract'),
      tx_wrong_selector: v('tx_wrong_selector'),
      tx_extra_calldata: v('tx_extra_calldata'),
      tx_wrong_chain: v('tx_wrong_chain'),
      tx_no_chain: v('tx_no_chain'),
      tx_type_1: v('tx_type_1'),
      tx_length_overstated: v('tx_length_overstated'),
    };
  }

  // An EAS status statement for this wallet and request, as the server key
  // signs it for the Coinbase and GIWA circuits (their first 225 bytes).
  const easStatement = (id, schema, attester) => Buffer.concat([
    MAGIC, Buffer.from(tagOf(id)), userAddress, GIWA_V2.u64be(attestedAt), Buffer.from(schema), Buffer.from(attester),
    easUid, Buffer.from([0]), Buffer.from(A.digest), Buffer.from(scope),
  ]);

  // binance_attestation only (../binance/profile.js): the holding statement's
  // own fields, the EAS circuits' statements signed by the same key, and the
  // mint transaction. Each changes ONE thing.
  function holdingCases() {
    const replayed = s => ({ kind: 'server', clientData: s.subarray(0, PROFILE.clientDataLen), statementSig: serverSign(s, server) });
    const coinbase = easStatement('coinbase_attestation', KYC_SCHEMA, COINBASE_ATTESTER);
    const g = PROFILES.giwa_attestation;
    const giwa = Buffer.concat([easStatement('giwa_attestation', g.schema, g.attester), Buffer.alloc(8)]);
    return {
      // accepted
      token_id_zero: { clientData: clientData(A, { tokenId: 0 }) },
      token_id_max: { clientData: clientData(A, { tokenId: (1n << 256n) - 1n }) },
      // the holding
      client_balance_zero: { clientData: clientData(A, { balance: 0 }) },
      client_balance_two: { clientData: clientData(A, { balance: 2 }) },
      client_balance_ff: { clientData: clientData(A, { balance: 0xff }) },
      server_balance_zero: { kind: 'server', clientData: clientData(A, { balance: 0 }) },
      client_other_token: { clientData: clientData(A, { token: '0x984E6a7b9cb73cB7884c9ca9b1Ee625546F9D0E3' }) }, // BABT on BSC testnet
      client_other_chain: { clientData: clientData(A, { chainId: 97 }) },
      client_coinbase_tag: { clientData: clientData(A, { tag: tagOf('coinbase_attestation') }) },
      // signed by the server for another circuit
      coinbase_statement_replay: replayed(coinbase),
      giwa_statement_replay: replayed(giwa),
      ...mints.cases,
    };
  }

  const cases = {
    // ---- server kind
    server_action: { kind: 'server' },
    server_ignores_chain_fields: {
      kind: 'server',
      chain: { tbs: dev.tbs, certSig: dev.sig, attAuth: dev.attAuth, attCdh, assertAuth: assertion(appCd).auth },
    },
    server_other_key: { kind: 'server', serverKey: otherServer },
    server_high_s: { kind: 'server', statementSig: highS(serverSign(appCd, server), N_P256, 32) },
    // ---- the private kind byte
    kind_flipped_app_to_server: { kindByte: KIND_SERVER },
    kind_flipped_server_to_app: { kind: 'server', kindByte: KIND_APP },
    // Server-signed with an unknown kind byte: without the kind assert these
    // would take the server path and be ACCEPTED, so the assert is what refuses.
    kind_zero: { kind: 'server', kindByte: 0 },
    kind_unknown: { kind: 'server', kindByte: 3 },
    app_chain_with_server_signature: { statementSig: serverSign(appCd, server) },
    // ---- intermediate -> credential
    cert_bad_signature: { certSig: reSignCred(otherCredTbs) },
    cert_other_ca: { certSig: signLowS('sha256', dev.tbs, otherInter, N_P384, 48) },
    cert_other_app: { tbs: otherApp.tbs, certSig: otherApp.sig, attAuth: otherApp.attAuth },
    cert_high_s: { certSig: highS(dev.sig, N_P384, 48) },
    attestation_not_certified: { attCdh: sha256(Buffer.from('another challenge')) },
    env_development: { tbs: devEnv.tbs, certSig: devEnv.sig, attAuth: devEnv.attAuth },
    // ---- the assertion
    assertion_other_key: { assertion: assertion(appCd, { key: otherCred }) },
    assertion_wrong_rpid: { assertion: assertion(appCd, { rpId: otherAppId }) },
    assertion_counter_zero: { assertion: assertion(appCd, { counter: 0 }) },
    assertion_high_s: (() => {
      const as = assertion(appCd);
      return { assertion: { auth: as.auth, sig: highS(as.sig, N_P256, 32) } };
    })(),
    // ---- the statement
    client_wallet_mismatch: { clientData: clientData(A, { wallet: otherWallet }) },
    client_other_request: { clientData: clientData(A, { digest: requests.noAction.digest }) },
    client_other_scope: { clientData: clientData(A, { scope: oprf.fieldBytes(oprf.fieldOfString('another-scope')) }) },
    timestamp_changed: { attestedAt: attestedAt + 1 },
    stale_timestamp_resigned: { clientData: clientData(A, { timestamp: attestedAt - 3600 }) },
    // ---- another circuit's statement, signed by the same server key
    // (statement-signer serves oidc_domain_attestation too). The server's
    // signature is over the whole 313-byte provider-key statement; the
    // clientData is what a replayer can make of it in 225 bytes.
    oidc_statement_replay: { kind: 'server', clientData: oidcStatement.subarray(0, PROFILE.clientDataLen), statementSig: serverSign(oidcStatement, server) },
    oidc_statement_magic_swapped: {
      kind: 'server',
      clientData: Buffer.concat([PROFILE.holding ? BINANCE.MAGIC : MAGIC, oidcStatement.subarray(16, PROFILE.clientDataLen)]),
      statementSig: serverSign(oidcStatement, server),
    },
  };
  // What an EAS record's statement says and a token holding's does not.
  if (!PROFILE.holding) {
    Object.assign(cases, {
      server_client_revoked: { kind: 'server', clientData: clientData(A, { revoked: 1 }) },
      client_revoked: { clientData: clientData(A, { revoked: 1 }) },
      client_other_schema: { clientData: clientData(A, { schema: sha256(Buffer.from('another schema')) }) },
    });
    // A Binance holding statement (201 bytes) the same server key signed,
    // padded to this circuit's length.
    const holding = BINANCE.statement({ tag: tagOf('binance_attestation'), wallet: userAddress, timestamp: attestedAt, digest: A.digest, scope });
    cases.holding_statement_replay = {
      kind: 'server',
      clientData: Buffer.concat([holding, Buffer.alloc(PROFILE.clientDataLen - holding.length)]),
      statementSig: serverSign(holding, server),
    };
  }
  if (PROFILE.holding) Object.assign(cases, holdingCases());
  if (PROFILE.country) Object.assign(cases, countryCases());
  if (PROFILE.expiry) Object.assign(cases, statusCases());
  for (const [name, o] of Object.entries(cases)) {
    syn(path.join('test-vectors', `${name}.toml`), toml(A, { ...o, label: name }));
  }
  syn(path.join('test-vectors', 'server_no_action.toml'), toml(requests.noAction, { kind: 'server', label: 'server_no_action' }));

  // ---- the real circuit (Apple's CA 1 pinned) ---------------------------------
  const real = writer(REAL_DIR);
  real(path.join('test-vectors', 'real_server_action.toml'), toml(A, { kind: 'server', label: 'real_server_action' }));
  real(path.join('test-vectors', 'real_synthetic_ca.toml'), toml(A, { label: 'real_synthetic_ca' }));
  const v = JSON.parse(fs.readFileSync(path.join(__dirname, 'apple-vector.json'), 'utf8'));
  const hex = h => Buffer.from(h, 'hex');
  if (!anchors.readAppleCa().equals(hex(v.intermediate_key_xy))) throw new Error('the real circuit does not pin apple-vector.json\'s intermediate (CA 1)');
  real(path.join('test-vectors', 'real_apple_chain.toml'), toml(A, {
    label: 'real_apple_chain: CA 1 -> zkPassport credential (another App ID)',
    tbs: hex(v.credential_tbs),
    certSig: toLowS(hex(v.credential_sig), N_P384, 48),
  }));

  console.log('wallet:            ', wallet.address);
  console.log('App ID:            ', APP_ID);
  console.log('synthetic CA:      ', syntheticCaXY.toString('hex'));
  console.log('server test key:   ', Buffer.concat([server.x, server.y]).toString('hex'));
  console.log('credential TBS:    ', dev.tbs.length, 'bytes; attestation authData', dev.attAuth.length, 'bytes');
  console.log('attested_at:       ', attestedAt);
}

// The certificate builder and signing helpers are shared with
// ../coinbase-app-attest-poc/generate-trust-anchor-fixtures.js.
module.exports = {
  APP_ID, N_P256, N_P384, TBS_MAX, sha256, seq, tlv, credentialTbs, ecKey, signLowS, p1363ToDer, arr, pad,
};

if (require.main === module) {
  try {
    main();
  } catch (e) {
    console.error(e.message || e);
    process.exit(1);
  }
}
