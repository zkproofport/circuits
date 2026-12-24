/** Inputs for real-mint-check.sh (read its header):
 *    node real-mint.js <transactions.json> <out-dir>
 *  Writes <name>.toml per case and cases.txt (`name~accept` or `name~<refusal>`). */
const fs = require('fs');
const path = require('path');
const { ethers } = require('../node_modules/ethers');

const [, , IN, OUT] = process.argv;
if (!IN || !OUT) throw new Error('usage: real-mint.js <transactions.json> <out-dir>');
const ATTEST = ethers.id('attest(address)').slice(0, 10);
const TX_MAX = 300;
const arr = b => `[${Array.from(b).join(', ')}]`;

const txs = JSON.parse(fs.readFileSync(IN, 'utf8'));
if (!Array.isArray(txs) || !txs.length) throw new Error(`${IN} holds no transactions`);
const cases = [];
txs.forEach((t, i) => {
  const type = Number(t.type);
  if (type !== 0) throw new Error(`transaction ${i} is type ${type}; this script rebuilds legacy ones`);
  const tx = ethers.Transaction.from({
    type, chainId: Number((BigInt(t.v) - 35n) / 2n), nonce: Number(t.nonce), gasPrice: BigInt(t.gasPrice),
    gasLimit: BigInt(t.gas), to: t.to, value: BigInt(t.value), data: t.input,
    signature: { r: ethers.toBeHex(t.r, 32), s: ethers.toBeHex(t.s, 32), v: Number(t.v) },
  });
  if (tx.hash !== t.hash) throw new Error(`transaction ${i}: the rebuilt bytes do not hash to its hash`);
  if (tx.from !== ethers.getAddress(t.from)) throw new Error(`transaction ${i}: recovered another sender`);
  const raw = ethers.getBytes(tx.serialized);
  const pub = ethers.getBytes(tx.fromPublicKey);
  const padded = new Uint8Array(TX_MAX);
  padded.set(raw);
  const write = (name, wallet, want) => {
    fs.writeFileSync(path.join(OUT, `${name}.toml`), `wallet = ${arr(wallet)}
raw_transaction = ${arr(padded)}
tx_length = ${raw.length}
issuer_pubkey_x = ${arr(pub.slice(1, 33))}
issuer_pubkey_y = ${arr(pub.slice(33))}
`);
    cases.push(`${name}~${want}`);
  };
  const named = ethers.getBytes(ethers.dataSlice(t.input, 16, 36));
  if (t.input.startsWith(ATTEST)) {
    write(`mint_${i}`, named, 'accept');
    const other = Uint8Array.from(named);
    other[19] ^= 1;
    write(`mint_${i}_other_wallet`, other, 'BABT was minted to another wallet');
  } else {
    write(`call_${i}`, named, 'Mint transaction does not call attest(address)');
  }
});
fs.writeFileSync(path.join(OUT, 'cases.txt'), cases.join('\n') + '\n');
console.log(`  ${txs.length} transactions rebuilt; every hash and sender matches`);
