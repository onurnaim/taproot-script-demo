
import { secp256k1 } from '@noble/curves/secp256k1';
import { tapLeaf, tweakKey, xOnly, controlBlock } from './taproot.js';
import { scriptP2TRCheckSig } from './script.js';

// random internal key
const sk = secp256k1.utils.randomPrivateKey();
const P = xOnly(secp256k1.getPublicKey(sk, true));

// build tapleaf for <pub> OP_CHECKSIG
const leafScript = scriptP2TRCheckSig(P);
const leafHash = tapLeaf(leafScript);

// tweak
const { tweakedPriv, outputPubkey, merkleRoot } = tweakKey(sk, [leafHash]);

console.log('Internal xonly pubkey:', Buffer.from(P).toString('hex'));
console.log('Leaf script:', Buffer.from(leafScript).toString('hex'));
console.log('Tapleaf hash:', Buffer.from(leafHash).toString('hex'));
console.log('Tweaked xonly output pubkey (P2TR):', Buffer.from(outputPubkey).toString('hex'));
console.log('Merkle root:', merkleRoot ? Buffer.from(merkleRoot).toString('hex') : '');

const ctrl = controlBlock(P, 0xc0);
console.log('Control block (demo):', Buffer.from(ctrl).toString('hex'));

// sign a message using tweaked private key (BIP340 Schnorr)
const m = new TextEncoder().encode('hello taproot');
const sig = secp256k1.schnorr.sign(m, secp256k1.utils.numberToBytesBE(tweakedPriv,32));
const ok = secp256k1.schnorr.verify(sig, m, outputPubkey);
console.log('Signature valid under tweaked pubkey?', ok);
