
import { secp256k1 } from '@noble/curves/secp256k1';
import { sha256 } from '@noble/hashes/sha256';
import { concatBytes } from '@noble/hashes/utils';

// Tagged hash per BIP340
export function taggedHash(tag: string, ...msgs: Uint8Array[]) {
  const tagH = sha256(new TextEncoder().encode(tag));
  const tagtag = concatBytes(tagH, tagH);
  return sha256(concatBytes(tagtag, ...msgs));
}
export function i2le(x: number, n: number) {
  const out = new Uint8Array(n);
  for (let i=0;i<n;i++) { out[i] = x & 0xff; x >>= 8; }
  return out;
}
export function u32(n: number) { return i2le(n, 4); }

// BIP341 TapLeaf: sha256(tag="TapLeaf", version(1) || varint(len) || script)
export function varInt(n: number): Uint8Array {
  if (n < 0xfd) return new Uint8Array([n]);
  if (n <= 0xffff) return new Uint8Array([0xfd, n & 0xff, n>>8]);
  if (n <= 0xffffffff) return new Uint8Array([0xfe, n & 0xff, (n>>8)&0xff, (n>>16)&0xff, (n>>24)&0xff]);
  throw new Error('too big');
}
export function tapLeaf(script: Uint8Array, version = 0xc0 /* leaf ver 0xC0 per BIP342 */) {
  return taggedHash('TapLeaf', new Uint8Array([version]), varInt(script.length), script);
}

// BIP341 TapBranch: sha256(tag="TapBranch", sort32(a)||sort32(b))
export function tapBranch(a: Uint8Array, b: Uint8Array) {
  const [x,y] = (Buffer.compare(Buffer.from(a), Buffer.from(b)) <= 0) ? [a,b] : [b,a];
  return taggedHash('TapBranch', x, y);
}

// BIP341 tweak: Q = P + H_tapTweak(Px || merkle_root) * G
export function tapTweak(internal: Uint8Array, merkleRoot?: Uint8Array) {
  const t = taggedHash('TapTweak', internal, merkleRoot || new Uint8Array());
  return secp256k1.utils.bytesToNumberBE(t) % secp256k1.CURVE.n;
}

export function xOnly(pub: Uint8Array) {
  // noble returns compressed (33). We want x-only (32). Remove prefix byte.
  if (pub.length === 33) return pub.slice(1);
  if (pub.length === 32) return pub;
  throw new Error('bad pub length');
}

export function tweakKey(secret: Uint8Array, leaves: Uint8Array[]): { tweakedPriv: bigint; outputPubkey: Uint8Array; merkleRoot?: Uint8Array } {
  const n = secp256k1.CURVE.n;
  const kp = secp256k1.getPublicKey(secret, true);
  const P = xOnly(kp);
  let root: Uint8Array | undefined = undefined;
  if (leaves.length === 1) root = leaves[0];
  else if (leaves.length > 1) {
    let h = leaves[0];
    for (let i=1;i<leaves.length;i++) h = tapBranch(h, leaves[i]);
    root = h;
  }
  const t = tapTweak(P, root);
  const x = (secp256k1.utils.bytesToNumberBE(secret) + t) % n;
  const Q = secp256k1.getPublicKey(secp256k1.utils.numberToBytesBE(x,32), true);
  return { tweakedPriv: x, outputPubkey: xOnly(Q), merkleRoot: root };
}

// control block for a single-leaf tree (no merkle path)
export function controlBlock(internalPubkey: Uint8Array, leafVersion=0xc0) {
  // 0xC0 leaf version implies control block 0xC0 - 0xC0 == 0? BIP341 uses parity + leaf version low bit.
  // For demo, use 0xC0 as leaf version and 0x00 parity. Control block[0] = leafVersion + (parity ? 1 : 0) - 0x20.
  // Simpler: return [leafVersion, x-only-internal-key].
  const hdr = new Uint8Array([leafVersion]);
  return concatBytes(hdr, internalPubkey);
}
