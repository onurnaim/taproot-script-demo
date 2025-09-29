
import { secp256k1 } from '@noble/curves/secp256k1';

export const OP_CHECKSIG = 0xAC;

export function pushData(data: Uint8Array): Uint8Array {
  if (data.length < 0x4c) return new Uint8Array([data.length, ...data]);
  if (data.length <= 0xff) return new Uint8Array([0x4c, data.length, ...data]);
  throw new Error('too long for this demo');
}

// Script: <xonly_pubkey> OP_CHECKSIG
export function scriptP2TRCheckSig(xonlyPub: Uint8Array): Uint8Array {
  return new Uint8Array([...pushData(xonlyPub), OP_CHECKSIG]);
}
