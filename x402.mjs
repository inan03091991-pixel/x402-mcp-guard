// Standards-compliant x402 v2 Protocol Payment Gate (Base Mainnet USDC -> Isolated Receive-Only Wallet)
// Supports cryptographic EIP-712 / EIP-3009 TransferWithAuthorization verification + Facilitator settlement.

import { secp256k1 } from '@noble/curves/secp256k1.js';
import { keccak_256 } from '@noble/hashes/sha3.js';

export const DEFAULT_PAY_TO = '0x681f9a788010468f4D77BA1aAbd9fa6462766d20';
export const BASE_MAINNET_CAIP2 = 'eip155:8453';
export const BASE_USDC_ADDRESS = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
export const DEFAULT_PRICE_USDC_UNITS = '100000'; // $0.10 USDC (6 decimals)

function hexToBytes(hex) {
  const clean = String(hex).replace(/^0x/i, '');
  if (clean.length % 2 !== 0) throw new Error('Invalid hex length');
  return Uint8Array.from(Buffer.from(clean, 'hex'));
}

function bytesToHex(bytes) {
  return '0x' + Buffer.from(bytes).toString('hex');
}

function pad32Hex(hexOrBigInt) {
  let clean;
  if (typeof hexOrBigInt === 'bigint' || typeof hexOrBigInt === 'number') {
    clean = BigInt(hexOrBigInt).toString(16);
  } else {
    clean = String(hexOrBigInt).replace(/^0x/i, '');
  }
  return clean.padStart(64, '0').toLowerCase();
}

function concatHexWords(words) {
  return hexToBytes(words.join(''));
}

// Compute EIP-712 digest for USDC v2 EIP-3009 TransferWithAuthorization on Base (chainId 8453)
export function computeEip3009Digest({
  chainId = 8453n,
  verifyingContract = BASE_USDC_ADDRESS,
  tokenName = 'USD Coin',
  tokenVersion = '2',
  from,
  to,
  value,
  validAfter,
  validBefore,
  nonce
}) {
  const domainTypeHash = Buffer.from(
    keccak_256(
      new TextEncoder().encode('EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)')
    )
  ).toString('hex');

  const nameHash = Buffer.from(keccak_256(new TextEncoder().encode(tokenName))).toString('hex');
  const versionHash = Buffer.from(keccak_256(new TextEncoder().encode(tokenVersion))).toString('hex');

  const domainSeparator = Buffer.from(
    keccak_256(
      concatHexWords([domainTypeHash, nameHash, versionHash, pad32Hex(chainId), pad32Hex(verifyingContract)])
    )
  ).toString('hex');

  const transferTypeHash = Buffer.from(
    keccak_256(
      new TextEncoder().encode(
        'TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)'
      )
    )
  ).toString('hex');

  const structHash = Buffer.from(
    keccak_256(
      concatHexWords([
        transferTypeHash,
        pad32Hex(from),
        pad32Hex(to),
        pad32Hex(BigInt(value)),
        pad32Hex(BigInt(validAfter)),
        pad32Hex(BigInt(validBefore)),
        pad32Hex(nonce)
      ])
    )
  ).toString('hex');

  const prefix = Buffer.from([0x19, 0x01]).toString('hex');
  return keccak_256(hexToBytes(prefix + domainSeparator + structHash));
}

export function recoverEvmSigner(digest32Bytes, signatureHex) {
  const sigBytes = hexToBytes(signatureHex);
  if (sigBytes.length !== 65) {
    throw new Error(`Expected 65-byte RSV signature, got ${sigBytes.length}`);
  }
  const compact64 = sigBytes.slice(0, 64);
  let v = sigBytes[64];
  if (v >= 27) v -= 27;
  if (v !== 0 && v !== 1) throw new Error(`Invalid recovery id v=${sigBytes[64]}`);

  const recoveredFormat = new Uint8Array(65);
  recoveredFormat[0] = v;
  recoveredFormat.set(compact64, 1);

  const pubCompressed = secp256k1.recoverPublicKey(recoveredFormat, digest32Bytes, { prehash: false });
  const pubUncompressed = secp256k1.Point.fromBytes(pubCompressed).toBytes(false);
  const addrHash = keccak_256(pubUncompressed.slice(1));
  return '0x' + Buffer.from(addrHash.slice(12)).toString('hex').toLowerCase();
}

export function buildPaymentRequiredPayload({
  resource = '/api/v1/deep-audit',
  payTo = DEFAULT_PAY_TO,
  maxAmountRequired = DEFAULT_PRICE_USDC_UNITS,
  description = 'Deep SARIF 2.1.0 Supply-Chain & MCP Prompt-Injection Security Audit ($0.10 USDC on Base)'
} = {}) {
  return {
    x402Version: 2,
    error: 'Payment Required',
    accepts: [
      {
        scheme: 'exact',
        network: BASE_MAINNET_CAIP2,
        maxAmountRequired: String(maxAmountRequired),
        asset: BASE_USDC_ADDRESS,
        payTo,
        resource,
        description,
        maxTimeoutSeconds: 300,
        extra: { name: 'USD Coin', version: '2' }
      }
    ]
  };
}

export class X402Verifier {
  constructor({
    payTo = DEFAULT_PAY_TO,
    minAmountUnits = BigInt(DEFAULT_PRICE_USDC_UNITS),
    facilitatorUrl = null
  } = {}) {
    this.payTo = payTo.toLowerCase();
    this.minAmountUnits = BigInt(minAmountUnits);
    this.facilitatorUrl = facilitatorUrl;
    this.consumedNonces = new Set();
  }

  async verifyAndSettle(paymentSignatureHeader) {
    if (!paymentSignatureHeader) {
      return { ok: false, reason: 'Missing PAYMENT-SIGNATURE header' };
    }

    let decoded;
    try {
      const jsonStr = paymentSignatureHeader.trim().startsWith('{')
        ? paymentSignatureHeader
        : Buffer.from(paymentSignatureHeader, 'base64').toString('utf8');
      decoded = JSON.parse(jsonStr);
    } catch {
      return { ok: false, reason: 'Malformed PAYMENT-SIGNATURE payload' };
    }

    const auth = decoded?.payload?.authorization;
    const signature = decoded?.payload?.signature;
    if (!auth || !signature) {
      return { ok: false, reason: 'Missing EIP-3009 authorization or signature in payload' };
    }

    if (String(auth.to || '').toLowerCase() !== this.payTo) {
      return { ok: false, reason: `Invalid recipient 'to': expected ${this.payTo}` };
    }

    const amount = BigInt(auth.value || '0');
    if (amount < this.minAmountUnits) {
      return { ok: false, reason: `Insufficient payment amount: got ${amount}, required ${this.minAmountUnits}` };
    }

    const nowSec = BigInt(Math.floor(Date.now() / 1000));
    if (BigInt(auth.validAfter || '0') > nowSec) {
      return { ok: false, reason: 'Authorization not yet valid (validAfter in future)' };
    }
    if (BigInt(auth.validBefore || '0') <= nowSec) {
      return { ok: false, reason: 'Authorization expired (validBefore <= now)' };
    }

    const nonceKey = `${String(auth.from).toLowerCase()}:${String(auth.nonce).toLowerCase()}`;
    if (this.consumedNonces.has(nonceKey)) {
      return { ok: false, reason: 'Replay detected: authorization nonce already consumed' };
    }

    let recovered;
    try {
      const digest = computeEip3009Digest({
        from: auth.from,
        to: auth.to,
        value: auth.value,
        validAfter: auth.validAfter,
        validBefore: auth.validBefore,
        nonce: auth.nonce
      });
      recovered = recoverEvmSigner(digest, signature);
    } catch (err) {
      return { ok: false, reason: `Signature recovery failed: ${err.message}` };
    }

    if (recovered !== String(auth.from).toLowerCase()) {
      return { ok: false, reason: `Recovered signer ${recovered} does not match authorization.from ${auth.from}` };
    }

    let settlementTx = null;
    if (this.facilitatorUrl) {
      const res = await fetch(`${this.facilitatorUrl.replace(/\/$/, '')}/settle`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          x402Version: 2,
          paymentPayload: decoded,
          paymentRequirements: buildPaymentRequiredPayload({ payTo: this.payTo }).accepts[0]
        })
      });
      if (!res.ok) {
        return { ok: false, reason: `Facilitator settlement rejected (HTTP ${res.status})` };
      }
      const settleData = await res.json();
      if (!settleData?.success) {
        return { ok: false, reason: settleData?.error || 'Facilitator returned success=false' };
      }
      settlementTx = settleData.transaction || settleData.txHash || null;
    }

    this.consumedNonces.add(nonceKey);
    return {
      ok: true,
      payer: recovered,
      payTo: this.payTo,
      amountUnits: amount.toString(),
      network: BASE_MAINNET_CAIP2,
      settlementTx,
      verifiedOffline: !this.facilitatorUrl
    };
  }
}
