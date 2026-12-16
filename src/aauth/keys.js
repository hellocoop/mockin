// aauth/keys.js — the PS's AAuth signing keys, generated at startup.
//
// One key per alg mockin signs AAuth with; ps-signing.js chooses among them
// per recipient:
//   - ML-DSA-65 (RFC 9964, kty AKP), only where the runtime does WebCrypto
//     ML-DSA (Node >= 24.7). Without it there is no ML-DSA-65 key and every
//     signature falls back to RS256.
//   - RS256, 2048-bit.
//   - Ed25519, signed with only when mock.signing_alg forces it.
// All of them are published in jwks.json.

import { generateKeyPair, exportJWK } from 'jose'

const stamp = new Date().toISOString().replace(/[:.]/g, '-')

async function makeKey(alg, kid, options = {}) {
    const { publicKey, privateKey } = await generateKeyPair(alg, {
        extractable: true,
        ...options,
    })
    // RFC 9864: alg must be fully specified — 'Ed25519', not 'EdDSA'.
    const publicJwk = await exportJWK(publicKey)
    publicJwk.kid = kid
    publicJwk.use = 'sig'
    publicJwk.alg = alg
    publicJwk.key_ops = ['verify']

    const privateJwk = await exportJWK(privateKey)
    privateJwk.kid = kid
    privateJwk.alg = alg

    return { alg, kid, privateKey, publicJwk, privateJwk }
}

async function makeMlDsa65() {
    try {
        return await makeKey('ML-DSA-65', `aauth-${stamp}-ml-dsa-65`)
    } catch {
        return null // runtime without WebCrypto ML-DSA (Node < 24.7)
    }
}

const rs256 = await makeKey('RS256', `aauth-${stamp}-rs256`, { modulusLength: 2048 })
const mlDsa65 = await makeMlDsa65()
const ed25519 = await makeKey('Ed25519', `aauth-${stamp}`)

/** alg → { alg, kid, privateKey, publicJwk, privateJwk } */
export const SIGNING_KEYS = Object.freeze({
    RS256: rs256,
    ...(mlDsa65 ? { 'ML-DSA-65': mlDsa65 } : {}),
    Ed25519: ed25519,
})

/** Every public key, RS256 (the default) first. */
export const PUBLIC_JWKS = Object.freeze(
    Object.values(SIGNING_KEYS).map((k) => k.publicJwk),
)
