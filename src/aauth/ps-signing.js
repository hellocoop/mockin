// aauth/ps-signing.js — the PS's signing key, chosen per recipient.
//
// Mockin's counterpart of Hellō Wallet's svr/src/aauth/ps-signing.js
// (AAuth #21). A signer chooses from the recipient's accept_signature_algs:
// ML-DSA-65 when the recipient lists it, RS256 otherwise. That includes a
// recipient that publishes no list and one whose metadata cannot be had:
// every AAuth verifier accepts RS256. This applies to every signature
// mockin makes as a PS:
//   - person, auth and bootstrap tokens, chosen by the token's aud;
//   - its jwks_uri-scheme R3 fetch, chosen by the resource it calls.
//
// mock.signing_alg ('RS256', 'ML-DSA-65' or 'Ed25519') forces one alg for
// every signature, so a test can sign with a given alg on purpose.

import { getConfig } from './mock.js'
import { getEntity } from './entity-cache.js'
import { SIGNING_KEYS } from './keys.js'

export const ML_DSA_65 = 'ML-DSA-65'
export const RS256 = 'RS256'

/**
 * The alg to sign with for a recipient, from its metadata.
 * @param {object|null} metadata the recipient's AAuth metadata document
 * @returns {'ML-DSA-65' | 'RS256'}
 */
export function chooseSigningAlg(metadata) {
    const accepted = metadata?.accept_signature_algs
    if (
        Array.isArray(accepted) &&
        accepted.includes(ML_DSA_65) &&
        SIGNING_KEYS[ML_DSA_65]
    ) {
        return ML_DSA_65
    }
    return RS256
}

/**
 * The recipient's metadata: from mock.trusted_servers, the entity cache, or
 * a fetch of its well-known document. null when it cannot be had.
 */
export async function recipientMetadata(server, dwk) {
    if (!server) return null
    try {
        return (await getEntity(server, dwk)).metadata
    } catch {
        return null
    }
}

/**
 * The key for a token or request whose recipient is `server`, which
 * publishes `dwk`.
 * @returns {Promise<{ alg, kid, privateKey, publicJwk, privateJwk }>}
 */
export async function signingKeyFor(server, dwk) {
    const forced = getConfig().signing_alg
    if (forced) return SIGNING_KEYS[forced]
    return SIGNING_KEYS[chooseSigningAlg(await recipientMetadata(server, dwk))]
}
