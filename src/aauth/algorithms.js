// aauth/algorithms.js — the accepted-algorithm table.
//
// Protocol -10/-11 §Signature Algorithms: `alg` is REQUIRED, MUST be fully
// specified, and implementations MUST NOT accept `none`, the polymorphic
// `EdDSA` identifier, or any symmetric algorithm. There is no transition
// allowance, so an `EdDSA` JWT is rejected rather than tolerated.
//
// AAuth requires every party to verify RS256 and ML-DSA-65 (RFC 9964,
// JWK kty `AKP`). Ed25519 stays accepted: it is what mockin signs with
// today and what deployed agent providers still sign with.
//
// `@hellocoop/httpsig` 2.0 already excludes `EdDSA` from its own
// SignatureAlgorithm table, so this list covers the JWTs mockin verifies
// itself: agent tokens, sub-agent tokens, resource tokens and presented
// tokens. It is also what mockin advertises, in Accept-Signature-Alg and
// as `accept_signature_algs` in its metadata.

export const SIGNING_ALG = 'Ed25519'

// jose verifies ML-DSA through WebCrypto, which Node has from 24.7.0.
// `engines` still admits Node 22, which cannot, so ML-DSA-65 is accepted
// and advertised only where the runtime can verify it.
export const ML_DSA_65_SUPPORTED = (() => {
    try {
        return globalThis.SubtleCrypto?.supports?.('verify', 'ML-DSA-65') === true
    } catch {
        return false
    }
})()

export const ACCEPTED_JWT_ALGS = [
    SIGNING_ALG,
    'RS256',
    ...(ML_DSA_65_SUPPORTED ? ['ML-DSA-65'] : []),
]

/**
 * jose accepts `EdDSA` and would happily verify it. Reject it (and any
 * other unlisted alg) explicitly so the failure names the algorithm.
 * @returns {string|null} an error message, or null when acceptable.
 */
export function checkJwtAlg(alg) {
    if (!alg) return 'JWT header missing alg'
    if (!ACCEPTED_JWT_ALGS.includes(alg)) {
        return `unacceptable alg "${alg}": one of ${ACCEPTED_JWT_ALGS.join(', ')} required (a fully-specified identifier; the polymorphic "EdDSA" MUST NOT be accepted)`
    }
    return null
}
