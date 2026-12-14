// Signature algorithms (§Signature Algorithms). AAuth verifiers accept
// RS256, ML-DSA-44, ML-DSA-65 and ML-DSA-87 (RFC 9964, JWK kty AKP). Agent
// providers are moving to ML-DSA-65 keys, and the agent's cnf key to RS256
// with a 2048-bit modulus (RFC 7518 §3.3); a smaller RSA key is refused.
//
// ML-DSA needs WebCrypto ML-DSA (Node >= 24.7); those cases skip on a
// runtime without it, where mockin also does not advertise the algorithm.

import { expect } from 'chai'
import { generateKeyPairSync } from 'crypto'
import {
    decodeJwt, decodeProtectedHeader, generateKeyPair, exportJWK,
    calculateJwkThumbprint,
} from 'jose'
import Fastify from 'fastify'

import api from '../../src/api.js'
import { ML_DSA_ALGS, runtimeVerifies } from '../../src/aauth/algorithms.js'
import {
    installMocks,
    mintServer,
    mintAgentToken,
    mintResourceToken,
    signedRequest,
    signedHwkRequest,
    requestPersonToken,
    endpointPath,
    psMetadata,
    AGENT_SERVER_URL,
    RESOURCE_SERVER_URL,
} from './helpers.js'

const fastify = Fastify()
api(fastify)

/** An RS256 key pair as JWKs carrying alg, and its thumbprint. */
async function rsaKey(modulusLength) {
    const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength })
    const publicJwk = { ...publicKey.export({ format: 'jwk' }), alg: 'RS256' }
    const privateJwk = { ...privateKey.export({ format: 'jwk' }), alg: 'RS256' }
    return { publicJwk, privateJwk, jkt: await calculateJwkThumbprint(publicJwk) }
}

async function mlDsaKey(alg) {
    const { publicKey, privateKey } = await generateKeyPair(alg, { extractable: true })
    const publicJwk = await exportJWK(publicKey)
    const privateJwk = await exportJWK(privateKey)
    return { publicJwk, privateJwk, jkt: await calculateJwkThumbprint(publicJwk) }
}

/** Add a server key from mintServer to that server's trusted JWKS. */
async function trustKey(serverUrl, server) {
    const cfg = (await fastify.inject({ method: 'GET', url: '/mock/aauth' })).json()
    const trusted = { ...(cfg.trusted_servers || {}) }
    const entry = { ...trusted[serverUrl] }
    entry.jwks = { keys: [...(entry.jwks?.keys || []), server.publicJwk] }
    trusted[serverUrl] = entry
    await fastify.inject({
        method: 'PUT',
        url: '/mock/aauth',
        headers: { 'content-type': 'application/json' },
        payload: JSON.stringify({ trusted_servers: trusted }),
    })
}

/** POST a body to a published endpoint, signed with `signingKey`. */
async function post(field, { body, agentToken, signingKey }) {
    const path = await endpointPath(fastify, field)
    const { headers, payload } = await signedRequest({
        method: 'POST', path, body, agentToken, signingKey,
    })
    return fastify.inject({ method: 'POST', url: path, headers, payload })
}

describe('AAuth signature algorithms: RS256, ML-DSA-44, ML-DSA-65 and ML-DSA-87', function () {
    beforeEach(async function () {
        await installMocks(fastify)
    })

    it('advertises RS256, then each ML-DSA parameter set the runtime verifies', async function () {
        const res = await fastify.inject({
            method: 'POST',
            url: await endpointPath(fastify, 'person_token_endpoint'),
            headers: { 'content-type': 'application/json' },
            payload: JSON.stringify({ resource: RESOURCE_SERVER_URL }),
        })
        expect(res.statusCode).to.equal(401)
        const header = res.headers['accept-signature-alg']
        const { accept_signature_algs } = await psMetadata(fastify)
        expect(accept_signature_algs).to.include.members(['Ed25519', 'RS256'])
        // ML-DSA-44 and ML-DSA-87 come right after ML-DSA-65.
        expect(accept_signature_algs.slice(2)).to.deep.equal(
            ['ML-DSA-65', 'ML-DSA-44', 'ML-DSA-87'].filter(runtimeVerifies),
        )
        // Accept-Signature-Alg is the same list (an RFC 8941 List of Tokens).
        expect(header.split(/,\s*/)).to.deep.equal(accept_signature_algs)
        expect(accept_signature_algs).to.not.include('EdDSA')
    })

    it('accepts an RS256 agent token with an RS256 2048-bit cnf key', async function () {
        const ap = await mintServer(AGENT_SERVER_URL, 'as-rsa-1', 'RS256')
        await trustKey(AGENT_SERVER_URL, ap)
        const cnf = await rsaKey(2048)
        const agentToken = await mintAgentToken({ signer: ap, cnf_jwk: cnf.publicJwk })
        expect(decodeProtectedHeader(agentToken).alg).to.equal('RS256')

        const res = await post('person_token_endpoint', {
            body: { resource: RESOURCE_SERVER_URL },
            agentToken,
            signingKey: cnf.privateJwk,
        })
        expect(res.statusCode, res.payload).to.equal(200)
        const claims = decodeJwt(res.json().person_token)
        expect(await calculateJwkThumbprint(claims.cnf.jwk)).to.equal(cnf.jkt)
    })

    it('rejects an RS256 cnf key under 2048 bits', async function () {
        const cnf = await rsaKey(1024)
        const agentToken = await mintAgentToken({ cnf_jwk: cnf.publicJwk })
        const res = await post('person_token_endpoint', {
            body: { resource: RESOURCE_SERVER_URL },
            agentToken,
            signingKey: cnf.privateJwk,
        })
        expect(res.statusCode).to.equal(401)
        expect(res.json().error).to.equal('signature_verification_failed')
        expect(res.json().detail).to.match(/1024 bits/)
        expect(res.headers['signature-error']).to.match(/error=invalid_key/)
    })

    for (const alg of ML_DSA_ALGS) {
        describe(alg, function () {
            before(function () {
                if (!runtimeVerifies(alg)) this.skip()
            })

            it(`verifies an ${alg} agent token with an RS256 2048-bit cnf key, end to end`, async function () {
                // Agent provider and resource both sign with this alg; the
                // agent signs its requests with its RS256 cnf key.
                const ap = await mintServer(AGENT_SERVER_URL, `as-${alg}-1`, alg)
                const rs = await mintServer(RESOURCE_SERVER_URL, `rs-${alg}-1`, alg)
                expect(ap.publicJwk).to.include({ kty: 'AKP', alg })
                await trustKey(AGENT_SERVER_URL, ap)
                await trustKey(RESOURCE_SERVER_URL, rs)
                const cnf = await rsaKey(2048)

                const agentToken = await mintAgentToken({ signer: ap, cnf_jwk: cnf.publicJwk })
                expect(decodeProtectedHeader(agentToken).alg).to.equal(alg)

                // Person token.
                const personRes = await post('person_token_endpoint', {
                    body: { resource: RESOURCE_SERVER_URL },
                    agentToken,
                    signingKey: cnf.privateJwk,
                })
                expect(personRes.statusCode, personRes.payload).to.equal(200)
                const { person_token } = personRes.json()
                const personClaims = decodeJwt(person_token)
                expect(personClaims.cnf.jwk).to.include({
                    kty: 'RSA', n: cnf.publicJwk.n, e: cnf.publicJwk.e, alg: 'RS256',
                })

                // Auth token: a resource token signed with this alg, bound to
                // the RS256 key.
                const resourceToken = await mintResourceToken({
                    presentedToken: person_token,
                    agent_jkt: cnf.jkt,
                    signer: rs,
                })
                expect(decodeProtectedHeader(resourceToken).alg).to.equal(alg)
                const authRes = await post('auth_token_endpoint', {
                    body: { resource_token: resourceToken, presented_token: person_token },
                    agentToken,
                    signingKey: cnf.privateJwk,
                })
                expect(authRes.statusCode, authRes.payload).to.equal(200)
                const authClaims = decodeJwt(authRes.json().auth_token)
                expect(await calculateJwkThumbprint(authClaims.cnf.jwk)).to.equal(cnf.jkt)
                expect(authClaims.sub).to.equal(personClaims.sub)
            })

            it(`verifies an HTTP signature from an ${alg} cnf key`, async function () {
                const cnf = await mlDsaKey(alg)
                const agentToken = await mintAgentToken({ cnf_jwk: cnf.publicJwk })
                const res = await post('person_token_endpoint', {
                    body: { resource: RESOURCE_SERVER_URL },
                    agentToken,
                    signingKey: cnf.privateJwk,
                })
                expect(res.statusCode, res.payload).to.equal(200)
                const claims = decodeJwt(res.json().person_token)
                expect(claims.cnf.jwk).to.include({ kty: 'AKP', alg, pub: cnf.publicJwk.pub })
                expect(await calculateJwkThumbprint(claims.cnf.jwk)).to.equal(cnf.jkt)
            })

            it(`rejects an ${alg} agent token whose key the issuer does not publish`, async function () {
                const stranger = await mintServer(AGENT_SERVER_URL, `as-${alg}-1`, alg)
                const agentToken = await mintAgentToken({ signer: stranger })
                const res = await requestPersonToken(fastify, { agentToken })
                expect(res.statusCode).to.equal(401)
                expect(res.json().error).to.equal('invalid_jwt')
            })
        })
    }

    // Bootstrap takes the agent's key under the hwk scheme and copies it
    // into the bootstrap token's cnf.jwk.
    const BOOTSTRAP_KEYS = [
        ['RS256', () => rsaKey(2048)],
        ...ML_DSA_ALGS.map((alg) => [alg, () => mlDsaKey(alg)]),
    ]
    for (const [alg, makeKey] of BOOTSTRAP_KEYS) {
        it(`bootstraps with an ${alg} hwk key`, async function () {
            if (alg.startsWith('ML-DSA') && !runtimeVerifies(alg)) this.skip()
            const key = await makeKey()
            const init = await signedHwkRequest({
                method: 'POST',
                path: '/aauth/bootstrap',
                body: { agent_server: AGENT_SERVER_URL },
                signingKey: key.privateJwk,
            })
            const initRes = await fastify.inject({
                method: 'POST', url: '/aauth/bootstrap',
                headers: init.headers, payload: init.payload,
            })
            expect(initRes.statusCode, initRes.payload).to.equal(202)

            const path = new URL(initRes.headers.location).pathname
            const poll = await signedHwkRequest({
                method: 'GET', path, signingKey: key.privateJwk,
            })
            const pollRes = await fastify.inject({
                method: 'GET', url: path, headers: poll.headers,
            })
            expect(pollRes.statusCode, pollRes.payload).to.equal(200)
            const { cnf } = decodeJwt(pollRes.json().bootstrap_token)
            expect(cnf.jwk).to.deep.equal(key.publicJwk)
            expect(await calculateJwkThumbprint(cnf.jwk)).to.equal(key.jkt)
        })
    }
})
