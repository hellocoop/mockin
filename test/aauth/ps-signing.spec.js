// Per-recipient signing (ps-signing.js): ML-DSA-65 when the recipient's
// accept_signature_algs lists it, RS256 otherwise, including a recipient
// with no list or no reachable metadata. mock.signing_alg forces one alg.

import { expect } from 'chai'
import {
    decodeProtectedHeader, jwtVerify, createLocalJWKSet,
} from 'jose'
import Fastify from 'fastify'

import api from '../../src/api.js'
import { SIGNING_KEYS } from '../../src/aauth/keys.js'
import { chooseSigningAlg } from '../../src/aauth/ps-signing.js'
import {
    installMocks,
    requestPersonToken,
    personAndResourceToken,
    postAuthToken,
    agentServer,
    resourceServer,
    AGENT_SERVER_URL,
    RESOURCE_SERVER_URL,
} from './helpers.js'

const fastify = Fastify()
api(fastify)

const ML_DSA_65 = SIGNING_KEYS['ML-DSA-65']
const itMlDsa = ML_DSA_65 ? it : it.skip

async function putMock(patch) {
    return fastify.inject({
        method: 'PUT',
        url: '/mock/aauth',
        headers: { 'content-type': 'application/json' },
        payload: JSON.stringify(patch),
    })
}

// The helpers' resource, now publishing an accept_signature_algs list.
async function resourceLists(accept_signature_algs) {
    await putMock({
        trusted_servers: {
            [AGENT_SERVER_URL]: {
                metadata: {
                    issuer: AGENT_SERVER_URL,
                    jwks_uri: `${AGENT_SERVER_URL}/.well-known/jwks.json`,
                    name: 'Mock Agent Server',
                },
                jwks: { keys: [agentServer.publicJwk] },
            },
            [RESOURCE_SERVER_URL]: {
                metadata: {
                    issuer: RESOURCE_SERVER_URL,
                    jwks_uri: `${RESOURCE_SERVER_URL}/.well-known/jwks.json`,
                    name: 'Mock Resource Server',
                    accept_signature_algs,
                },
                jwks: { keys: [resourceServer.publicJwk] },
            },
        },
    })
}

async function publishedJwks() {
    const res = await fastify.inject({ method: 'GET', url: '/aauth/jwks.json' })
    return createLocalJWKSet(res.json())
}

describe('AAuth per-recipient signing', function () {
    beforeEach(async function () {
        await installMocks(fastify)
    })

    describe('chooseSigningAlg', function () {
        const cases = [
            [['ML-DSA-65', 'RS256'], ML_DSA_65 ? 'ML-DSA-65' : 'RS256'],
            [['ML-DSA-44', 'ML-DSA-87', 'RS256'], 'RS256'],
            [['Ed25519'], 'RS256'],
            [[], 'RS256'],
        ]
        for (const [list, expected] of cases) {
            it(`${JSON.stringify(list)} → ${expected}`, function () {
                expect(chooseSigningAlg({ accept_signature_algs: list })).to.equal(expected)
            })
        }
        it('no list → RS256', function () {
            expect(chooseSigningAlg({ issuer: 'https://rs.example' })).to.equal('RS256')
        })
        it('no metadata → RS256', function () {
            expect(chooseSigningAlg(null)).to.equal('RS256')
        })
    })

    itMlDsa('signs person and auth tokens ML-DSA-65 for a resource that lists it', async function () {
        await resourceLists(['ML-DSA-65', 'RS256', 'Ed25519'])
        const { body, agentToken, person_token } = await personAndResourceToken(fastify, {
            resource: { scope: 'openid' },
        })
        const personHeader = decodeProtectedHeader(person_token)
        expect(personHeader.alg).to.equal('ML-DSA-65')
        expect(personHeader.kid).to.equal(ML_DSA_65.kid)

        // The ML-DSA-65 person token verifies as the presented token.
        const res = await postAuthToken(fastify, { body, agentToken })
        expect(res.statusCode, res.payload).to.equal(200)
        const { auth_token } = res.json()
        expect(decodeProtectedHeader(auth_token)).to.include({
            alg: 'ML-DSA-65', kid: ML_DSA_65.kid,
        })

        const jwks = await publishedJwks()
        for (const token of [person_token, auth_token]) {
            await jwtVerify(token, jwks, { algorithms: ['ML-DSA-65'] })
        }
    })

    it('signs RS256 for a resource that lists no ML-DSA-65', async function () {
        await resourceLists(['ML-DSA-44', 'ML-DSA-87', 'Ed25519'])
        const { body, agentToken, person_token } = await personAndResourceToken(fastify, {
            resource: { scope: 'openid' },
        })
        expect(decodeProtectedHeader(person_token)).to.include({
            alg: 'RS256', kid: SIGNING_KEYS.RS256.kid,
        })
        const res = await postAuthToken(fastify, { body, agentToken })
        expect(res.statusCode, res.payload).to.equal(200)
        const { auth_token } = res.json()
        expect(decodeProtectedHeader(auth_token).alg).to.equal('RS256')
        await jwtVerify(auth_token, await publishedJwks(), { algorithms: ['RS256'] })
    })

    it('signs RS256 when the resource metadata cannot be had', async function () {
        const realFetch = globalThis.fetch
        let fetched
        globalThis.fetch = async (url) => {
            fetched = String(url)
            throw new Error('unreachable')
        }
        try {
            const res = await requestPersonToken(fastify, {
                resource: 'https://unlisted.example',
            })
            expect(res.statusCode, res.payload).to.equal(200)
            expect(fetched).to.equal('https://unlisted.example/.well-known/aauth-resource.json')
            expect(decodeProtectedHeader(res.json().person_token).alg).to.equal('RS256')
        } finally {
            globalThis.fetch = realFetch
        }
    })

    it('mock.signing_alg forces Ed25519 for a resource that lists ML-DSA-65', async function () {
        await resourceLists(['ML-DSA-65', 'RS256'])
        const set = await putMock({ signing_alg: 'Ed25519' })
        expect(set.statusCode).to.equal(200)
        expect(set.json().signing_alg).to.equal('Ed25519')

        const { body, agentToken, person_token } = await personAndResourceToken(fastify, {
            resource: { scope: 'openid' },
        })
        expect(decodeProtectedHeader(person_token)).to.include({
            alg: 'Ed25519', kid: SIGNING_KEYS.Ed25519.kid,
        })
        const res = await postAuthToken(fastify, { body, agentToken })
        expect(res.statusCode, res.payload).to.equal(200)
        expect(decodeProtectedHeader(res.json().auth_token).alg).to.equal('Ed25519')
    })

    it('mock.signing_alg rejects an alg mockin has no key for, and resets to null', async function () {
        const bad = await putMock({ signing_alg: 'EdDSA' })
        expect(bad.statusCode).to.equal(400)
        expect(bad.json().error).to.equal('invalid_request')
        expect(bad.json().detail).to.match(/signing_alg must be null or one of RS256/)

        await putMock({ signing_alg: 'RS256' })
        await fastify.inject({ method: 'DELETE', url: '/mock' })
        const cfg = await fastify.inject({ method: 'GET', url: '/mock/aauth' })
        expect(cfg.json().signing_alg).to.equal(null)
    })
})
