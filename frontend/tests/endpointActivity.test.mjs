import assert from 'node:assert/strict'
import test from 'node:test'
import { connectedLastActivity, primaryEndpointActivity } from '../src/utils/endpointActivity.ts'

test('Puppet activity uses reporting time rather than canonical import time', () => {
  const endpoint = {
    source: 'puppet', last_seen: '2026-12-23T12:00:00Z',
    puppet_managed: true, puppet_last_seen: '2026-12-20T12:00:00Z', agents: [],
  }
  assert.equal(connectedLastActivity(endpoint, new Set(['puppet']), ['S1']), '2026-12-20T12:00:00Z')
  assert.equal(primaryEndpointActivity({ ...endpoint, puppet_last_seen: null }, new Set(['puppet']), ['S1']), null)
})

test('SentinelOne activity uses the agent heartbeat and ignores WSS scans', () => {
  const endpoint = {
    source: 'sentinelone', last_seen: '2026-12-23T12:00:00Z',
    puppet_managed: false, puppet_last_seen: null,
    agents: [
      { product_name: 'sentinelone', last_seen: '2026-12-20T12:00:00Z' },
      { product_name: 'symantec_wss', last_seen: '2026-12-23T12:00:00Z' },
    ],
  }
  assert.equal(connectedLastActivity(endpoint, new Set(['sentinelone']), ['S1', 'WSS']), '2026-12-20T12:00:00Z')
  endpoint.agents[0].last_seen = null
  assert.equal(connectedLastActivity(endpoint, new Set(['sentinelone']), ['S1', 'WSS']), null)
})

test('activity from disconnected sources does not affect last reporting time', () => {
  const endpoint = {
    source: 'sentinelone', last_seen: '2026-12-23T12:00:00Z',
    puppet_managed: true, puppet_last_seen: '2026-12-20T12:00:00Z',
    agents: [{ product_name: 'sentinelone', last_seen: '2026-12-23T12:00:00Z' }],
  }
  assert.equal(connectedLastActivity(endpoint, new Set(['puppet']), ['S1']), '2026-12-20T12:00:00Z')
})
