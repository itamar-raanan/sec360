import type { Endpoint } from '../types'
import type { EndpointProductTag } from '../hooks/useEndpointProductTags'

interface EndpointSourceDefinition {
  integrationType: string
  label: string
  shortLabel: string
  productTag?: EndpointProductTag
}

export interface EndpointActivitySource extends EndpointSourceDefinition {
  lastSeen: string
}

const ENDPOINT_SOURCES: Record<string, EndpointSourceDefinition> = {
  jumpcloud: { integrationType: 'jumpcloud', label: 'JumpCloud', shortLabel: 'JC' },
  sentinelone: { integrationType: 'sentinelone', label: 'SentinelOne', shortLabel: 'S1', productTag: 'S1' },
  symantec: { integrationType: 'symantec_dlp', label: 'DLP', shortLabel: 'DLP', productTag: 'DLP' },
  active_directory: { integrationType: 'active_directory', label: 'Active Directory', shortLabel: 'AD' },
  puppet: { integrationType: 'puppet', label: 'Puppet', shortLabel: 'Puppet' },
}

export function primaryEndpointActivity(
  ep: Endpoint,
  connected: ReadonlySet<string>,
  enabledProductTags: readonly EndpointProductTag[],
): EndpointActivitySource | null {
  if (!ep.source) return null
  const definition = ENDPOINT_SOURCES[ep.source]
  if (!definition || !connected.has(definition.integrationType)) return null
  if (definition.productTag && !enabledProductTags.includes(definition.productTag)) return null
  const lastSeen = ep.source === 'puppet'
    ? ep.puppet_last_seen
    : ep.source === 'sentinelone'
      ? (ep.agents ?? []).filter(agent => agent.product_name === 'sentinelone' && agent.last_seen)
        .map(agent => agent.last_seen!).sort((a, b) => new Date(b).getTime() - new Date(a).getTime())[0]
      : ep.last_seen
  return lastSeen ? { ...definition, lastSeen } : null
}

export function connectedLastActivity(
  ep: Endpoint,
  connected: ReadonlySet<string>,
  enabledProductTags: readonly EndpointProductTag[],
): string | null {
  const primary = primaryEndpointActivity(ep, connected, enabledProductTags)
  const observations = primary ? [primary.lastSeen] : []
  if (connected.has('puppet') && ep.puppet_managed && ep.puppet_last_seen) {
    observations.push(ep.puppet_last_seen)
  }

  for (const agent of ep.agents ?? []) {
    const sourceConnected = (
      (agent.product_name === 'sentinelone' && connected.has('sentinelone') && enabledProductTags.includes('S1'))
      || (agent.product_name === 'symantec' && connected.has('symantec_dlp') && enabledProductTags.includes('DLP'))
      // WSS last_seen is an inventory scan, not device communication.
    )
    if (sourceConnected && agent.last_seen) observations.push(agent.last_seen)
  }

  return observations.reduce<string | null>((latest, current) => (
    !latest || new Date(current).getTime() > new Date(latest).getTime() ? current : latest
  ), null)
}
