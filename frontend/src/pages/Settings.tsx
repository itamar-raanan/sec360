import React, { useState, useRef } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import {
  Users,
  Settings2,
  User,
  Plus,
  Trash2,
  RotateCcw,
  ShieldCheck,
  ShieldOff,
  AlertCircle,
  CheckCircle2,
  Eye,
  EyeOff,
  Smartphone,
  Save,
  X,
  Crown,
  UserCheck,
  UserX,
  KeyRound,
  ExternalLink,
  Copy,
  FileKey2,
  Upload,
  Network,
  ToggleLeft,
} from 'lucide-react'
import { useAuthStore } from '../store/auth'
import apiClient from '../api/client'
import { useConfirm } from '../components/shared/ConfirmDialog'

type Tab = 'users' | 'account' | 'platform' | 'features' | 'sso' | 'certificate'

// ── Types ────────────────────────────────────────────────────────────────────

interface AuthUserDetail {
  id: string
  email: string
  role: 'admin' | 'analyst' | 'viewer'
  auth_method: 'local' | 'sso' | 'radius'
  is_active: boolean
  mfa_enabled: boolean
  invitation_pending: boolean
  must_change_password: boolean
  mfa_setup_required?: boolean
  created_at: string
}

interface PersonalApiKey {
  id: string
  name: string
  prefix: string
  created_at: string
  last_used_at: string | null
  expires_at: string | null
  status: 'active' | 'expired' | 'revoked'
}

interface CreatedPersonalApiKey extends PersonalApiKey {
  key: string
}

interface SystemSettings {
  offline_threshold_hours: number
  agent_connection_gap_hours: number
  risk_weight_no_edr: number
  risk_weight_edr_version: number
  risk_weight_no_dlp: number
  risk_weight_dlp_version: number
  risk_weight_no_wss: number
  risk_weight_wss_version: number
  risk_weight_no_user: number
  auto_correlation: boolean
  enforce_mfa: boolean
  min_password_length: number
  session_timeout_hours: number
  platform_name: string
  min_s1_version: string
  min_dlp_version: string
  min_wss_version: string
  endpoint_product_tags: EndpointProductTag[]
  network_map_enabled: boolean
  linux_audit_enabled: boolean
  proxy_audit_enabled: boolean
}

type EndpointProductTag = 'S1' | 'DLP' | 'WSS'

const ENDPOINT_PRODUCT_TAGS: Array<{ tag: EndpointProductTag; label: string; hint: string }> = [
  { tag: 'S1', label: 'S1', hint: 'Show SentinelOne presence and missing status' },
  { tag: 'DLP', label: 'DLP', hint: 'Show Symantec DLP presence and missing status' },
  { tag: 'WSS', label: 'WSS', hint: 'Show Symantec WSS presence and missing status' },
]

interface AuditEntry {
  id: string
  action: string
  resource_type: string
  resource_id: string | null
  timestamp: string
  ip_address: string | null
  details: Record<string, unknown> | null
}

// ── Helpers ──────────────────────────────────────────────────────────────────

function fmtDate(iso: string) {
  return new Date(iso).toLocaleString('en-GB', {
    day: '2-digit', month: 'short', year: 'numeric',
    hour: '2-digit', minute: '2-digit',
  })
}

function RoleBadge({ role }: { role: string }) {
  const styles: Record<string, React.CSSProperties> = {
    admin: { background: 'rgba(16,185,129,0.12)', color: '#34d399', borderColor: 'rgba(16,185,129,0.2)' },
    analyst: { background: 'rgba(16,185,129,0.08)', color: '#6ee7b7', borderColor: 'rgba(16,185,129,0.15)' },
    viewer: { background: 'rgba(113,113,122,0.12)', color: 'var(--text-2)', borderColor: 'rgba(113,113,122,0.2)' },
  }
  return (
    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs font-medium border"
      style={styles[role] ?? styles.viewer}>
      {role === 'admin' && <Crown size={10} />}
      {role}
    </span>
  )
}

function Alert({ type, msg }: { type: 'error' | 'success'; msg: string }) {
  const Icon = type === 'error' ? AlertCircle : CheckCircle2
  const s: React.CSSProperties = type === 'error'
    ? { background: 'rgba(239,68,68,0.08)', borderColor: 'rgba(239,68,68,0.2)', color: '#f87171' }
    : { background: 'rgba(34,197,94,0.08)', borderColor: 'rgba(34,197,94,0.2)', color: '#4ade80' }
  return (
    <div className="flex items-center gap-2 border rounded-lg p-3 text-sm" style={s}>
      <Icon size={15} className="flex-shrink-0" />
      {msg}
    </div>
  )
}

// ── Users tab ────────────────────────────────────────────────────────────────

function UsersTab() {
  const qc = useQueryClient()
  const confirmAction = useConfirm()
  const [showCreate, setShowCreate] = useState(false)
  const [createEmail, setCreateEmail] = useState('')
  const [createRole, setCreateRole] = useState<'admin' | 'analyst' | 'viewer'>('analyst')
  const [createAuthMethod, setCreateAuthMethod] = useState<'local' | 'sso' | 'radius'>('local')
  const [createErr, setCreateErr] = useState('')
  const [inviteSuccess, setInviteSuccess] = useState('')
  const [feedback, setFeedback] = useState<{ id: string; msg: string; type: 'success' | 'error' } | null>(null)

  const { data: users = [], isLoading } = useQuery<AuthUserDetail[]>({
    queryKey: ['settings-users'],
    queryFn: () => apiClient.get('/settings/users').then(r => r.data),
  })

  const createMutation = useMutation({
    mutationFn: (body: { email: string; role: string; auth_method: 'local' | 'sso' | 'radius' }) =>
      apiClient.post('/settings/users/provision', body),
    onSuccess: (res) => {
      qc.invalidateQueries({ queryKey: ['settings-users'] })
      setShowCreate(false)
      setCreateEmail('')
      setCreateRole('analyst')
      setCreateAuthMethod('local')
      setCreateErr('')
      const authMethod = res.data?.auth_method
      const emailSent = res.data?.email_sent
      setInviteSuccess(
        authMethod === 'local' && emailSent
          ? `Invitation sent to ${res.data.email}`
          : authMethod === 'local'
            ? `Local user created. No SMTP configured — share the invite link manually.`
            : `${authMethod === 'sso' ? 'SSO' : 'RADIUS'} user ${res.data.email} is ready to sign in.`
      )
      setTimeout(() => setInviteSuccess(''), 6000)
    },
    onError: (e: { response?: { data?: { detail?: string } } }) => {
      setCreateErr(e?.response?.data?.detail ?? 'Failed to create user')
    },
  })

  const patchMutation = useMutation({
    mutationFn: ({ id, body }: { id: string; body: { role?: string; is_active?: boolean } }) =>
      apiClient.patch(`/settings/users/${id}`, body),
    onSuccess: (_, { id }) => {
      qc.invalidateQueries({ queryKey: ['settings-users'] })
      setFeedback({ id, msg: 'Updated', type: 'success' })
      setTimeout(() => setFeedback(null), 2000)
    },
    onError: (e: { response?: { data?: { detail?: string } } }, { id }) => {
      setFeedback({ id, msg: e?.response?.data?.detail ?? 'Update failed', type: 'error' })
      setTimeout(() => setFeedback(null), 3000)
    },
  })

  const deleteMutation = useMutation({
    mutationFn: (id: string) => apiClient.delete(`/settings/users/${id}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['settings-users'] }),
  })

  const resetMfaMutation = useMutation({
    mutationFn: (id: string) => apiClient.post(`/settings/users/${id}/reset-mfa`),
    onSuccess: (_, id) => {
      qc.invalidateQueries({ queryKey: ['settings-users'] })
      setFeedback({ id, msg: '2FA reset', type: 'success' })
      setTimeout(() => setFeedback(null), 2000)
    },
  })

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-base font-semibold text-white">Users & Access</h2>
          <p className="text-xs text-zinc-500 mt-0.5">Manage platform accounts and roles</p>
        </div>
        <button
          onClick={() => setShowCreate(true)}
          className="ui-primary-button pressable"
        >
          <Plus size={15} /> Create user
        </button>
      </div>

      {inviteSuccess && <Alert type="success" msg={inviteSuccess} />}

      {/* Create user panel */}
      {showCreate && (
        <div className="rounded-xl p-5 space-y-3" style={{ background: 'var(--surface-inset-strong)', border: '1px solid var(--border-lit)' }}>
          <div className="flex items-center justify-between mb-1">
            <div>
              <span className="text-sm font-medium text-white">Create new user</span>
              <p className="text-xs text-zinc-500 mt-0.5">
                {createAuthMethod === 'local'
                  ? "Local users receive an invitation to set their password."
                  : createAuthMethod === 'sso'
                    ? 'SSO users are activated immediately and authenticate through your identity provider.'
                    : 'RADIUS users are activated immediately and use the regular Sign in form—no invitation required.'}
              </p>
            </div>
            <button onClick={() => { setShowCreate(false); setCreateErr('') }}
              style={{ color: 'var(--text-3)', transition: 'color 150ms ease' }}
              onMouseEnter={e => (e.currentTarget.style.color = '#d4d4d8')}
              onMouseLeave={e => (e.currentTarget.style.color = 'var(--text-3)')}>
              <X size={16} />
            </button>
          </div>
          {createErr && <Alert type="error" msg={createErr} />}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div>
              <label className="block text-xs text-zinc-400 mb-1">Email address</label>
              <input
                type="email"
                value={createEmail}
                onChange={e => setCreateEmail(e.target.value)}
                placeholder="user@company.com"
                className="w-full bg-zinc-950 border border-white/[0.08] text-white placeholder-gray-600 rounded-lg px-3 py-2 text-sm focus:outline-none focus:border-emerald-500"
              />
            </div>
            <div>
              <label className="block text-xs text-zinc-400 mb-1">Role</label>
              <select
                value={createRole}
                onChange={e => setCreateRole(e.target.value as typeof createRole)}
                className="w-full bg-zinc-950 border border-white/[0.08] text-white rounded-lg px-3 py-2 text-sm focus:outline-none focus:border-emerald-500"
              >
                <option value="admin">Admin</option>
                <option value="analyst">Analyst</option>
                <option value="viewer">Viewer</option>
              </select>
            </div>
            <div>
              <label className="block text-xs text-zinc-400 mb-1">Authentication</label>
              <select
                value={createAuthMethod}
                onChange={e => setCreateAuthMethod(e.target.value as typeof createAuthMethod)}
                className="w-full bg-zinc-950 border border-white/[0.08] text-white rounded-lg px-3 py-2 text-sm focus:outline-none focus:border-emerald-500"
              >
                <option value="local">Local</option>
                <option value="sso">SSO</option>
                <option value="radius">RADIUS</option>
              </select>
            </div>
          </div>
          <div className="flex gap-2 pt-1">
            <button
              onClick={() => createMutation.mutate({ email: createEmail, role: createRole, auth_method: createAuthMethod })}
              disabled={createMutation.isPending || !createEmail}
              className="ui-primary-button pressable disabled:cursor-not-allowed"
            >
              {createMutation.isPending
                ? 'Creating...'
                : createAuthMethod === 'local' ? 'Send invitation' : 'Create user'}
            </button>
            <button onClick={() => { setShowCreate(false); setCreateErr('') }} className="text-sm px-3 py-2"
              style={{ color: 'var(--text-2)', transition: 'color 150ms ease' }}
              onMouseEnter={e => (e.currentTarget.style.color = 'var(--text-1)')}
              onMouseLeave={e => (e.currentTarget.style.color = 'var(--text-2)')}>
              Cancel
            </button>
          </div>
        </div>
      )}

      {/* Users table */}
      <div className="rounded-xl overflow-hidden" style={{ background: 'var(--surface-inset)', border: '1px solid var(--border)' }}>
        {isLoading ? (
          <div className="p-4 space-y-2">
            {[...Array(4)].map((_, i) => (
              <div key={i} className="flex items-center gap-3 px-1 py-1.5">
                <div className="shimmer w-7 h-7 rounded-full flex-shrink-0" />
                <div className="shimmer h-3.5 rounded flex-1 max-w-[200px]" />
                <div className="shimmer h-3.5 rounded w-16 ml-auto" />
                <div className="shimmer h-3.5 rounded w-10" />
                <div className="shimmer h-3.5 rounded w-12" />
                <div className="shimmer h-3.5 rounded w-20" />
              </div>
            ))}
          </div>
        ) : (
          <table className="w-full text-sm">
            <thead>
              <tr className="text-xs text-zinc-500" style={{ borderBottom: '1px solid var(--border)' }}>
                <th className="text-left px-4 py-3">User</th>
                <th className="text-left px-4 py-3">Role</th>
                <th className="text-left px-4 py-3">Authentication</th>
                <th className="text-left px-4 py-3">2FA</th>
                <th className="text-left px-4 py-3">Status</th>
                <th className="text-left px-4 py-3">Created</th>
                <th className="text-right px-4 py-3">Actions</th>
              </tr>
            </thead>
            <tbody>
              {users.map(u => (
                <tr key={u.id} style={{ borderTop: '1px solid var(--border)' }}
                  onMouseEnter={e => (e.currentTarget.style.background = 'var(--hover-2)')}
                  onMouseLeave={e => (e.currentTarget.style.background = 'transparent')}>
                  <td className="px-4 py-3">
                    <div className="flex items-center gap-2.5">
                      <div className="w-7 h-7 bg-emerald-600/20 rounded-full flex items-center justify-center text-emerald-400 text-xs font-bold flex-shrink-0">
                        {u.email[0].toUpperCase()}
                      </div>
                      <span className="text-white font-medium">{u.email}</span>
                    </div>
                  </td>
                  <td className="px-4 py-3">
                    <select
                      value={u.role}
                      onChange={e => patchMutation.mutate({ id: u.id, body: { role: e.target.value } })}
                      className="bg-transparent border border-white/[0.08] text-zinc-300 rounded-md px-2 py-1 text-xs focus:outline-none focus:border-emerald-500 cursor-pointer"
                    >
                      <option value="admin">Admin</option>
                      <option value="analyst">Analyst</option>
                      <option value="viewer">Viewer</option>
                    </select>
                  </td>
                  <td className="px-4 py-3">
                    <span className="inline-flex items-center rounded border px-2 py-0.5 text-xs"
                      style={{ color: 'var(--text-2)', borderColor: 'var(--border-mid)', background: 'var(--surface-2)' }}>
                      {u.auth_method}
                    </span>
                  </td>
                  <td className="px-4 py-3">
                    {u.mfa_enabled ? (
                      <span className="inline-flex items-center gap-1 text-xs text-emerald-300">
                        <ShieldCheck size={13} /> On
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 text-xs text-zinc-500">
                        <ShieldOff size={13} /> Off
                      </span>
                    )}
                  </td>
                  <td className="px-4 py-3">
                    {u.invitation_pending ? (
                      <span className="inline-flex items-center gap-1 text-xs px-2 py-0.5 rounded-full border bg-yellow-500/10 text-yellow-400 border-yellow-500/20">
                        Pending invite
                      </span>
                    ) : (
                      <button
                        onClick={() => patchMutation.mutate({ id: u.id, body: { is_active: !u.is_active } })}
                        className="inline-flex items-center gap-1 text-xs px-2 py-0.5 rounded-full border"
                        style={{
                          background: u.is_active ? 'rgba(34,197,94,0.1)' : 'rgba(239,68,68,0.1)',
                          color: u.is_active ? '#4ade80' : '#f87171',
                          borderColor: u.is_active ? 'rgba(34,197,94,0.2)' : 'rgba(239,68,68,0.2)',
                          transition: 'background-color 150ms ease, color 150ms ease, border-color 150ms ease',
                        }}
                        onMouseEnter={e => {
                          e.currentTarget.style.background = u.is_active ? 'rgba(239,68,68,0.1)' : 'rgba(34,197,94,0.1)'
                          e.currentTarget.style.color = u.is_active ? '#f87171' : '#4ade80'
                          e.currentTarget.style.borderColor = u.is_active ? 'rgba(239,68,68,0.2)' : 'rgba(34,197,94,0.2)'
                        }}
                        onMouseLeave={e => {
                          e.currentTarget.style.background = u.is_active ? 'rgba(34,197,94,0.1)' : 'rgba(239,68,68,0.1)'
                          e.currentTarget.style.color = u.is_active ? '#4ade80' : '#f87171'
                          e.currentTarget.style.borderColor = u.is_active ? 'rgba(34,197,94,0.2)' : 'rgba(239,68,68,0.2)'
                        }}
                        title={u.is_active ? 'Click to disable' : 'Click to enable'}
                      >
                        {u.is_active ? <><UserCheck size={11} /> Active</> : <><UserX size={11} /> Disabled</>}
                      </button>
                    )}
                  </td>
                  <td className="px-4 py-3 text-zinc-500 text-xs">
                    {new Date(u.created_at).toLocaleDateString('en-GB', { day: '2-digit', month: 'short', year: 'numeric' })}
                  </td>
                  <td className="px-4 py-3">
                    <div className="flex items-center justify-end gap-1.5">
                      {feedback?.id === u.id && (
                        <span className={`text-xs ${feedback.type === 'success' ? 'text-emerald-300' : 'text-red-400'}`}>
                          {feedback.msg}
                        </span>
                      )}
                      {u.mfa_enabled && (
                        <button
                          onClick={async () => { if (await confirmAction({ title: 'Reset two-factor authentication?', message: `${u.email} will need to configure 2FA again on their next sign-in.`, confirmLabel: 'Reset 2FA' })) resetMfaMutation.mutate(u.id) }}
                          className="p-1.5 rounded"
                          style={{ color: 'var(--text-4)', transition: 'color 150ms ease' }}
                          onMouseEnter={e => (e.currentTarget.style.color = '#facc15')}
                          onMouseLeave={e => (e.currentTarget.style.color = 'var(--text-4)')}
                          title="Reset 2FA"
                        >
                          <RotateCcw size={14} />
                        </button>
                      )}
                      <button
                        onClick={async () => { if (await confirmAction({ title: 'Delete user?', message: `${u.email} will immediately lose access. This action cannot be undone.`, confirmLabel: 'Delete user' })) deleteMutation.mutate(u.id) }}
                        className="p-1.5 rounded"
                        style={{ color: 'var(--text-4)', transition: 'color 150ms ease' }}
                        onMouseEnter={e => (e.currentTarget.style.color = '#f87171')}
                        onMouseLeave={e => (e.currentTarget.style.color = 'var(--text-4)')}
                        title="Delete user"
                      >
                        <Trash2 size={14} />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {/* Role descriptions */}
      <div className="grid grid-cols-3 gap-3 pt-1">
        {[
          { role: 'Admin', color: '#34d399', desc: 'Full access including Settings & Integrations' },
          { role: 'Analyst', color: '#60a5fa', desc: 'Read/write on data pages, no Settings or Integrations' },
          { role: 'Viewer', color: 'var(--text-3)', desc: 'Read-only access to all data pages' },
        ].map(({ role, color, desc }) => (
          <div key={role} className="rounded-lg p-3" style={{ background: 'var(--surface-inset)', border: '1px solid var(--border)' }}>
            <div className="text-xs font-semibold mb-1" style={{ color }}>{role}</div>
            <div className="text-xs text-zinc-500">{desc}</div>
          </div>
        ))}
      </div>
    </div>
  )
}

// ── My Account tab ───────────────────────────────────────────────────────────

function AccountTab() {
  const { user, logout } = useAuthStore()
  const queryClient = useQueryClient()
  const confirmAction = useConfirm()
  const [pwCurrent, setPwCurrent] = useState('')
  const [pwNew, setPwNew] = useState('')
  const [pwConfirm, setPwConfirm] = useState('')
  const [pwShowCurrent, setPwShowCurrent] = useState(false)
  const [pwShowNew, setPwShowNew] = useState(false)
  const [pwMsg, setPwMsg] = useState<{ type: 'error' | 'success'; msg: string } | null>(null)

  // MFA state
  const [mfaStep, setMfaStep] = useState<'idle' | 'setup' | 'disable'>('idle')
  const [qrData, setQrData] = useState<{ secret: string; uri: string; qr_code: string } | null>(null)
  const [mfaCode, setMfaCode] = useState('')
  const [mfaMsg, setMfaMsg] = useState<{ type: 'error' | 'success'; msg: string } | null>(null)
  const [mfaLoading, setMfaLoading] = useState(false)

  // Personal read-only API keys
  const [apiKeyName, setApiKeyName] = useState('')
  const [apiKeyExpiry, setApiKeyExpiry] = useState('90')
  const [createdApiKey, setCreatedApiKey] = useState<CreatedPersonalApiKey | null>(null)
  const [apiKeyMsg, setApiKeyMsg] = useState<{ type: 'error' | 'success'; msg: string } | null>(null)
  const [copiedApiKey, setCopiedApiKey] = useState(false)

  // We re-fetch "me" to get current mfa_enabled state
  const { data: me } = useQuery({
    queryKey: ['settings-me'],
    queryFn: () => apiClient.get('/settings/me').then(r => r.data as AuthUserDetail),
  })

  const { data: apiKeys = [], isLoading: apiKeysLoading } = useQuery<PersonalApiKey[]>({
    queryKey: ['personal-api-keys'],
    queryFn: () => apiClient.get('/settings/me/api-keys').then(r => r.data),
    enabled: !user?.must_change_password && !user?.mfa_setup_required,
  })

  const createApiKey = useMutation({
    mutationFn: () => apiClient.post<CreatedPersonalApiKey>('/settings/me/api-keys', {
      name: apiKeyName.trim(),
      expires_in_days: apiKeyExpiry === 'never' ? null : Number(apiKeyExpiry),
    }).then(r => r.data),
    onSuccess: data => {
      setCreatedApiKey(data)
      setApiKeyName('')
      setApiKeyMsg({ type: 'success', msg: 'API key created. Copy it now; it will not be shown again.' })
      setCopiedApiKey(false)
      queryClient.invalidateQueries({ queryKey: ['personal-api-keys'] })
    },
    onError: (error: { response?: { data?: { detail?: string } } }) => {
      setApiKeyMsg({ type: 'error', msg: error.response?.data?.detail ?? 'Unable to create API key' })
    },
  })

  const revokeApiKey = async (item: PersonalApiKey) => {
    const confirmed = await confirmAction({
      title: 'Revoke API key',
      message: `Revoke “${item.name}”? Applications using this key will immediately lose access.`,
      confirmLabel: 'Revoke key',
      tone: 'danger',
    })
    if (!confirmed) return
    try {
      await apiClient.delete(`/settings/me/api-keys/${item.id}`)
      setApiKeyMsg({ type: 'success', msg: `API key “${item.name}” revoked.` })
      if (createdApiKey?.id === item.id) setCreatedApiKey(null)
      queryClient.invalidateQueries({ queryKey: ['personal-api-keys'] })
    } catch (error: unknown) {
      const msg = (error as { response?: { data?: { detail?: string } } })?.response?.data?.detail ?? 'Unable to revoke API key'
      setApiKeyMsg({ type: 'error', msg })
    }
  }

  const copyApiKey = async () => {
    if (!createdApiKey) return
    await navigator.clipboard.writeText(createdApiKey.key)
    setCopiedApiKey(true)
    window.setTimeout(() => setCopiedApiKey(false), 2000)
  }

  const changePw = async (e: React.FormEvent) => {
    e.preventDefault()
    setPwMsg(null)
    if (pwNew !== pwConfirm) { setPwMsg({ type: 'error', msg: 'New passwords do not match' }); return }
    const minimumLength = user?.must_change_password ? 12 : 8
    if (pwNew.length < minimumLength) { setPwMsg({ type: 'error', msg: `Password must be at least ${minimumLength} characters` }); return }
    try {
      await apiClient.post('/settings/me/password', { current_password: pwCurrent, new_password: pwNew })
      await logout()
    } catch (e: unknown) {
      const msg = (e as { response?: { data?: { detail?: string } } })?.response?.data?.detail ?? 'Failed to change password'
      setPwMsg({ type: 'error', msg })
    }
  }

  const startMfaSetup = async () => {
    setMfaLoading(true)
    setMfaMsg(null)
    try {
      const res = await apiClient.get('/settings/me/mfa/setup')
      setQrData(res.data)
      setMfaStep('setup')
      setMfaCode('')
    } catch (e: unknown) {
      const msg = (e as { response?: { data?: { detail?: string } } })?.response?.data?.detail ?? 'Error starting 2FA setup'
      setMfaMsg({ type: 'error', msg })
    } finally {
      setMfaLoading(false)
    }
  }

  const enableMfa = async () => {
    setMfaLoading(true)
    setMfaMsg(null)
    try {
      await apiClient.post('/settings/me/mfa/enable', { code: mfaCode })
      await logout()
    } catch (e: unknown) {
      const msg = (e as { response?: { data?: { detail?: string } } })?.response?.data?.detail ?? 'Invalid code'
      setMfaMsg({ type: 'error', msg })
    } finally {
      setMfaLoading(false)
    }
  }

  const disableMfa = async () => {
    setMfaLoading(true)
    setMfaMsg(null)
    try {
      await apiClient.delete('/settings/me/mfa', { data: { code: mfaCode } })
      await logout()
    } catch (e: unknown) {
      const msg = (e as { response?: { data?: { detail?: string } } })?.response?.data?.detail ?? 'Invalid code'
      setMfaMsg({ type: 'error', msg })
    } finally {
      setMfaLoading(false)
    }
  }

  const mfaEnabled = me?.mfa_enabled ?? false

  return (
    <div className="space-y-6 max-w-3xl">
      {/* Profile info */}
      <div className="rounded-xl p-5" style={{ background: 'var(--surface-inset)', border: '1px solid var(--border)' }}>
        <div className="flex items-center gap-3 mb-4">
          <div className="w-10 h-10 bg-emerald-600/20 rounded-full flex items-center justify-center text-emerald-400 font-bold">
            {user?.email?.[0]?.toUpperCase()}
          </div>
          <div>
            <div className="text-white font-medium">{user?.email}</div>
            <RoleBadge role={user?.role ?? 'viewer'} />
          </div>
        </div>
      </div>

      {/* Personal API keys */}
      {!user?.must_change_password && !user?.mfa_setup_required && <div className="rounded-xl overflow-hidden" style={{ background: 'var(--surface-inset)', border: '1px solid var(--border)' }}>
        <div className="flex items-start justify-between gap-4 p-5" style={{ borderBottom: '1px solid var(--border)' }}>
          <div className="flex items-start gap-3">
            <span className="flex h-9 w-9 flex-shrink-0 items-center justify-center rounded-lg bg-emerald-500/10 text-emerald-400">
              <KeyRound size={17} />
            </span>
            <div>
              <h3 className="text-sm font-semibold text-white">Personal API keys</h3>
              <p className="mt-1 max-w-xl text-xs leading-5 text-zinc-500">
                Fetch SEC360 data from scripts and external tools. Keys are strictly read-only and inherit your current role permissions.
              </p>
            </div>
          </div>
          <span className="flex-shrink-0 rounded-full border border-emerald-500/20 bg-emerald-500/10 px-2.5 py-1 text-[11px] font-medium text-emerald-300">
            GET only
          </span>
        </div>

        <div className="space-y-4 p-5">
          {apiKeyMsg && <Alert type={apiKeyMsg.type} msg={apiKeyMsg.msg} />}

          {createdApiKey && (
            <div className="rounded-lg border border-amber-500/25 bg-amber-500/[0.07] p-4">
              <div className="flex items-start justify-between gap-4">
                <div>
                  <div className="text-xs font-semibold text-amber-200">Copy this key now</div>
                  <p className="mt-1 text-[11px] text-amber-200/60">For security, SEC360 cannot display it again.</p>
                </div>
                <button onClick={() => { setCreatedApiKey(null); createApiKey.reset() }} className="ui-icon-button !h-7 !w-7" aria-label="Hide API key">
                  <X size={13} />
                </button>
              </div>
              <div className="mt-3 flex items-center gap-2 rounded-lg bg-black/25 p-2.5" style={{ border: '1px solid var(--border)' }}>
                <code className="min-w-0 flex-1 break-all font-mono text-xs text-emerald-300">{createdApiKey.key}</code>
                <button onClick={copyApiKey} className="ui-secondary-button !px-2.5 !py-1.5" type="button">
                  <Copy size={12} /> {copiedApiKey ? 'Copied' : 'Copy'}
                </button>
              </div>
              <div className="mt-3">
                <div className="mb-1.5 text-[11px] font-medium text-zinc-500">Example request</div>
                <code className="block overflow-x-auto whitespace-pre rounded-lg bg-black/25 p-3 font-mono text-[11px] leading-5 text-zinc-300" style={{ border: '1px solid var(--border)' }}>
                  {`curl -H "Authorization: Bearer ${createdApiKey.key}" \\\n  "${window.location.origin}/api/endpoints?limit=100"`}
                </code>
              </div>
            </div>
          )}

          <form
            className="grid gap-3 sm:grid-cols-[minmax(0,1fr)_150px_auto]"
            onSubmit={event => {
              event.preventDefault()
              setApiKeyMsg(null)
              setCreatedApiKey(null)
              createApiKey.mutate()
            }}
          >
            <div>
              <label className="mb-1 block text-xs text-zinc-400">Key name</label>
              <input
                value={apiKeyName}
                onChange={event => setApiKeyName(event.target.value)}
                maxLength={100}
                placeholder="SIEM reporting script"
                className="ui-input w-full"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-zinc-400">Expiration</label>
              <select value={apiKeyExpiry} onChange={event => setApiKeyExpiry(event.target.value)} className="ui-input w-full">
                <option value="30">30 days</option>
                <option value="90">90 days</option>
                <option value="365">1 year</option>
                <option value="never">Never</option>
              </select>
            </div>
            <button
              type="submit"
              disabled={!apiKeyName.trim() || createApiKey.isPending}
              className="ui-primary-button self-end disabled:cursor-not-allowed disabled:opacity-40"
            >
              <Plus size={14} /> {createApiKey.isPending ? 'Creating…' : 'Create key'}
            </button>
          </form>

          <div className="overflow-hidden rounded-lg" style={{ border: '1px solid var(--border)' }}>
            {apiKeysLoading ? (
              <div className="space-y-2 p-4">
                {[0, 1].map(item => <div key={item} className="shimmer h-10 rounded-lg" />)}
              </div>
            ) : apiKeys.length === 0 ? (
              <div className="px-4 py-8 text-center">
                <KeyRound size={20} className="mx-auto mb-2 text-zinc-600" />
                <p className="text-xs text-zinc-500">No personal API keys created</p>
              </div>
            ) : (
              <div className="divide-y divide-white/[0.06]">
                {apiKeys.map(item => {
                  const statusColor = item.status === 'active' ? '#34d399' : item.status === 'expired' ? '#f59e0b' : 'var(--text-4)'
                  return (
                    <div key={item.id} className="flex flex-wrap items-center gap-x-4 gap-y-2 px-4 py-3">
                      <div className="min-w-[180px] flex-1">
                        <div className="flex items-center gap-2">
                          <span className="text-sm font-medium text-zinc-200">{item.name}</span>
                          <span className="text-[10px] font-medium capitalize" style={{ color: statusColor }}>{item.status}</span>
                        </div>
                        <code className="mt-0.5 block font-mono text-[11px] text-zinc-500">{item.prefix}_••••••••</code>
                      </div>
                      <div className="grid w-full grid-cols-1 gap-2 text-[11px] sm:w-auto sm:grid-cols-3 sm:gap-5">
                        <div><span className="block text-zinc-600">Created</span><span className="text-zinc-400">{fmtDate(item.created_at)}</span></div>
                        <div><span className="block text-zinc-600">Last used</span><span className="text-zinc-400">{item.last_used_at ? fmtDate(item.last_used_at) : 'Never'}</span></div>
                        <div><span className="block text-zinc-600">Expires</span><span className="text-zinc-400">{item.expires_at ? fmtDate(item.expires_at) : 'Never'}</span></div>
                      </div>
                      {item.status === 'active' && (
                        <button
                          type="button"
                          onClick={() => revokeApiKey(item)}
                          className="ui-icon-button text-zinc-500 hover:!text-red-400"
                          title="Revoke API key"
                          aria-label={`Revoke ${item.name}`}
                        >
                          <Trash2 size={14} />
                        </button>
                      )}
                    </div>
                  )
                })}
              </div>
            )}
          </div>

          <p className="text-[11px] leading-5 text-zinc-600">
            Use the key as a Bearer token with existing <span className="font-mono text-zinc-500">GET /api/…</span> endpoints. POST, PUT, PATCH, and DELETE requests are always rejected, even for administrator keys.
          </p>
        </div>
      </div>}

      {/* Change password */}
      {user?.auth_method === 'local' && <div className="rounded-xl p-5" style={{ background: 'var(--surface-inset)', border: '1px solid var(--border)' }}>
        <h3 className="text-sm font-semibold text-white mb-4">Change password</h3>
        {pwMsg && <div className="mb-3"><Alert type={pwMsg.type} msg={pwMsg.msg} /></div>}
        <form onSubmit={changePw} className="space-y-3">
          <div>
            <label className="block text-xs text-zinc-400 mb-1">Current password</label>
            <div className="relative">
              <input
                type={pwShowCurrent ? 'text' : 'password'}
                value={pwCurrent}
                onChange={e => setPwCurrent(e.target.value)}
                required
                className="w-full bg-zinc-950 border border-white/[0.08] text-white rounded-lg px-3 py-2 pr-9 text-sm focus:outline-none focus:border-emerald-500"
              />
              <button type="button" onClick={() => setPwShowCurrent(!pwShowCurrent)} className="absolute right-2.5 top-1/2 -translate-y-1/2 text-zinc-500 hover:text-zinc-300">
                {pwShowCurrent ? <EyeOff size={14} /> : <Eye size={14} />}
              </button>
            </div>
          </div>
          <div>
            <label className="block text-xs text-zinc-400 mb-1">New password</label>
            <div className="relative">
              <input
                type={pwShowNew ? 'text' : 'password'}
                value={pwNew}
                onChange={e => setPwNew(e.target.value)}
                required
                className="w-full bg-zinc-950 border border-white/[0.08] text-white rounded-lg px-3 py-2 pr-9 text-sm focus:outline-none focus:border-emerald-500"
              />
              <button type="button" onClick={() => setPwShowNew(!pwShowNew)} className="absolute right-2.5 top-1/2 -translate-y-1/2 text-zinc-500 hover:text-zinc-300">
                {pwShowNew ? <EyeOff size={14} /> : <Eye size={14} />}
              </button>
            </div>
          </div>
          <div>
            <label className="block text-xs text-zinc-400 mb-1">Confirm new password</label>
            <input
              type="password"
              value={pwConfirm}
              onChange={e => setPwConfirm(e.target.value)}
              required
              className="w-full bg-zinc-950 border border-white/[0.08] text-white rounded-lg px-3 py-2 text-sm focus:outline-none focus:border-emerald-500"
            />
          </div>
          <button
            type="submit"
            className="ui-primary-button pressable mt-1"
          >
            <Save size={14} /> Update password
          </button>
        </form>
      </div>}

      {/* Two-factor authentication */}
      <div className="rounded-xl p-5" style={{ background: 'var(--surface-inset)', border: '1px solid var(--border)' }}>
        <div className="flex items-center justify-between mb-4">
          <div>
            <h3 className="text-sm font-semibold text-white">Two-factor authentication</h3>
            <p className="text-xs text-zinc-500 mt-0.5">Adds an extra layer of security using an authenticator app</p>
          </div>
          {mfaEnabled ? (
            <span className="flex items-center gap-1 text-xs text-emerald-300 font-medium bg-emerald-500/10 border border-green-500/20 px-2.5 py-1 rounded-full">
              <ShieldCheck size={13} /> Enabled
            </span>
          ) : (
            <span className="flex items-center gap-1 text-xs text-zinc-500 bg-gray-700/50 border border-gray-600 px-2.5 py-1 rounded-full">
              <ShieldOff size={13} /> Disabled
            </span>
          )}
        </div>

        {mfaMsg && <div className="mb-3"><Alert type={mfaMsg.type} msg={mfaMsg.msg} /></div>}

        {mfaStep === 'idle' && (
          <div>
            {!mfaEnabled ? (
              <button
                onClick={startMfaSetup}
                disabled={mfaLoading}
                className="ui-primary-button pressable disabled:cursor-not-allowed"
              >
                <Smartphone size={14} /> {mfaLoading ? 'Loading…' : 'Enable 2FA'}
              </button>
            ) : (
              <button
                onClick={() => { setMfaStep('disable'); setMfaCode(''); setMfaMsg(null) }}
                className="flex items-center gap-1.5 bg-red-600/80 hover:bg-red-600 text-white text-sm font-medium px-4 py-2 rounded-lg pressable"
              >
                <ShieldOff size={14} /> Disable 2FA
              </button>
            )}
          </div>
        )}

        {mfaStep === 'setup' && qrData && (
          <div className="space-y-4">
            <div className="text-xs text-zinc-400 space-y-1.5">
              <p>1. Install <strong className="text-white">Google Authenticator</strong> or any TOTP app on your phone.</p>
              <p>2. Scan the QR code below, or enter the secret key manually.</p>
              <p>3. Enter the 6-digit code from the app to confirm.</p>
            </div>
            <div className="flex gap-4 items-start">
              <div className="bg-white p-2 rounded-lg flex-shrink-0">
                <img src={qrData.qr_code} alt="QR code" className="w-32 h-32" />
              </div>
              <div className="space-y-2 min-w-0">
                <div className="text-xs text-zinc-500">Secret key (manual entry)</div>
                <code className="block text-xs text-emerald-300 bg-zinc-950 border border-white/[0.08] rounded px-3 py-2 font-mono break-all">
                  {qrData.secret}
                </code>
              </div>
            </div>
            <div className="space-y-2">
              <label className="block text-xs text-zinc-400">Verification code</label>
              <input
                type="text"
                inputMode="numeric"
                maxLength={6}
                value={mfaCode}
                onChange={e => setMfaCode(e.target.value.replace(/\D/g, ''))}
                placeholder="000000"
                className="w-40 bg-zinc-950 border border-white/[0.08] text-white placeholder-gray-600 rounded-lg px-3 py-2 text-sm font-mono tracking-widest text-center focus:outline-none focus:border-emerald-500"
              />
            </div>
            <div className="flex gap-2">
              <button
                onClick={enableMfa}
                disabled={mfaLoading || mfaCode.length !== 6}
                className="ui-primary-button disabled:cursor-not-allowed"
              >
                {mfaLoading ? 'Verifying…' : 'Activate 2FA'}
              </button>
              <button onClick={() => { setMfaStep('idle'); setQrData(null); setMfaCode(''); setMfaMsg(null) }} className="text-sm px-3 py-2"
                style={{ color: 'var(--text-2)', transition: 'color 150ms ease' }}
                onMouseEnter={e => (e.currentTarget.style.color = 'var(--text-1)')}
                onMouseLeave={e => (e.currentTarget.style.color = 'var(--text-2)')}>
                Cancel
              </button>
            </div>
          </div>
        )}

        {mfaStep === 'disable' && (
          <div className="space-y-3">
            <p className="text-xs text-zinc-400">Enter your current authenticator code to confirm disabling 2FA.</p>
            <input
              type="text"
              inputMode="numeric"
              maxLength={6}
              value={mfaCode}
              onChange={e => setMfaCode(e.target.value.replace(/\D/g, ''))}
              placeholder="000000"
              autoFocus
              className="w-40 bg-zinc-950 border border-white/[0.08] text-white placeholder-gray-600 rounded-lg px-3 py-2 text-sm font-mono tracking-widest text-center focus:outline-none focus:border-emerald-500"
            />
            <div className="flex gap-2">
              <button
                onClick={disableMfa}
                disabled={mfaLoading || mfaCode.length !== 6}
                className="flex items-center gap-1.5 bg-red-600 hover:bg-red-500 disabled:bg-red-900 disabled:cursor-not-allowed text-white text-sm font-medium px-4 py-2 rounded-lg pressable"
              >
                {mfaLoading ? 'Verifying…' : 'Confirm disable'}
              </button>
              <button onClick={() => { setMfaStep('idle'); setMfaCode(''); setMfaMsg(null) }} className="text-sm px-3 py-2"
                style={{ color: 'var(--text-2)', transition: 'color 150ms ease' }}
                onMouseEnter={e => (e.currentTarget.style.color = 'var(--text-1)')}
                onMouseLeave={e => (e.currentTarget.style.color = 'var(--text-2)')}>
                Cancel
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  )
}

// ── Platform settings tab ─────────────────────────────────────────────────────

function PlatformTab() {
  const queryClient = useQueryClient()
  const { data: cfg, isLoading, refetch } = useQuery<SystemSettings>({
    queryKey: ['system-settings'],
    queryFn: () => apiClient.get('/settings/system').then(r => r.data),
  })

  const [form, setForm] = useState<SystemSettings | null>(null)
  const [msg, setMsg] = useState<{ type: 'error' | 'success'; msg: string } | null>(null)
  const [saving, setSaving] = useState(false)

  React.useEffect(() => {
    if (cfg) setForm(current => current ?? cfg)
  }, [cfg])

  if (isLoading || !form) return (
    <div className="space-y-5 max-w-2xl py-2">
      {[180, 280, 240, 320, 200].map((w, i) => (
        <div key={i} className="rounded-xl overflow-hidden" style={{ background: 'var(--surface-inset)', border: '1px solid var(--border)' }}>
          <div className="px-4 py-3" style={{ borderBottom: '1px solid var(--border)' }}>
            <div className="shimmer h-3 rounded w-32" />
          </div>
          {[...Array(i === 1 ? 4 : 2)].map((_, j) => (
            <div key={j} className="flex items-center justify-between px-4 py-3" style={j > 0 ? { borderTop: '1px solid var(--border)' } : {}}>
              <div className="shimmer h-3.5 rounded" style={{ width: w - j * 20 }} />
              <div className="shimmer h-8 rounded-lg w-24" />
            </div>
          ))}
        </div>
      ))}
    </div>
  )

  const set = <K extends keyof SystemSettings>(key: K, val: SystemSettings[K]) =>
    setForm(f => f ? { ...f, [key]: val } : f)

  const toggleEndpointProductTag = (tag: EndpointProductTag, enabled: boolean) => {
    const selected = new Set(form.endpoint_product_tags ?? [])
    if (enabled) selected.add(tag)
    else selected.delete(tag)
    set('endpoint_product_tags', ENDPOINT_PRODUCT_TAGS
      .map(option => option.tag)
      .filter(option => selected.has(option)))
  }

  const save = async () => {
    setSaving(true)
    setMsg(null)
    try {
      const platformPayload: Partial<SystemSettings> = { ...form }
      delete platformPayload.network_map_enabled
      delete platformPayload.linux_audit_enabled
      delete platformPayload.proxy_audit_enabled
      const response = await apiClient.put<SystemSettings>('/settings/system', platformPayload)
      queryClient.setQueryData(['system-settings'], response.data)
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ['endpoint-product-tags'] }),
        queryClient.invalidateQueries({ queryKey: ['compliance'] }),
        queryClient.invalidateQueries({ queryKey: ['compliance-dashboard'] }),
        queryClient.invalidateQueries({ queryKey: ['risk'] }),
        queryClient.invalidateQueries({ queryKey: ['endpoints'] }),
        queryClient.invalidateQueries({ queryKey: ['endpoints-all'] }),
        queryClient.invalidateQueries({ queryKey: ['endpoint-detail'] }),
        queryClient.invalidateQueries({ queryKey: ['user-identity'] }),
      ])
      setMsg({ type: 'success', msg: 'Settings saved and security posture recalculated' })
      refetch()
    } catch {
      setMsg({ type: 'error', msg: 'Failed to save settings' })
    } finally {
      setSaving(false)
    }
  }

  return (
    <div className="space-y-5 max-w-2xl">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-base font-semibold text-white">Platform settings</h2>
          <p className="text-xs text-zinc-500 mt-0.5">Configure system behaviour and security policies</p>
        </div>
        {msg && <Alert type={msg.type} msg={msg.msg} />}
      </div>

      {/* Branding */}
      <Section title="Branding">
        <Field label="Platform name">
          <input
            type="text"
            value={form.platform_name}
            onChange={e => set('platform_name', e.target.value)}
            className="bg-zinc-950 border border-white/[0.08] text-white rounded-lg px-3 py-2 text-sm w-64 focus:outline-none focus:border-emerald-500"
          />
        </Field>
      </Section>

      {/* Agent version requirements */}
      <Section title="Minimum agent versions" hint="Setting a version marks it as required and adds it to compliance. Leave blank to skip.">
        {(form.endpoint_product_tags ?? []).includes('S1') && <Field label="SentinelOne minimum version" hint="e.g. 23.1.0.0">
          <input
            type="text"
            value={form.min_s1_version}
            onChange={e => set('min_s1_version', e.target.value)}
            placeholder="e.g. 23.1.0.0"
            className="bg-zinc-950 border border-white/[0.08] text-white placeholder-gray-600 rounded-lg px-3 py-1.5 text-sm w-44 font-mono focus:outline-none focus:border-emerald-500"
          />
        </Field>}
        {(form.endpoint_product_tags ?? []).includes('DLP') && <Field label="Symantec DLP minimum version" hint="e.g. 15.7.0">
          <input
            type="text"
            value={form.min_dlp_version}
            onChange={e => set('min_dlp_version', e.target.value)}
            placeholder="e.g. 15.7.0"
            className="bg-zinc-950 border border-white/[0.08] text-white placeholder-gray-600 rounded-lg px-3 py-1.5 text-sm w-44 font-mono focus:outline-none focus:border-emerald-500"
          />
        </Field>}
        {(form.endpoint_product_tags ?? []).includes('WSS') && <Field label="Symantec WSS minimum version" hint="e.g. 9.8.1">
          <input
            type="text"
            value={form.min_wss_version}
            onChange={e => set('min_wss_version', e.target.value)}
            placeholder="e.g. 9.8.1"
            className="bg-zinc-950 border border-white/[0.08] text-white placeholder-gray-600 rounded-lg px-3 py-1.5 text-sm w-44 font-mono focus:outline-none focus:border-emerald-500"
          />
        </Field>}
      </Section>

      {/* Endpoint product tags */}
      <Section title="Endpoint product tags" hint="Selected tags define the required product scope across endpoint views, compliance, coverage, and risk. Data for unselected products is retained.">
        {ENDPOINT_PRODUCT_TAGS.map(({ tag, label, hint }) => (
          <Field key={tag} label={label} hint={hint}>
            <Toggle
              checked={(form.endpoint_product_tags ?? []).includes(tag)}
              onChange={enabled => toggleEndpointProductTag(tag, enabled)}
            />
          </Field>
        ))}
      </Section>

      {/* Endpoint monitoring */}
      <Section title="Endpoint monitoring">
        <Field label="Offline threshold" hint="Hours before an endpoint is considered offline">
          <NumberInput value={form.offline_threshold_hours} min={1} max={720} onChange={v => set('offline_threshold_hours', v)} suffix="hours" />
        </Field>
        <Field label="Puppet / SentinelOne reporting gap" hint="Log a warning when the sources’ reporting timestamps differ by more than this amount. Missing agents and recovery are also logged.">
          <NumberInput value={form.agent_connection_gap_hours ?? 24} min={1} max={720} onChange={v => set('agent_connection_gap_hours', v)} suffix="hours" />
        </Field>
      </Section>

      {/* Risk weights */}
      <Section title="Risk score weights" hint="Each weight contributes to the endpoint's risk score (0–100)">
        {([
          ...((form.endpoint_product_tags ?? []).includes('S1') ? [
            ['EDR not installed', 'risk_weight_no_edr'],
            ['EDR version outdated', 'risk_weight_edr_version'],
          ] : []),
          ...((form.endpoint_product_tags ?? []).includes('DLP') ? [
            ['DLP not installed', 'risk_weight_no_dlp'],
            ['DLP version outdated', 'risk_weight_dlp_version'],
          ] : []),
          ...((form.endpoint_product_tags ?? []).includes('WSS') ? [
            ['WSS not installed', 'risk_weight_no_wss'],
            ['WSS version outdated', 'risk_weight_wss_version'],
          ] : []),
          ['No user assigned', 'risk_weight_no_user'],
        ] as [string, keyof SystemSettings][]).map(([label, key]) => (
          <Field key={key} label={label}>
            <NumberInput value={form[key] as number} min={0} max={100} step={5} onChange={v => set(key, v)} suffix="pts" />
          </Field>
        ))}
      </Section>

      {/* Security policies */}
      <Section title="Security policies">
        <Field label="Enforce 2FA for all users" hint="Users without 2FA will be warned on login">
          <Toggle checked={form.enforce_mfa} onChange={v => set('enforce_mfa', v)} />
        </Field>
        <Field label="Minimum password length">
          <NumberInput value={form.min_password_length} min={8} max={128} onChange={v => set('min_password_length', v)} suffix="chars" />
        </Field>
        <Field label="Session timeout">
          <NumberInput value={form.session_timeout_hours} min={1} max={720} onChange={v => set('session_timeout_hours', v)} suffix="hours" />
        </Field>
      </Section>

      {/* Automation */}
      <Section title="Automation">
        <Field label="Auto-correlation" hint="Automatically correlate users and endpoints across data sources">
          <Toggle checked={form.auto_correlation} onChange={v => set('auto_correlation', v)} />
        </Field>
      </Section>

      <button
        onClick={save}
        disabled={saving}
        className="ui-primary-button pressable"
      >
        <Save size={14} /> {saving ? 'Saving…' : 'Save changes'}
      </button>
    </div>
  )
}

// ── Optional features tab ────────────────────────────────────────────────────

type FeatureSettings = Pick<SystemSettings, 'network_map_enabled' | 'linux_audit_enabled' | 'proxy_audit_enabled'>

function FeaturesTab() {
  const queryClient = useQueryClient()
  const { data: cfg, isLoading } = useQuery<SystemSettings>({
    queryKey: ['system-settings'],
    queryFn: () => apiClient.get('/settings/system').then(response => response.data),
  })
  const [form, setForm] = useState<FeatureSettings | null>(null)
  const [saving, setSaving] = useState(false)
  const [msg, setMsg] = useState<{ type: 'error' | 'success'; msg: string } | null>(null)

  React.useEffect(() => {
    if (cfg) setForm({
      network_map_enabled: cfg.network_map_enabled,
      linux_audit_enabled: cfg.linux_audit_enabled,
      proxy_audit_enabled: cfg.proxy_audit_enabled,
    })
  }, [cfg])

  if (isLoading || !form) return <div className="max-w-2xl space-y-4 py-2"><div className="shimmer h-20 rounded-xl" />{[0, 1, 2].map(value => <div key={value} className="shimmer h-24 rounded-xl" />)}</div>

  const set = (key: keyof FeatureSettings, value: boolean) => setForm(current => current ? { ...current, [key]: value } : current)
  const enabledCount = Object.values(form).filter(Boolean).length
  const save = async () => {
    setSaving(true)
    setMsg(null)
    try {
      const response = await apiClient.put<SystemSettings>('/settings/system', form)
      queryClient.setQueryData(['system-settings'], response.data)
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ['network-map-status'] }),
        queryClient.invalidateQueries({ queryKey: ['linux-audit-status'] }),
        queryClient.invalidateQueries({ queryKey: ['proxy-audit-status'] }),
      ])
      setMsg({ type: 'success', msg: 'Feature availability updated' })
    } catch {
      setMsg({ type: 'error', msg: 'Failed to update features' })
    } finally {
      setSaving(false)
    }
  }

  return <div className="max-w-2xl space-y-5">
    <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-end"><div><h2 className="text-base font-semibold text-white">Features</h2><p className="mt-0.5 text-xs text-zinc-500">Control optional SEC360 workspaces without changing their retained data.</p></div><div className="rounded-md border px-3 py-2 text-right" style={{ borderColor: 'var(--border)', background: 'var(--surface-inset)' }}><p className="tabular-nums text-lg font-semibold text-emerald-400">{enabledCount}/3</p><p className="text-[12px] text-zinc-500">Enabled</p></div></div>
    {msg && <Alert type={msg.type} msg={msg.msg} />}

    <Section title="Network Map" hint="Topology visualization and on-premises network-source collection.">
      <Field label="Enable Network Map" hint="Shows the Visual, Table, and Config views in navigation">
        <Toggle checked={form.network_map_enabled} onChange={value => set('network_map_enabled', value)} />
      </Field>
      <Field label="Collector configuration" hint="Enroll the middle server used for WLC, FortiGate, and MikroTik collection">
        {cfg?.network_map_enabled
          ? <a href="/network-map/config" className="inline-flex items-center gap-1.5 rounded-lg px-3 py-2 text-sm font-medium text-emerald-400 hover:bg-emerald-500/10"><Network size={14} /> Open Config</a>
          : <span className="text-xs text-zinc-600">Enable and save first</span>}
      </Field>
    </Section>

    <Section title="Linux Audit" hint="Debian 13 CIS report inventory, evidence viewer, and automatic ingestion.">
      <Field label="Enable Linux Audit" hint="Shows the Linux Audit workspace and preserves uploaded reports when disabled">
        <Toggle checked={form.linux_audit_enabled} onChange={value => set('linux_audit_enabled', value)} />
      </Field>
    </Section>

    <Section title="Proxy Audit" hint="Symantec Management Center policy and shared-object revision history.">
      <Field label="Enable Proxy Audit" hint="Shows the Proxy Audit workspace and its page-local connection">
        <Toggle checked={form.proxy_audit_enabled} onChange={value => set('proxy_audit_enabled', value)} />
      </Field>
    </Section>

    <button onClick={save} disabled={saving} className="ui-primary-button pressable"><Save size={14} />{saving ? 'Saving…' : 'Save features'}</button>
  </div>
}

function Section({ title, hint, children }: { title: string; hint?: string; children: React.ReactNode }) {
  return (
    <div className="rounded-xl overflow-hidden" style={{ background: 'var(--surface-inset)', border: '1px solid var(--border)' }}>
      <div className="px-4 py-3" style={{ borderBottom: '1px solid var(--border)', background: 'var(--surface-inset-strong)' }}>
        <div className="text-xs font-medium text-zinc-300">{title}</div>
        {hint && <div className="text-xs text-zinc-500 mt-0.5">{hint}</div>}
      </div>
      <div style={{ '--divide-color': 'var(--border)' } as React.CSSProperties}>
        {React.Children.map(children, (child, i) =>
          i === 0 ? child : <div style={{ borderTop: '1px solid var(--border)' }}>{child}</div>
        )}
      </div>
    </div>
  )
}

function Field({ label, hint, children }: { label: string; hint?: string; children: React.ReactNode }) {
  return (
    <div className="flex items-center justify-between px-4 py-3">
      <div>
        <div className="text-sm text-zinc-300">{label}</div>
        {hint && <div className="text-xs text-zinc-500 mt-0.5">{hint}</div>}
      </div>
      <div>{children}</div>
    </div>
  )
}

function NumberInput({ value, min, max, step = 1, onChange, suffix }: {
  value: number; min: number; max: number; step?: number;
  onChange: (v: number) => void; suffix?: string
}) {
  return (
    <div className="flex items-center gap-2">
      <input
        type="number"
        min={min}
        max={max}
        step={step}
        value={value}
        onChange={e => onChange(Number(e.target.value))}
        className="w-20 bg-zinc-950 border border-white/[0.08] text-white rounded-lg px-3 py-1.5 text-sm text-right focus:outline-none focus:border-emerald-500"
      />
      {suffix && <span className="text-xs text-zinc-500">{suffix}</span>}
    </div>
  )
}

function Toggle({ checked, onChange }: { checked: boolean; onChange: (v: boolean) => void }) {
  return (
    <button
      type="button"
      onClick={() => onChange(!checked)}
      className="relative inline-flex h-5 w-9 items-center rounded-full pressable"
      style={{
        background: checked ? 'var(--accent)' : 'var(--surface-3)',
        border: '1px solid var(--border-mid)',
        transition: 'background-color 150ms ease',
      }}
    >
      <span
        className="inline-block h-3.5 w-3.5 rounded-full bg-white"
        style={{
          transform: checked ? 'translateX(18px)' : 'translateX(3px)',
          transition: 'transform 150ms ease',
          boxShadow: '0 1px 3px rgba(0,0,0,0.4)',
        }}
      />
    </button>
  )
}

// ── SSO (SAML) tab ────────────────────────────────────────────────────────────

type SamlProvider = 'generic' | 'google' | 'adfs' | 'azure_ad' | 'entra'

const SAML_PROVIDERS: Record<SamlProvider, {
  label: string
  shortLabel: string
  description: string
  consoleName: string
  entityPlaceholder: string
  ssoPlaceholder: string
  metadataHint: string
  setupSteps: string[]
}> = {
  generic: {
    label: 'Generic SAML 2.0', shortLabel: 'Generic SAML',
    description: 'Connect any standards-compatible SAML 2.0 identity provider',
    consoleName: 'your identity provider',
    entityPlaceholder: 'https://idp.company.tld/entity-id',
    ssoPlaceholder: 'https://idp.company.tld/saml/sso',
    metadataHint: 'Export the IdP metadata XML from your identity provider and upload it here.',
    setupSteps: [
      'Create a new SAML 2.0 application in your identity provider.',
      'Register the SP Entity ID and ACS URL shown above.',
      'Configure NameID as the user email, or release an email, mail, UPN, or preferred_username claim.',
      'Export the IdP metadata XML and upload it above, then review and save the configuration.',
      'Assign authorized users or groups to the application and enable SSO.',
    ],
  },
  google: {
    label: 'Google Workspace', shortLabel: 'Google Workspace',
    description: 'Allow users to sign in with their Google Workspace account',
    consoleName: 'Google Admin Console',
    entityPlaceholder: 'https://accounts.google.com/o/saml2?idpid=...',
    ssoPlaceholder: 'https://accounts.google.com/o/saml2/idp?idpid=...',
    metadataHint: 'In Google Admin, open Apps > Web and mobile apps > your SAML app > Download metadata.',
    setupSteps: [
      'In Google Admin Console, go to Apps > Web and mobile apps > Add app > Add custom SAML app.',
      'Name the app, then register the SP Entity ID and ACS URL shown above.',
      'Set Name ID format to EMAIL and Name ID to Basic Information > Primary email.',
      'Download the IdP metadata XML and upload it above.',
      'Enable the app for the required organizational units, then enable and save SSO here.',
    ],
  },
  adfs: {
    label: 'ADFS', shortLabel: 'ADFS',
    description: 'Connect an Active Directory Federation Services relying-party trust',
    consoleName: 'AD FS Management',
    entityPlaceholder: 'http://adfs.company.internal/adfs/services/trust',
    ssoPlaceholder: 'https://adfs.company.tld/adfs/ls/',
    metadataHint: 'Download FederationMetadata.xml from ADFS and upload it here.',
    setupSteps: [
      'In AD FS Management, add a Relying Party Trust using the SEC360 metadata URL above.',
      'Confirm the relying-party identifier matches the SP Entity ID and the endpoint matches the ACS URL.',
      'Add an issuance rule that sends the user email or UPN as NameID or an email/UPN claim.',
      'Export FederationMetadata.xml from ADFS and upload it above.',
      'Enable and save SSO here, then test with an invited SEC360 user.',
    ],
  },
  azure_ad: {
    label: 'Azure AD', shortLabel: 'Azure AD',
    description: 'Connect an Azure Active Directory enterprise application using SAML',
    consoleName: 'Azure portal',
    entityPlaceholder: 'https://sts.windows.net/tenant-id/',
    ssoPlaceholder: 'https://login.microsoftonline.com/tenant-id/saml2',
    metadataHint: 'Download Federation Metadata XML from the enterprise application SAML setup page.',
    setupSteps: [
      'Create or open an Enterprise Application in Azure AD and choose SAML single sign-on.',
      'Set Identifier to the SP Entity ID and Reply URL to the ACS URL shown above.',
      'Set the unique user identifier to user.mail or user.userprincipalname.',
      'Download Federation Metadata XML and upload it above.',
      'Assign users or groups to the application, then enable and save SSO here.',
    ],
  },
  entra: {
    label: 'Microsoft Entra ID', shortLabel: 'Microsoft Entra',
    description: 'Connect a Microsoft Entra enterprise application using SAML',
    consoleName: 'Microsoft Entra admin center',
    entityPlaceholder: 'https://sts.windows.net/tenant-id/',
    ssoPlaceholder: 'https://login.microsoftonline.com/tenant-id/saml2',
    metadataHint: 'Download Federation Metadata XML from the enterprise application SAML setup page.',
    setupSteps: [
      'Create or open an Enterprise Application in Microsoft Entra ID and choose SAML single sign-on.',
      'Set Identifier to the SP Entity ID and Reply URL to the ACS URL shown above.',
      'Set the unique user identifier to user.mail or user.userprincipalname.',
      'Download Federation Metadata XML and upload it above.',
      'Assign users or groups to the application, then enable and save SSO here.',
    ],
  },
}

interface SamlSettings {
  saml_provider: SamlProvider
  saml_enabled: boolean
  saml_sp_entity_id: string
  saml_sp_acs_url: string
  saml_idp_entity_id: string
  saml_idp_sso_url: string
  saml_idp_cert: string
  saml_default_role: string
  saml_allowed_emails: string
  saml_require_mfa: boolean
  saml_sp_cert: string
  has_sp_key: boolean
  radius_enabled: boolean
  radius_host: string
  radius_port: number
  radius_nas_identifier: string
  radius_timeout_seconds: number
  radius_username_format: 'email' | 'local_part'
  radius_require_mfa: boolean
  has_radius_shared_secret: boolean
}

function parseIdpMetadata(xml: string): { entityId: string; ssoUrl: string; cert: string } {
  const doc = new DOMParser().parseFromString(xml, 'application/xml')
  if (doc.querySelector('parsererror')) throw new Error('Invalid XML — could not parse the metadata file.')

  const entityId = doc.documentElement.getAttribute('entityID') ?? ''

  const ssoServices = Array.from(doc.getElementsByTagNameNS('*', 'SingleSignOnService'))
  const ssoEl = ssoServices.find(el => el.getAttribute('Binding')?.includes('HTTP-Redirect')) ?? ssoServices[0]
  const ssoUrl = ssoEl?.getAttribute('Location') ?? ''

  // Prefer the signing cert; fall back to any cert present
  const signingKey = Array.from(doc.getElementsByTagNameNS('*', 'KeyDescriptor')).find(
    el => el.getAttribute('use') === 'signing',
  )
  const certRoot = signingKey ?? doc
  const cert = certRoot.getElementsByTagNameNS('*', 'X509Certificate')[0]?.textContent?.replace(/\s+/g, '') ?? ''

  return { entityId, ssoUrl, cert }
}

function SsoTab() {
  const { data: remote, isLoading, refetch } = useQuery<SamlSettings>({
    queryKey: ['saml-settings'],
    queryFn: () => apiClient.get('/settings/saml').then(r => r.data),
  })

  const [form, setForm] = useState<(SamlSettings & { saml_sp_key: string; radius_shared_secret: string }) | null>(null)
  const [msg, setMsg] = useState<{ type: 'error' | 'success'; msg: string } | null>(null)
  const [saving, setSaving] = useState(false)
  const [copied, setCopied] = useState(false)
  const [metaMsg, setMetaMsg] = useState<{ type: 'error' | 'success'; msg: string } | null>(null)
  const [radiusTestUsername, setRadiusTestUsername] = useState('')
  const [radiusTestPassword, setRadiusTestPassword] = useState('')
  const [radiusTesting, setRadiusTesting] = useState(false)
  const [radiusTestMsg, setRadiusTestMsg] = useState<{ type: 'error' | 'success'; msg: string } | null>(null)
  const [authSection, setAuthSection] = useState<'sso' | 'radius'>('sso')
  const metaInputRef = useRef<HTMLInputElement>(null)

  const handleMetadataUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (!file) return
    const reader = new FileReader()
    reader.onload = () => {
      try {
        const { entityId, ssoUrl, cert } = parseIdpMetadata(reader.result as string)
        setForm(f => f ? {
          ...f,
          saml_idp_entity_id: entityId || f.saml_idp_entity_id,
          saml_idp_sso_url:   ssoUrl   || f.saml_idp_sso_url,
          saml_idp_cert:      cert     || f.saml_idp_cert,
        } : f)
        setMetaMsg({ type: 'success', msg: `Metadata loaded from "${file.name}" — review the fields below and save.` })
      } catch (err: unknown) {
        setMetaMsg({ type: 'error', msg: (err as Error).message ?? 'Failed to parse metadata file.' })
      }
    }
    reader.readAsText(file)
    // reset so the same file can be re-uploaded
    e.target.value = ''
  }

  React.useEffect(() => {
    if (remote) {
      setForm(current => current ?? {
        ...remote,
        saml_provider:       remote.saml_provider       || 'google',
        saml_sp_entity_id:   remote.saml_sp_entity_id   || window.location.origin,
        saml_sp_acs_url:     remote.saml_sp_acs_url     || `${window.location.origin}/api/auth/saml/acs`,
        saml_allowed_emails: remote.saml_allowed_emails ?? '',
        saml_require_mfa:    remote.saml_require_mfa    ?? false,
        saml_sp_key: '',
        radius_enabled: remote.radius_enabled ?? false,
        radius_host: remote.radius_host ?? '',
        radius_port: remote.radius_port ?? 1812,
        radius_nas_identifier: remote.radius_nas_identifier ?? 'SEC360',
        radius_timeout_seconds: remote.radius_timeout_seconds ?? 5,
        radius_username_format: remote.radius_username_format ?? 'email',
        radius_require_mfa: remote.radius_require_mfa ?? false,
        radius_shared_secret: '',
      })
    }
  }, [remote])

  if (isLoading || !form) return (
    <div className="space-y-5 max-w-2xl py-2">
      {[...Array(4)].map((_, i) => (
        <div key={i} className="rounded-xl overflow-hidden" style={{ background: 'var(--surface-inset)', border: '1px solid var(--border)' }}>
          <div className="px-4 py-3" style={{ borderBottom: '1px solid var(--border)' }}>
            <div className="shimmer h-3 rounded w-28" />
          </div>
          {[...Array(2)].map((_, j) => (
            <div key={j} className="flex items-center justify-between px-4 py-3" style={j > 0 ? { borderTop: '1px solid var(--border)' } : {}}>
              <div className="shimmer h-3.5 rounded w-40" />
              <div className="shimmer h-8 rounded-lg w-20" />
            </div>
          ))}
        </div>
      ))}
    </div>
  )

  const set = <K extends keyof typeof form>(key: K, val: (typeof form)[K]) =>
    setForm(f => f ? { ...f, [key]: val } : f)

  const metadataUrl = `${window.location.origin}/api/auth/saml/metadata`
  const provider = SAML_PROVIDERS[form.saml_provider] ?? SAML_PROVIDERS.generic

  const copyAcsUrl = () => {
    navigator.clipboard.writeText(form.saml_sp_acs_url || `${window.location.origin}/api/auth/saml/acs`)
    setCopied(true)
    setTimeout(() => setCopied(false), 2000)
  }

  const save = async () => {
    setSaving(true)
    setMsg(null)
    try {
      await apiClient.put('/settings/saml', form)
      setMsg({ type: 'success', msg: 'Authentication settings saved' })
      refetch()
    } catch (e: unknown) {
      const detail = (e as { response?: { data?: { detail?: string } } })?.response?.data?.detail
      setMsg({ type: 'error', msg: detail ?? 'Failed to save authentication settings' })
    } finally {
      setSaving(false)
    }
  }

  const testRadius = async () => {
    setRadiusTesting(true)
    setRadiusTestMsg(null)
    try {
      const response = await apiClient.post('/settings/radius/test', {
        radius_host: form.radius_host,
        radius_port: form.radius_port,
        radius_shared_secret: form.radius_shared_secret,
        radius_nas_identifier: form.radius_nas_identifier,
        radius_timeout_seconds: form.radius_timeout_seconds,
        radius_username_format: form.radius_username_format,
        username: radiusTestUsername,
        password: radiusTestPassword,
      })
      setRadiusTestMsg({
        type: response.data.success ? 'success' : 'error',
        msg: response.data.message,
      })
    } catch (e: unknown) {
      const detail = (e as { response?: { data?: { detail?: string } } })?.response?.data?.detail
      setRadiusTestMsg({ type: 'error', msg: detail ?? 'RADIUS test failed' })
    } finally {
      setRadiusTesting(false)
      setRadiusTestPassword('')
    }
  }

  return (
    <div className="max-w-5xl space-y-5">
      <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-start">
        <div>
          <h2 className="text-base font-semibold text-white">Authentication</h2>
          <p className="mt-1 max-w-2xl text-xs leading-relaxed text-zinc-500">Configure enterprise sign-in methods independently. Choose a section to manage its connection, security requirements, and verification tools.</p>
        </div>
        {msg && <Alert type={msg.type} msg={msg.msg} />}
      </div>

      <div className="authentication-workspace">
        <nav className="authentication-subnav" aria-label="Authentication methods">
          <button
            type="button"
            onClick={() => { setAuthSection('sso'); setMsg(null) }}
            className={`authentication-subnav-item ${authSection === 'sso' ? 'is-active' : ''}`}
            aria-current={authSection === 'sso' ? 'page' : undefined}
          >
            <span className="authentication-subnav-icon"><KeyRound size={16} /></span>
            <span className="min-w-0 flex-1 text-left">
              <span className="block text-[13px] font-semibold">Single Sign-On</span>
              <span className="mt-0.5 block text-[10px] leading-4">SAML 2.0 identity providers</span>
            </span>
            <span className="authentication-state" data-enabled={form.saml_enabled}>{form.saml_enabled ? 'Enabled' : 'Off'}</span>
          </button>
          <button
            type="button"
            onClick={() => { setAuthSection('radius'); setMsg(null) }}
            className={`authentication-subnav-item ${authSection === 'radius' ? 'is-active' : ''}`}
            aria-current={authSection === 'radius' ? 'page' : undefined}
          >
            <span className="authentication-subnav-icon"><Network size={16} /></span>
            <span className="min-w-0 flex-1 text-left">
              <span className="block text-[13px] font-semibold">RADIUS</span>
              <span className="mt-0.5 block text-[10px] leading-4">Network authentication server</span>
            </span>
            <span className="authentication-state" data-enabled={form.radius_enabled}>{form.radius_enabled ? 'Enabled' : 'Off'}</span>
          </button>
          <div className="authentication-subnav-note">
            <ShieldCheck size={14} />
            <span>Changes apply after you save the selected method.</span>
          </div>
        </nav>

        <div key={authSection} className="authentication-subpage">
        {authSection === 'sso' ? (
          <>
          <header className="authentication-subpage-header">
            <div>
              <p className="ui-context">SAML 2.0</p>
              <h3 className="mt-1 text-[15px] font-semibold" style={{ color: 'var(--text-1)' }}>Single Sign-On</h3>
              <p className="mt-1 text-xs leading-relaxed" style={{ color: 'var(--text-3)' }}>{provider.description}</p>
            </div>
            <span className="status-badge" data-tone={form.saml_enabled ? 'success' : 'neutral'}>{form.saml_enabled ? 'Enabled' : 'Disabled'}</span>
          </header>

      {/* Enable toggle */}
      <Section title="SSO Status">
        <Field label="Identity provider" hint="Choose a guided preset or Generic SAML for another SAML 2.0 provider">
          <select
            value={form.saml_provider}
            onChange={e => set('saml_provider', e.target.value as SamlProvider)}
            className="bg-zinc-950 border border-white/[0.08] text-white rounded-lg px-3 py-1.5 text-sm focus:outline-none focus:border-emerald-500"
          >
            {(Object.entries(SAML_PROVIDERS) as [SamlProvider, typeof SAML_PROVIDERS[SamlProvider]][]).map(([id, option]) => (
              <option key={id} value={id}>{option.label}</option>
            ))}
          </select>
        </Field>
        <Field label={`Enable ${provider.shortLabel} SSO`} hint={`When enabled, a 'Continue with ${provider.shortLabel}' button appears on the login page`}>
          <Toggle checked={form.saml_enabled} onChange={v => set('saml_enabled', v)} />
        </Field>
        <Field label="Default role for new SSO users" hint="Applied when a user logs in via SSO for the first time">
          <select
            value={form.saml_default_role}
            onChange={e => set('saml_default_role', e.target.value)}
            className="bg-zinc-950 border border-white/[0.08] text-white rounded-lg px-3 py-1.5 text-sm focus:outline-none focus:border-emerald-500"
          >
            <option value="viewer">Viewer</option>
            <option value="analyst">Analyst</option>
            <option value="admin">Admin</option>
          </select>
        </Field>
        <Field label="Require 2FA after SSO" hint={`Users must enter their authenticator code after ${provider.shortLabel} sign-in`}>
          <Toggle checked={form.saml_require_mfa} onChange={v => set('saml_require_mfa', v)} />
        </Field>
      </Section>

      {/* Service Provider config */}
      <Section title="Service Provider (this app)" hint={`Enter these values when creating the SAML app in ${provider.consoleName}`}>
        <Field label="SP Entity ID" hint="A unique URI identifying this service provider">
          <input
            type="text"
            value={form.saml_sp_entity_id}
            onChange={e => set('saml_sp_entity_id', e.target.value)}
            placeholder={`${window.location.origin}`}
            className="bg-zinc-950 border border-white/[0.08] text-white placeholder-gray-600 rounded-lg px-3 py-1.5 text-sm w-80 focus:outline-none focus:border-emerald-500"
          />
        </Field>
        <Field label="ACS URL" hint={`Where ${provider.shortLabel} posts the SAML response`}>
          <div className="flex items-center gap-2">
            <input
              type="text"
              value={form.saml_sp_acs_url}
              onChange={e => set('saml_sp_acs_url', e.target.value)}
              placeholder={`${window.location.origin}/api/auth/saml/acs`}
              className="bg-zinc-950 border border-white/[0.08] text-white placeholder-gray-600 rounded-lg px-3 py-1.5 text-sm w-80 focus:outline-none focus:border-emerald-500"
            />
            <button
              type="button"
              onClick={copyAcsUrl}
              title="Copy ACS URL"
              className="p-1.5"
              style={{ color: 'var(--text-4)', transition: 'color 150ms ease' }}
              onMouseEnter={e => (e.currentTarget.style.color = '#34d399')}
              onMouseLeave={e => (e.currentTarget.style.color = 'var(--text-4)')}
            >
              {copied ? <CheckCircle2 size={15} className="text-emerald-300" /> : <Copy size={15} />}
            </button>
          </div>
        </Field>
        <Field label="SP Metadata" hint={`Import this XML into ${provider.consoleName} when supported`}>
          <a
            href={metadataUrl}
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1.5 text-sm"
            style={{ color: 'var(--accent)', transition: 'color 150ms ease' }}
            onMouseEnter={e => (e.currentTarget.style.color = '#6ee7b7')}
            onMouseLeave={e => (e.currentTarget.style.color = 'var(--accent)')}
          >
            <ExternalLink size={13} /> Download metadata XML
          </a>
        </Field>
      </Section>

      {/* IdP metadata upload */}
      <div className="rounded-xl p-4 space-y-3" style={{ background: 'var(--surface-inset)', border: '1px solid var(--border)' }}>
        <div>
          <div className="text-xs font-medium text-zinc-300">Import IdP metadata</div>
          <p className="text-xs text-zinc-500 mt-1">
            {provider.metadataHint}
          </p>
        </div>
        {metaMsg && <Alert type={metaMsg.type} msg={metaMsg.msg} />}
        <div className="flex items-center gap-3">
          <input
            ref={metaInputRef}
            type="file"
            accept=".xml,text/xml,application/xml"
            className="hidden"
            onChange={handleMetadataUpload}
          />
          <button
            type="button"
            onClick={() => metaInputRef.current?.click()}
            className="flex items-center gap-2 text-white text-sm font-medium px-4 py-2 rounded-lg pressable"
            style={{ background: 'var(--surface-3)', border: '1px solid var(--border-mid)', transition: 'background-color 150ms ease, border-color 150ms ease' }}
            onMouseEnter={e => { e.currentTarget.style.borderColor = 'var(--text-4)'; e.currentTarget.style.background = '#27272a' }}
            onMouseLeave={e => { e.currentTarget.style.borderColor = 'var(--border-mid)'; e.currentTarget.style.background = 'var(--surface-3)' }}
          >
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/>
            </svg>
            Upload metadata XML
          </button>
          <span className="text-xs text-zinc-500">or fill in the fields manually below</span>
        </div>
      </div>

      {/* Identity Provider config */}
      <Section title={`Identity Provider (${provider.label})`} hint="These fields are populated automatically when you upload the metadata XML above">
        <Field label="IdP Entity ID">
          <input
            type="text"
            value={form.saml_idp_entity_id}
            onChange={e => set('saml_idp_entity_id', e.target.value)}
            placeholder={provider.entityPlaceholder}
            className="bg-zinc-950 border border-white/[0.08] text-white placeholder-gray-600 rounded-lg px-3 py-1.5 text-sm w-80 focus:outline-none focus:border-emerald-500"
          />
        </Field>
        <Field label="SSO URL">
          <input
            type="text"
            value={form.saml_idp_sso_url}
            onChange={e => set('saml_idp_sso_url', e.target.value)}
            placeholder={provider.ssoPlaceholder}
            className="bg-zinc-950 border border-white/[0.08] text-white placeholder-gray-600 rounded-lg px-3 py-1.5 text-sm w-80 focus:outline-none focus:border-emerald-500"
          />
        </Field>
        <div className="px-4 py-3">
          <div className="text-sm text-zinc-300 mb-1.5">IdP Certificate</div>
          <div className="text-xs text-zinc-500 mb-2">Paste the IdP x509 signing certificate (PEM headers are optional)</div>
          <textarea
            value={form.saml_idp_cert}
            onChange={e => set('saml_idp_cert', e.target.value)}
            placeholder="MIID...paste certificate here...=="
            rows={4}
            className="w-full bg-zinc-950 border border-white/[0.08] text-white placeholder-gray-600 rounded-lg px-3 py-2 text-xs font-mono focus:outline-none focus:border-emerald-500 resize-y"
          />
        </div>
      </Section>

      {/* Optional SP signing */}
      <Section title="SP Signing (optional)" hint={`Only needed if ${provider.shortLabel} requires signed authentication requests`}>
        <div className="px-4 py-3">
          <div className="text-sm text-zinc-300 mb-1.5">SP Certificate</div>
          <textarea
            value={form.saml_sp_cert}
            onChange={e => set('saml_sp_cert', e.target.value)}
            placeholder="Leave blank if SP signing is not required"
            rows={3}
            className="w-full bg-zinc-950 border border-white/[0.08] text-white placeholder-gray-600 rounded-lg px-3 py-2 text-xs font-mono focus:outline-none focus:border-emerald-500 resize-y"
          />
        </div>
        <div className="px-4 py-3">
          <div className="flex items-center gap-2 mb-1.5">
            <div className="text-sm text-zinc-300">SP Private Key</div>
            {remote?.has_sp_key && (
              <span className="inline-flex items-center gap-1 text-xs text-emerald-300 bg-emerald-500/10 border border-green-500/20 px-2 py-0.5 rounded-full">
                <KeyRound size={10} /> Key saved
              </span>
            )}
          </div>
          <textarea
            value={form.saml_sp_key}
            onChange={e => set('saml_sp_key', e.target.value)}
            placeholder={remote?.has_sp_key ? 'Leave blank to keep the existing key' : 'Paste private key here (PEM format, no headers)'}
            rows={3}
            className="w-full bg-zinc-950 border border-white/[0.08] text-white placeholder-gray-600 rounded-lg px-3 py-2 text-xs font-mono focus:outline-none focus:border-emerald-500 resize-y"
          />
        </div>
      </Section>

      {/* Setup instructions */}
      <div className="bg-emerald-500/5 border border-emerald-500/10 rounded-xl p-4 text-xs text-zinc-400 space-y-1.5">
        <div className="text-emerald-400 font-semibold mb-2 text-sm">{provider.label} setup steps</div>
        {provider.setupSteps.map((step, index) => <p key={step}>{index + 1}. {step}</p>)}
      </div>

      <button
        onClick={save}
        disabled={saving}
        className="ui-primary-button pressable"
      >
        <Save size={14} /> {saving ? 'Saving…' : 'Save SSO settings'}
      </button>
          </>
        ) : (
          <>
          <header className="authentication-subpage-header">
            <div>
              <p className="ui-context">UDP authentication</p>
              <h3 className="mt-1 text-[15px] font-semibold" style={{ color: 'var(--text-1)' }}>RADIUS</h3>
              <p className="mt-1 text-xs leading-relaxed" style={{ color: 'var(--text-3)' }}>Authenticate existing SEC360 accounts through your network RADIUS service.</p>
            </div>
            <span className="status-badge" data-tone={form.radius_enabled ? 'success' : 'neutral'}>{form.radius_enabled ? 'Enabled' : 'Disabled'}</span>
          </header>

      <Section title="RADIUS Authentication" hint="Authenticate existing SEC360 accounts through a RADIUS server. The server must register this SEC360 host as a RADIUS client using the same shared secret.">
        <Field label="Enable RADIUS login" hint="RADIUS users authenticate through the regular Sign in form">
          <Toggle checked={form.radius_enabled} onChange={value => set('radius_enabled', value)} />
        </Field>
        <Field label="RADIUS server" hint="DNS name or IP address reachable from the backend container">
          <input type="text" value={form.radius_host} onChange={event => set('radius_host', event.target.value)} placeholder="radius.company.internal" className="bg-zinc-950 border border-white/[0.08] text-white placeholder-gray-600 rounded-lg px-3 py-1.5 text-sm w-80 max-w-full focus:outline-none focus:border-emerald-500" />
        </Field>
        <Field label="Authentication port" hint="Standard RADIUS authentication uses UDP 1812">
          <input type="number" min={1} max={65535} value={form.radius_port} onChange={event => set('radius_port', Number(event.target.value))} className="bg-zinc-950 border border-white/[0.08] text-white rounded-lg px-3 py-1.5 text-sm w-32 focus:outline-none focus:border-emerald-500" />
        </Field>
        <Field label="Shared secret" hint={remote?.has_radius_shared_secret ? 'A secret is saved. Leave blank to keep it unchanged.' : 'Must exactly match the secret configured for this RADIUS client.'}>
          <div className="flex items-center gap-2">
            <input type="password" autoComplete="new-password" value={form.radius_shared_secret} onChange={event => set('radius_shared_secret', event.target.value)} placeholder={remote?.has_radius_shared_secret ? 'Secret already saved' : 'Enter shared secret'} className="bg-zinc-950 border border-white/[0.08] text-white placeholder-gray-600 rounded-lg px-3 py-1.5 text-sm w-80 max-w-full focus:outline-none focus:border-emerald-500" />
            {remote?.has_radius_shared_secret && <span className="inline-flex items-center gap-1 text-xs text-emerald-300"><KeyRound size={11} /> Saved</span>}
          </div>
        </Field>
        <Field label="NAS identifier" hint="Sent as NAS-Identifier in each Access-Request">
          <input type="text" maxLength={253} value={form.radius_nas_identifier} onChange={event => set('radius_nas_identifier', event.target.value)} placeholder="SEC360" className="bg-zinc-950 border border-white/[0.08] text-white placeholder-gray-600 rounded-lg px-3 py-1.5 text-sm w-80 max-w-full focus:outline-none focus:border-emerald-500" />
        </Field>
        <Field label="Username sent to RADIUS" hint="Users always enter their SEC360 account email on the login page">
          <select value={form.radius_username_format} onChange={event => set('radius_username_format', event.target.value as 'email' | 'local_part')} className="bg-zinc-950 border border-white/[0.08] text-white rounded-lg px-3 py-1.5 text-sm focus:outline-none focus:border-emerald-500">
            <option value="email">Full email address</option>
            <option value="local_part">Text before @</option>
          </select>
        </Field>
        <Field label="Timeout" hint="How long each login waits for the RADIUS server">
          <div className="flex items-center gap-2"><input type="number" min={1} max={30} value={form.radius_timeout_seconds} onChange={event => set('radius_timeout_seconds', Number(event.target.value))} className="bg-zinc-950 border border-white/[0.08] text-white rounded-lg px-3 py-1.5 text-sm w-20 focus:outline-none focus:border-emerald-500" /><span className="text-xs text-zinc-500">seconds</span></div>
        </Field>
        <Field label="Require SEC360 2FA after RADIUS" hint="Only enable after every RADIUS user has enrolled an authenticator in SEC360">
          <Toggle checked={form.radius_require_mfa} onChange={value => set('radius_require_mfa', value)} />
        </Field>
        <Field label="Test RADIUS authentication" hint="Uses these credentials once to verify the server, shared secret, username format, and Access-Accept response">
          <div className="w-80 max-w-full space-y-2">
            <div className="grid grid-cols-2 gap-2">
              <input
                type="text"
                autoComplete="off"
                value={radiusTestUsername}
                onChange={event => setRadiusTestUsername(event.target.value)}
                placeholder="user@company.com"
                className="min-w-0 bg-zinc-950 border border-white/[0.08] text-white placeholder-gray-600 rounded-lg px-3 py-1.5 text-sm focus:outline-none focus:border-emerald-500"
              />
              <input
                type="password"
                autoComplete="new-password"
                value={radiusTestPassword}
                onChange={event => setRadiusTestPassword(event.target.value)}
                placeholder="RADIUS password"
                className="min-w-0 bg-zinc-950 border border-white/[0.08] text-white placeholder-gray-600 rounded-lg px-3 py-1.5 text-sm focus:outline-none focus:border-emerald-500"
              />
            </div>
            <button
              type="button"
              onClick={testRadius}
              disabled={radiusTesting || !radiusTestUsername || !radiusTestPassword || !form.radius_host}
              className="flex w-full items-center justify-center gap-1.5 rounded-lg px-3 py-2 text-sm font-medium text-white pressable disabled:cursor-not-allowed disabled:opacity-50"
              style={{ background: 'var(--surface-3)', border: '1px solid var(--border-mid)' }}
            >
              <ShieldCheck size={14} /> {radiusTesting ? 'Testing…' : 'Test authentication'}
            </button>
            {radiusTestMsg && <Alert type={radiusTestMsg.type} msg={radiusTestMsg.msg} />}
          </div>
        </Field>
      </Section>

      <div className="rounded-xl border border-amber-500/15 bg-amber-500/[0.05] p-4 text-xs leading-5 text-zinc-500">
        RADIUS uses PAP inside the RADIUS protocol. Keep traffic on a trusted network or protected tunnel, register the backend server IP as the RADIUS client, and allow outbound UDP traffic to the configured authentication port.
      </div>

      <button
        onClick={save}
        disabled={saving}
        className="ui-primary-button pressable"
      >
        <Save size={14} /> {saving ? 'Saving…' : 'Save RADIUS settings'}
      </button>
          </>
        )}
        </div>
      </div>
    </div>
  )
}

// ── HTTPS certificate tab ───────────────────────────────────────────────────

interface TlsCertificateStatus {
  configured: boolean
  valid: boolean
  writable: boolean
  subject?: string
  issuer?: string
  not_after?: string
  dns_names?: string[]
  fingerprint_sha256?: string
  error?: string
}

function CertificateTab() {
  const queryClient = useQueryClient()
  const certificateInput = useRef<HTMLInputElement>(null)
  const keyInput = useRef<HTMLInputElement>(null)
  const [certificate, setCertificate] = useState<File | null>(null)
  const [privateKey, setPrivateKey] = useState<File | null>(null)
  const [message, setMessage] = useState<{ type: 'error' | 'success'; msg: string } | null>(null)
  const statusQuery = useQuery<TlsCertificateStatus>({
    queryKey: ['tls-certificate'],
    queryFn: () => apiClient.get('/settings/tls-certificate').then(response => response.data),
  })
  const uploadMutation = useMutation({
    mutationFn: async () => {
      if (!certificate || !privateKey) throw new Error('Select both the certificate and its private key.')
      const data = new FormData()
      data.append('certificate', certificate)
      data.append('private_key', privateKey)
      return apiClient.post('/settings/tls-certificate', data).then(response => response.data)
    },
    onSuccess: data => {
      setMessage({ type: 'success', msg: data.message })
      setCertificate(null)
      setPrivateKey(null)
      if (certificateInput.current) certificateInput.current.value = ''
      if (keyInput.current) keyInput.current.value = ''
      queryClient.invalidateQueries({ queryKey: ['tls-certificate'] })
    },
    onError: (error: { response?: { data?: { detail?: string } }; message?: string }) => {
      setMessage({ type: 'error', msg: error.response?.data?.detail ?? error.message ?? 'Certificate upload failed' })
    },
  })
  const current = statusQuery.data
  const expiresInDays = current?.not_after
    ? Math.ceil((new Date(current.not_after).getTime() - Date.now()) / 86_400_000)
    : null
  const pickerClass = 'group block cursor-pointer rounded-xl border border-[var(--border)] bg-[var(--surface-inset)] p-4 transition-[border-color,transform] duration-150 hover:border-[var(--border-lit)] active:scale-[0.99]'

  return (
    <div className="max-w-4xl space-y-5">
      <div>
        <h2 className="text-base font-semibold text-white">HTTPS certificate</h2>
        <p className="mt-0.5 max-w-2xl text-xs leading-relaxed text-zinc-500">Replace the certificate served by SEC360. Files are validated as a matching pair before installation, and nginx reloads automatically.</p>
      </div>
      {message && <Alert type={message.type} msg={message.msg} />}
      {statusQuery.isError && <Alert type="error" msg="Certificate status could not be loaded." />}

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-[minmax(0,1.15fr)_minmax(280px,0.85fr)]">
        <section className="overflow-hidden rounded-xl border border-[var(--border)] bg-[var(--surface-inset)]">
          <div className="flex items-center justify-between border-b border-[var(--border)] bg-[var(--surface-inset-strong)] px-4 py-3">
            <div className="flex items-center gap-2"><ShieldCheck size={15} className={current?.valid ? 'text-emerald-400' : 'text-zinc-500'} /><span className="text-xs font-medium text-zinc-300">Active certificate</span></div>
            {current && <span className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${current.valid ? 'border-emerald-500/20 bg-emerald-500/10 text-emerald-400' : 'border-red-500/20 bg-red-500/10 text-red-400'}`}>{current.valid ? 'Valid' : 'Attention required'}</span>}
          </div>
          {statusQuery.isLoading ? (
            <div className="space-y-3 p-4">{[72, 88, 56, 96].map(width => <div key={width} className="shimmer h-3 rounded" style={{ width: `${width}%` }} />)}</div>
          ) : !current?.configured ? (
            <div className="px-4 py-8 text-center"><FileKey2 size={28} className="mx-auto text-zinc-600" /><p className="mt-3 text-sm font-medium text-zinc-300">No certificate detected</p><p className="mt-1 text-xs text-zinc-500">Upload a certificate and matching private key.</p></div>
          ) : current.error ? (
            <div className="flex items-start gap-2 px-4 py-5 text-xs text-red-400"><AlertCircle size={14} className="mt-0.5 flex-shrink-0" /><span>{current.error}</span></div>
          ) : (
            <dl className="divide-y divide-[var(--border)] text-xs">
              <div className="grid gap-1 px-4 py-3 sm:grid-cols-[110px_1fr]"><dt className="text-zinc-500">Subject</dt><dd className="break-all font-mono text-zinc-300">{current.subject}</dd></div>
              <div className="grid gap-1 px-4 py-3 sm:grid-cols-[110px_1fr]"><dt className="text-zinc-500">Issuer</dt><dd className="break-all text-zinc-300">{current.issuer}</dd></div>
              <div className="grid gap-1 px-4 py-3 sm:grid-cols-[110px_1fr]"><dt className="text-zinc-500">DNS names</dt><dd className="text-zinc-300">{current.dns_names?.join(', ') || 'None declared'}</dd></div>
              <div className="grid gap-1 px-4 py-3 sm:grid-cols-[110px_1fr]"><dt className="text-zinc-500">Expires</dt><dd className={expiresInDays !== null && expiresInDays < 30 ? 'text-amber-400' : 'text-zinc-300'}>{current.not_after ? fmtDate(current.not_after) : 'Unknown'}{expiresInDays !== null ? ` · ${expiresInDays} days` : ''}</dd></div>
              <div className="grid gap-1 px-4 py-3 sm:grid-cols-[110px_1fr]"><dt className="text-zinc-500">SHA-256</dt><dd className="break-all font-mono text-[10px] text-zinc-400">{current.fingerprint_sha256}</dd></div>
            </dl>
          )}
        </section>

        <aside className="space-y-3 border-t border-[var(--border)] pt-4 lg:border-l lg:border-t-0 lg:pl-5 lg:pt-0">
          <div><p className="text-sm font-medium text-zinc-200">Install replacement</p><p className="mt-1 text-xs leading-relaxed text-zinc-500">Use a PEM/CRT certificate bundle and its unencrypted matching private key. The server certificate must be first.</p></div>
          <label className={pickerClass}>
            <input ref={certificateInput} type="file" accept=".pem,.crt,.cer,application/x-pem-file,application/pkix-cert" className="sr-only" onChange={event => { setMessage(null); setCertificate(event.target.files?.[0] ?? null) }} />
            <span className="flex items-center gap-3"><span className="flex h-9 w-9 items-center justify-center rounded-lg bg-emerald-500/10 text-emerald-400"><Upload size={15} /></span><span className="min-w-0"><span className="block text-xs font-medium text-zinc-300">Certificate bundle</span><span className="mt-0.5 block truncate text-[10px] text-zinc-500">{certificate?.name ?? 'Choose .pem, .crt, or .cer'}</span></span></span>
          </label>
          <label className={pickerClass}>
            <input ref={keyInput} type="file" accept=".pem,.key,application/x-pem-file" className="sr-only" onChange={event => { setMessage(null); setPrivateKey(event.target.files?.[0] ?? null) }} />
            <span className="flex items-center gap-3"><span className="flex h-9 w-9 items-center justify-center rounded-lg bg-zinc-800 text-zinc-400"><FileKey2 size={15} /></span><span className="min-w-0"><span className="block text-xs font-medium text-zinc-300">Private key</span><span className="mt-0.5 block truncate text-[10px] text-zinc-500">{privateKey?.name ?? 'Choose .pem or .key'}</span></span></span>
          </label>
          {!current?.writable && current && <p className="rounded-lg border border-amber-500/20 bg-amber-500/[0.07] px-3 py-2 text-xs text-amber-300">The certificate store is read-only. Recreate the containers with the updated Docker Compose configuration.</p>}
          <button onClick={() => uploadMutation.mutate()} disabled={!certificate || !privateKey || uploadMutation.isPending || current?.writable === false} className="ui-primary-button ui-button-lg w-full active:scale-[0.98] disabled:cursor-not-allowed"><Upload size={14} />{uploadMutation.isPending ? 'Validating and installing…' : 'Validate and install'}</button>
          <p className="text-[10px] leading-relaxed text-zinc-600">A protected backup of the previous pair is retained. Private-key contents are never returned by the API or written to the audit log.</p>
        </aside>
      </div>
    </div>
  )
}

// ── Audit log tab ─────────────────────────────────────────────────────────────

// Kept temporarily while audit logs are consolidated under Security.
// eslint-disable-next-line @typescript-eslint/no-unused-vars
function AuditTab() {
  const [page, setPage] = useState(0)
  const limit = 25

  const { data, isLoading } = useQuery<{ total: number; items: AuditEntry[] }>({
    queryKey: ['audit-log', page],
    queryFn: () => apiClient.get(`/settings/audit?limit=${limit}&offset=${page * limit}`).then(r => r.data),
  })

  const total = data?.total ?? 0
  const items = data?.items ?? []
  const totalPages = Math.max(1, Math.ceil(total / limit))

  const actionColor: Record<string, string> = {
    create: 'text-emerald-300',
    update: 'text-emerald-400',
    delete: 'text-red-400',
    login: 'text-yellow-400',
    logout: 'text-zinc-400',
  }

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-base font-semibold text-white">Audit log</h2>
          <p className="text-xs text-zinc-500 mt-0.5">{total.toLocaleString()} events recorded</p>
        </div>
        <div className="flex items-center gap-2 text-xs text-zinc-400">
          <button onClick={() => setPage(p => Math.max(0, p - 1))} disabled={page === 0}
            className="px-2.5 py-1 rounded disabled:opacity-40"
            style={{ background: 'var(--surface-2)', border: '1px solid var(--border)', transition: 'border-color 150ms ease' }}
            onMouseEnter={e => !e.currentTarget.disabled && (e.currentTarget.style.borderColor = 'var(--border-mid)')}
            onMouseLeave={e => (e.currentTarget.style.borderColor = 'var(--border)')}>
            ← Prev
          </button>
          <span>Page {page + 1} / {totalPages}</span>
          <button onClick={() => setPage(p => Math.min(totalPages - 1, p + 1))} disabled={page >= totalPages - 1}
            className="px-2.5 py-1 rounded disabled:opacity-40"
            style={{ background: 'var(--surface-2)', border: '1px solid var(--border)', transition: 'border-color 150ms ease' }}
            onMouseEnter={e => !e.currentTarget.disabled && (e.currentTarget.style.borderColor = 'var(--border-mid)')}
            onMouseLeave={e => (e.currentTarget.style.borderColor = 'var(--border)')}>
            Next →
          </button>
        </div>
      </div>

      <div className="rounded-xl overflow-hidden" style={{ background: 'var(--surface-inset)', border: '1px solid var(--border)' }}>
        {isLoading ? (
          <div className="p-4 space-y-2">
            {[...Array(8)].map((_, i) => (
              <div key={i} className="flex items-center gap-3 px-1 py-1.5">
                <div className="shimmer h-3 rounded w-32 flex-shrink-0" />
                <div className="shimmer h-3 rounded w-16" />
                <div className="shimmer h-3 rounded w-28" />
                <div className="shimmer h-3 rounded w-20" />
                <div className="shimmer h-3 rounded flex-1 max-w-[200px]" />
              </div>
            ))}
          </div>
        ) : items.length === 0 ? (
          <div className="text-center py-12 text-zinc-600 text-sm">No audit events yet</div>
        ) : (
          <table className="w-full text-sm">
            <thead>
              <tr className="text-xs text-zinc-500" style={{ borderBottom: '1px solid var(--border)' }}>
                <th className="text-left px-4 py-3">Timestamp</th>
                <th className="text-left px-4 py-3">Action</th>
                <th className="text-left px-4 py-3">Resource</th>
                <th className="text-left px-4 py-3">IP</th>
                <th className="text-left px-4 py-3">Details</th>
              </tr>
            </thead>
            <tbody>
              {items.map(entry => (
                <tr key={entry.id} style={{ borderTop: '1px solid var(--border)' }}
                  onMouseEnter={e => (e.currentTarget.style.background = 'var(--hover-2)')}
                  onMouseLeave={e => (e.currentTarget.style.background = 'transparent')}>
                  <td className="px-4 py-3 text-zinc-400 text-xs whitespace-nowrap">{fmtDate(entry.timestamp)}</td>
                  <td className="px-4 py-3">
                    <span className={`font-medium text-xs ${actionColor[entry.action?.toLowerCase()] ?? 'text-zinc-300'}`}>
                      {entry.action}
                    </span>
                  </td>
                  <td className="px-4 py-3 text-xs text-zinc-400">
                    {entry.resource_type}{entry.resource_id ? ` · ${entry.resource_id.slice(0, 8)}…` : ''}
                  </td>
                  <td className="px-4 py-3 text-xs text-zinc-500">{entry.ip_address ?? '—'}</td>
                  <td className="px-4 py-3 text-xs text-zinc-500 max-w-xs truncate">
                    {entry.details ? JSON.stringify(entry.details) : '—'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  )
}

// ── Main Settings page ────────────────────────────────────────────────────────

export default function Settings() {
  const { user } = useAuthStore()
  const isAdmin = user?.role === 'admin'
  const passwordChangeRequired = Boolean(user?.must_change_password)
  const mfaSetupRequired = Boolean(user?.mfa_setup_required)
  const accountSetupRequired = passwordChangeRequired || mfaSetupRequired
  const [tab, setTab] = useState<Tab>(accountSetupRequired ? 'account' : isAdmin ? 'users' : 'account')

  const tabs: { id: Tab; label: string; icon: React.ElementType; adminOnly: boolean }[] = [
    { id: 'users', label: 'Users & Access', icon: Users, adminOnly: true },
    { id: 'account', label: 'My Account', icon: User, adminOnly: false },
    { id: 'platform', label: 'Platform', icon: Settings2, adminOnly: true },
    { id: 'features', label: 'Features', icon: ToggleLeft, adminOnly: true },
    { id: 'sso', label: 'Authentication', icon: KeyRound, adminOnly: true },
    { id: 'certificate', label: 'HTTPS Certificate', icon: FileKey2, adminOnly: true },
  ]

  const visibleTabs = accountSetupRequired
    ? tabs.filter(t => t.id === 'account')
    : tabs.filter(t => !t.adminOnly || isAdmin)

  return (
    <div className="settings-page absolute inset-0 flex flex-col overflow-hidden">
      {/* Header */}
      <div className="settings-page-header mx-auto w-full max-w-[1480px] flex-shrink-0 px-6 pt-6 pb-0">
        <h1 className="ui-page-title mb-4">Settings</h1>
        {passwordChangeRequired && (
          <div className="mb-4 rounded-lg border border-amber-500/25 bg-amber-500/10 px-4 py-3 text-sm text-amber-200">
            Change the temporary bootstrap password before continuing to SEC360.
          </div>
        )}
        {mfaSetupRequired && (
          <div className="mb-4 rounded-lg border border-amber-500/25 bg-amber-500/10 px-4 py-3 text-sm text-amber-200">
            Set up two-factor authentication before continuing to SEC360.
          </div>
        )}
        {/* Tab bar */}
        <div className="settings-tabs flex gap-0.5 overflow-x-auto border-b border-white/[0.06]">
          {visibleTabs.map(({ id, label, icon: Icon }) => (
            <button
              key={id}
              onClick={() => setTab(id)}
              className="ui-tab -mb-px"
              aria-selected={tab === id}
              style={{
                transition: 'color 150ms ease, border-color 150ms ease',
              }}
            >
              <Icon size={15} />
              {label}
            </button>
          ))}
        </div>
      </div>

      {/* Tab content */}
      <div className="settings-page-content mx-auto w-full max-w-[1480px] flex-1 overflow-y-auto px-6 py-5">
        <div key={tab} className="settings-tab-stage">
          {tab === 'users' && isAdmin && <UsersTab />}
          {tab === 'account' && <AccountTab />}
          {tab === 'platform' && isAdmin && <PlatformTab />}
          {tab === 'features' && isAdmin && <FeaturesTab />}
          {tab === 'sso' && isAdmin && <SsoTab />}
          {tab === 'certificate' && isAdmin && <CertificateTab />}
        </div>
      </div>
    </div>
  )
}
