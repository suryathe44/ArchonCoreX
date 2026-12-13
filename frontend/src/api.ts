export type ConnectionMode = 'DEMO_MODE' | 'LIVE_BACKEND';

export interface BackendConfig {
  mode: ConnectionMode;
  baseUrl: string;
  apiKey: string;
}

export class ArchonLiveClient {
  private baseUrl: string;
  private apiKey: string;

  constructor(baseUrl = '', apiKey = '') {
    this.baseUrl = baseUrl.replace(/\/+$/, '');
    this.apiKey = apiKey.trim();
  }

  public setCredentials(baseUrl: string, apiKey: string) {
    this.baseUrl = baseUrl.trim().replace(/\/+$/, '');
    this.apiKey = apiKey.trim();
  }

  public getBaseUrl(): string {
    return this.baseUrl;
  }

  public isConfigured(): boolean {
    return Boolean(this.baseUrl);
  }

  private async request<T>(path: string, init: RequestInit = {}): Promise<T> {
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      ...((init.headers as Record<string, string>) || {}),
    };
    if (this.apiKey) {
      headers['X-API-Key'] = this.apiKey;
    }
    const resp = await fetch(`${this.baseUrl}${path}`, {
      ...init,
      headers,
    });
    const text = await resp.text();
    const data = text ? JSON.parse(text) : {};
    if (!resp.ok) {
      const msg = data?.detail || data?.reason || data?.error || `HTTP ${resp.status}`;
      throw new Error(typeof msg === 'string' ? msg : JSON.stringify(msg));
    }
    return data as T;
  }

  health() {
    return this.request<{ status: string; version?: string }>('/health');
  }

  getTenantMe() {
    return this.request<{ tenant: Record<string, unknown>; auth: Record<string, unknown> }>('/v1/tenants/me');
  }

  getAudit(limit = 50) {
    return this.request<{ tenant_id: string; logs: Record<string, unknown>[] }>(`/v1/audit?limit=${limit}`);
  }

  verifyAuditChain() {
    return this.request<{ valid: boolean; checked_records: number; broken_at?: number | null }>('/v1/audit/verify');
  }

  getMetrics() {
    return this.request<{ tenant_id: string; metrics: Record<string, unknown> }>('/v1/metrics');
  }

  getMonitoringAgents() {
    return this.request<{ tenant_id: string; agents: Record<string, unknown>[] }>('/v1/monitoring/agents');
  }

  getDecisions(limit = 50) {
    return this.request<{ decisions: Record<string, unknown>[] }>(`/v1/decisions?limit=${limit}`);
  }

  getPolicy() {
    return this.request<{
      tenant_id: string;
      mode: string;
      policy_version: number;
      policy_yaml: string;
      policy: Record<string, unknown>;
    }>('/v1/policy');
  }

  simulatePolicy(payload: {
    session_id: string;
    tool_name: string;
    arguments: Record<string, unknown>;
    policy_yaml?: string;
  }) {
    return this.request<{
      dry_run: boolean;
      decision: string;
      rule_id: string;
      reason: string;
      taint_status: string;
      explanation?: string;
    }>('/v1/policy/simulate', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }

  getApprovals() {
    return this.request<{ approvals: Record<string, unknown>[] }>('/v1/approvals');
  }

  decideApproval(approvalId: string, approve: boolean, reason: string, actor = '') {
    return this.request<{ approval: Record<string, unknown> }>(`/v1/approvals/${encodeURIComponent(approvalId)}/decide`, {
      method: 'POST',
      body: JSON.stringify({ approve, reason, actor }),
    });
  }

  getSession(sessionId: string) {
    return this.request<{ session: Record<string, unknown> }>(`/v1/sessions/${encodeURIComponent(sessionId)}`);
  }

  revokeSession(sessionId: string, reason: string) {
    return this.request<{ session: Record<string, unknown> }>(`/v1/sessions/${encodeURIComponent(sessionId)}/revoke`, {
      method: 'POST',
      body: JSON.stringify({ reason }),
    });
  }

  listKeys() {
    return this.request<{ keys: Record<string, unknown>[] }>('/v1/keys');
  }

  createKey(name: string, role: 'admin' | 'agent') {
    return this.request<{ key: Record<string, unknown> }>('/v1/keys', {
      method: 'POST',
      body: JSON.stringify({ name, role }),
    });
  }

  revokeKey(keyId: string) {
    return this.request<{ revoked?: boolean }>(`/v1/keys/${encodeURIComponent(keyId)}`, {
      method: 'DELETE',
    });
  }

  getLocalAiModels() {
    return this.request<{ base_url: string; online: boolean; models: string[]; error?: string }>('/v1/local-ai/models');
  }

  getLocalAiConfig() {
    return this.request<{ config: { base_url: string; model?: string; temperature?: number } }>('/v1/local-ai/config');
  }

  updateLocalAiConfig(payload: { base_url: string; model?: string | null; temperature?: number }) {
    return this.request<{ config: Record<string, unknown> }>('/v1/local-ai/config', {
      method: 'PUT',
      body: JSON.stringify(payload),
    });
  }

  localAiChat(payload: { session_id: string; prompt: string; model?: string }) {
    return this.request<{
      assistant_reply: string;
      taint_status: string;
      security_decisions: Record<string, unknown>[];
      blocked_explanations: Record<string, unknown>[];
    }>('/v1/local-ai/chat', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }
}
