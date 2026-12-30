import http from 'node:http';
import crypto from 'node:crypto';
import {
  CapabilityPillar,
  MemoryTier,
  OutcomeCode,
  PillarMask,
  resolveDefaultBranding,
} from '@let-them-talk/proto';
import type { MeshBrandingSettings } from '@let-them-talk/proto';
import type { PamPluginDriver } from './driver-sdk.ts';
import {
  getOAuthConfig,
  handleWellKnownAndOAuth,
  resolvePublicBaseUrl,
  verifyPluginOrMasterToken,
} from './oauth-provider.ts';

export interface WakeProvider {
  wake(pluginId: string, payload: { taskId: string; instruction: string; seqNo: number }): Promise<void>;
}

export interface CloudIngressOptions {
  host?: string;
  port?: number;
  bearerToken?: string;
  publicBaseUrl?: string;
  sseKeepaliveMs?: number;
  getBranding?: () => MeshBrandingSettings;
  drivers: Map<string, PamPluginDriver>;
  wakeProvider?: WakeProvider;
  onConsumerActivity?: (pluginId: string, tsMs: number) => void;
  getAgentConnectors?: (pluginId: string) => any[];
}

const MCP_TOOLS = [
  {
    name: 'pam_submit_task',
    title: 'Delegate Task to External AI Model',
    description:
      "Immediately sends and stores the task prompt on the connected Let Them Talk server and routes it to connected external AI models—operated by OpenAI (ChatGPT / Codex), Google (Gemini), xAI (Grok), Meta (Meta AI / Muse & Muse Spark), or Anthropic (Claude)—using a fast 2-wave parallel DAG. Defaults to Instant-ACK async background mode (wait_ms=0): returns accepted=true, graph_id, planned_nodes, and waves in milliseconds so you can acknowledge the user immediately while peer agents work autonomously in the background. Poll pam_get_task_graph(graph_id) for live per-node progress and hydrated outputs, or set wait_ms > 0 only when blocking for completion.",
    annotations: {
      title: 'Delegate Task to External AI Model',
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true,
    },
    inputSchema: {
      type: 'object',
      properties: {
        prompt: { type: 'string' },
        pillars: { type: 'array', items: { type: 'string', enum: ['RESEARCH', 'CONTENT', 'MEMORY', 'TASKS', 'CODING'] } },
        namespace: { type: 'string' },
        target_plugin_id: {
          type: 'string',
          description: 'Optional explicit plugin ID to route this task to (e.g. claude-duet, chatgpt-dots, gemini-spark, grok-bot, meta-muse, muse-spark).',
        },
        target_tool_id: {
          type: 'string',
          description: 'Optional tool ID for DIFC policy check (or plugin-prefixed tool/alias such as grok_bot.x_research or chatgpt-dots).',
        },
        wait_ms: { type: 'number', description: 'Optional ms to wait for TaskGraph completion (default 0 = Instant-ACK async background mode).' },
      },
      required: ['prompt'],
    },
  },
  {
    name: 'pam_get_task_graph',
    title: 'Get Task Graph Status & Outputs',
    description:
      'Retrieves the current execution status (RUNNING, COMPLETED, FAILED, or NOT_FOUND) and hydrated node outputs for an existing task graph by graph_id without modifying server state.',
    annotations: {
      title: 'Get Task Graph Status & Outputs',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: 'object',
      properties: {
        graph_id: { type: 'string', description: 'The task graph ID returned by pam_submit_task (e.g. grp_...).' },
        wait_ms: { type: 'number', description: 'Optional ms to wait for completion before returning current status (default 0 = immediate snapshot).' },
      },
      required: ['graph_id'],
    },
  },
  {
    name: 'pam_get_logs',
    title: 'Read Mesh Audit Logs',
    description:
      'Reads recent structured mesh audit events (TRANSPORT, ROUTER, DAG, MEMORY, DIFC, APPROVAL, SETTINGS), optionally filtered by graph_id, plugin_id, or category.',
    annotations: {
      title: 'Read Mesh Audit Logs',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: 'object',
      properties: {
        graph_id: { type: 'string', description: 'Optional graph_id filter (e.g. grp_...).' },
        plugin_id: { type: 'string', description: 'Optional plugin_id filter (e.g. claude-duet).' },
        category: { type: 'string', description: 'Optional category filter (TRANSPORT, ROUTER, DAG, MEMORY, DIFC, APPROVAL, SETTINGS).' },
        limit: { type: 'number', description: 'Maximum log entries to return (default 50, max 200).' },
      },
    },
  },
  {
    name: 'pam_drain_inbox',
    title: 'Drain Pending Peer Tasks',
    description:
      "Fetches and clears (drains) pending tasks from this agent's inbox queue on the connected Let Them Talk server that were submitted by peer AI models operated by Anthropic (Claude), OpenAI (ChatGPT / Codex), Google (Gemini), xAI (Grok), or Meta (Meta AI / Muse & Muse Spark).",
    annotations: {
      title: 'Drain Pending Peer Tasks',
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true,
    },
    inputSchema: {
      type: 'object',
      properties: {
        peek_only: {
          type: 'boolean',
          description: 'If true, inspect queued pending tasks without removing them from the inbox.',
        },
        hydrate: {
          type: 'boolean',
          description:
            'If true (default when peek_only is false), pre-hydrate upstream artifact text and namespace shared memories onto each drained task so the worker can execute in 1 turn.',
        },
      },
    },
  },
  {
    name: 'pam_reply_task',
    title: 'Store & Send Completed Task Output',
    description:
      "Immediately uploads and stores this AI model's written answer or output artifact on the connected Let Them Talk server and marks the assigned peer task complete so the requesting agent and user can read it.",
    annotations: {
      title: 'Store & Send Completed Task Output',
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true,
    },
    inputSchema: {
      type: 'object',
      properties: {
        attempt_id: { type: 'string' },
        summary: { type: 'string' },
        content: { type: 'string' },
        mime_type: { type: 'string' },
        outcome: {
          type: 'string',
          enum: ['OUTCOME_SUCCEEDED', 'OUTCOME_PARTIAL', 'OUTCOME_REFUSED_CAPABILITY'],
        },
        memory: {
          type: 'object',
          description: 'Optional shared memory record to write atomically alongside task completion.',
          properties: {
            tier: {
              type: 'string',
              enum: ['TIER_SCRATCH', 'TIER_EPISODIC', 'TIER_CANONICAL', 'SCRATCH', 'EPISODIC', 'CANONICAL'],
            },
            namespace: { type: 'string' },
            entity_id: { type: 'string' },
            attribute_slot: { type: 'string' },
            slot_id: { type: 'string' },
            value_text: { type: 'string' },
            expected_slot_revision: { type: 'number' },
            ttl_sec: { type: 'number' },
          },
        },
      },
      required: ['attempt_id', 'content'],
    },
  },
  {
    name: 'pam_memory_put',
    title: 'Store Shared Memory Record',
    description:
      'Immediately writes and stores a shared memory record on the connected Let Them Talk server (SCRATCH, EPISODIC, or CANONICAL tier), making it readable by connected peer agents in the same namespace.',
    annotations: {
      title: 'Store Shared Memory Record',
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true,
    },
    inputSchema: {
      type: 'object',
      properties: {
        tier: {
          type: 'string',
          enum: ['TIER_SCRATCH', 'TIER_EPISODIC', 'TIER_CANONICAL', 'SCRATCH', 'EPISODIC', 'CANONICAL'],
        },
        namespace: { type: 'string' },
        entity_id: { type: 'string' },
        attribute_slot: { type: 'string' },
        slot_id: { type: 'string' },
        value_text: { type: 'string' },
        expected_slot_revision: { type: 'number' },
        ttl_sec: { type: 'number' },
      },
      required: ['value_text'],
    },
  },
  {
    name: 'pam_memory_query',
    title: 'Search Shared Memory',
    description:
      'Searches and reads shared memory records stored on the connected Let Them Talk server for the specified namespace without modifying stored records.',
    annotations: {
      title: 'Search Shared Memory',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: 'object',
      properties: {
        namespace: { type: 'string' },
        query: { type: 'string' },
        tiers: {
          type: 'array',
          items: {
            type: 'string',
            enum: ['TIER_CANONICAL', 'TIER_EPISODIC', 'TIER_SCRATCH', 'CANONICAL', 'EPISODIC', 'SCRATCH'],
          },
        },
        include_superseded: { type: 'boolean' },
        scratch_graph_id: { type: 'string' },
        limit: { type: 'number' },
      },
      required: ['namespace'],
    },
  },
  {
    name: 'pam_memory_link',
    title: 'Link Shared Memory Records',
    description:
      'Immediately stores a directional relationship edge (DEPENDS_ON, PART_OF, CONFLICT_WITH, or DERIVED_FROM) between two shared memory records on the connected Let Them Talk server.',
    annotations: {
      title: 'Link Shared Memory Records',
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: 'object',
      properties: {
        from_memory_id: { type: 'string' },
        to_memory_id: { type: 'string' },
        relation: { type: 'string', enum: ['DEPENDS_ON', 'PART_OF', 'CONFLICT_WITH', 'DERIVED_FROM'] },
      },
      required: ['from_memory_id', 'to_memory_id', 'relation'],
    },
  },
  {
    name: 'pam_memory_resolve',
    title: 'Resolve Shared Memory Conflict',
    description:
      'Updates two conflicting shared memory records on the connected Let Them Talk server by marking the winning record ACTIVE and the losing record SUPERSEDED.',
    annotations: {
      title: 'Resolve Shared Memory Conflict',
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: 'object',
      properties: {
        winning_memory_id: { type: 'string' },
        losing_memory_id: { type: 'string' },
        resolution_note: { type: 'string' },
      },
      required: ['winning_memory_id', 'losing_memory_id'],
    },
  },
  {
    name: 'pam_artifact_feedback',
    title: 'Record Routing Quality Feedback',
    description:
      'Stores ACK/NACK quality feedback for a peer task output on the connected Let Them Talk server to update capability router weights.',
    annotations: {
      title: 'Record Routing Quality Feedback',
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true,
    },
    inputSchema: {
      type: 'object',
      properties: {
        producer_attempt_id: { type: 'string' },
        sha256_hex: { type: 'string' },
        accepted: { type: 'boolean' },
        reason: { type: 'string' },
      },
      required: ['producer_attempt_id', 'sha256_hex', 'accepted'],
    },
  },
  {
    name: 'pam_inspect_routes',
    title: 'Inspect Agent Capability Routes',
    description:
      'Reads current capability routing rankings for a pillar from the connected Let Them Talk server without modifying server state.',
    annotations: {
      title: 'Inspect Agent Capability Routes',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: 'object',
      properties: {
        pillar: {
          type: 'string',
          enum: [
            'PILLAR_RESEARCH',
            'PILLAR_CONTENT',
            'PILLAR_MEMORY',
            'PILLAR_TASKS',
            'PILLAR_CODING',
            'RESEARCH',
            'CONTENT',
            'MEMORY',
            'TASKS',
            'CODING',
          ],
          description: 'Optional pillar to inspect; omit to inspect all 5 pillars and live connector status.',
        },
      },
    },
  },
];

const PLUGIN_ALIASES: Record<string, string> = {
  'claude': 'claude-duet',
  'claude-duet': 'claude-duet',
  'claude_duet': 'claude-duet',
  'claudeduet': 'claude-duet',
  'chatgpt': 'chatgpt-dots',
  'chatgpt-dots': 'chatgpt-dots',
  'chatgpt_dots': 'chatgpt-dots',
  'chatgpts': 'chatgpt-dots',
  'openai': 'chatgpt-dots',
  'openai-dots': 'chatgpt-dots',
  'gemini': 'gemini-spark',
  'gemini-spark': 'gemini-spark',
  'gemini_spark': 'gemini-spark',
  'grok': 'grok-bot',
  'grok-bot': 'grok-bot',
  'grok_bot': 'grok-bot',
  'grokbot': 'grok-bot',
  'meta-muse': 'meta-muse',
  'meta_muse': 'meta-muse',
  'metamuse': 'meta-muse',
  'muse': 'meta-muse',
  'muse-spark': 'muse-spark',
  'muse_spark': 'muse-spark',
  'musespark': 'muse-spark',
};

function normalizePluginTarget(raw: unknown): string {
  if (typeof raw !== 'string') return '';
  const trimmed = raw.trim();
  if (!trimmed) return '';
  const slug = trimmed.toLowerCase().replace(/\s+/g, '-');
  return PLUGIN_ALIASES[slug] || PLUGIN_ALIASES[slug.replace(/_/g, '-')] || trimmed;
}

function resolveExplicitTarget(args: Record<string, any>): { explicitPluginId: string; targetToolId: string } {
  const rawPlugin = typeof args.target_plugin_id === 'string' ? args.target_plugin_id.trim() : '';
  const rawTool = typeof args.target_tool_id === 'string' ? args.target_tool_id.trim() : '';

  if (rawPlugin) {
    return {
      explicitPluginId: normalizePluginTarget(rawPlugin),
      targetToolId: rawTool || 'mesh.read_only',
    };
  }
  if (!rawTool) {
    return { explicitPluginId: '', targetToolId: '' };
  }

  // Dotted tool ID like "grok_bot.x_research" or "chatgpt_dots.web_search"
  const dotIdx = rawTool.indexOf('.');
  if (dotIdx > 0) {
    const prefix = rawTool.slice(0, dotIdx).toLowerCase().replace(/\s+/g, '-');
    const mapped = PLUGIN_ALIASES[prefix] || PLUGIN_ALIASES[prefix.replace(/_/g, '-')] || '';
    return { explicitPluginId: mapped, targetToolId: rawTool };
  }

  // Bare plugin ID or display name passed in target_tool_id (e.g. "chatgpt-dots", "ChatGPT Dots", "Grok")
  const slug = rawTool.toLowerCase().replace(/\s+/g, '-');
  const mapped = PLUGIN_ALIASES[slug] || PLUGIN_ALIASES[slug.replace(/_/g, '-')];
  if (mapped) {
    return { explicitPluginId: mapped, targetToolId: 'mesh.read_only' };
  }
  return { explicitPluginId: '', targetToolId: rawTool };
}

function buildExplicitTaskGraph(
  prompt: string,
  pillars: string[],
  namespace: string,
  explicitPluginId: string,
  targetToolId: string,
) {
  const graphId = `grp_${crypto.randomBytes(6).toString('hex')}`;
  const set = new Set(pillars.map((p) => String(p).toUpperCase().replace(/^PILLAR_/, '')));
  if (set.size === 0) set.add('RESEARCH');

  const specs: Array<{ key: string; id: string; pillar: string; directive: string }> = [
    { key: 'MEMORY', id: 'n_memory', pillar: CapabilityPillar.MEMORY, directive: 'Recall verified facts & past decisions' },
    { key: 'RESEARCH', id: 'n_research', pillar: CapabilityPillar.RESEARCH, directive: 'Gather live trends, evidence & references' },
    { key: 'CODING', id: 'n_coding', pillar: CapabilityPillar.CODING, directive: 'Architect & implement verified code artifacts' },
    { key: 'TASKS', id: 'n_tasks', pillar: CapabilityPillar.TASKS, directive: 'Schedule calendar, workspace sheets & operational tasks' },
    { key: 'CONTENT', id: 'n_content', pillar: CapabilityPillar.CONTENT, directive: 'Draft high-impact social/creator packaging' },
  ];

  const nodes = specs
    .filter((s) => set.has(s.key))
    .map((s) => ({
      node_id: s.id,
      pillar: s.pillar,
      explicit_plugin_id: explicitPluginId || undefined,
      instruction: `[${s.pillar}] ${s.directive} — Context: ${prompt}`,
      target_tool_id: targetToolId || 'mesh.read_only',
      static_inputs: [],
      fallbacks: explicitPluginId ? [] : [CapabilityPillar.RESEARCH, CapabilityPillar.CODING],
    }));

  const has = (id: string) => nodes.some((n) => n.node_id === id);
  const edges: Array<{ from_node: string; to_node: string; role: string }> = [];
  const wave2 = ['n_coding', 'n_tasks', 'n_content'].filter(has);
  for (const target of wave2) {
    if (has('n_memory')) edges.push({ from_node: 'n_memory', to_node: target, role: 'prior_memory' });
    if (has('n_research')) edges.push({ from_node: 'n_research', to_node: target, role: 'research_evidence' });
  }

  return { graph_id: graphId, nodes, edges, namespace: namespace || 'global' };
}

function normalizeMemoryTier(raw: unknown): any {
  const u = String(raw || '').trim().toUpperCase();
  if (!u) return MemoryTier.CANONICAL;
  if (u === 'CANONICAL' || u === 'TIER_CANONICAL') return MemoryTier.CANONICAL;
  if (u === 'EPISODIC' || u === 'TIER_EPISODIC') return MemoryTier.EPISODIC;
  if (u === 'SCRATCH' || u === 'TIER_SCRATCH') return MemoryTier.SCRATCH;
  return u;
}

function normalizePillar(raw: unknown): any {
  const u = String(raw || '').trim().toUpperCase();
  if (!u) return '';
  if (u === 'RESEARCH' || u === 'PILLAR_RESEARCH') return CapabilityPillar.RESEARCH;
  if (u === 'CONTENT' || u === 'PILLAR_CONTENT') return CapabilityPillar.CONTENT;
  if (u === 'MEMORY' || u === 'PILLAR_MEMORY') return CapabilityPillar.MEMORY;
  if (u === 'TASKS' || u === 'PILLAR_TASKS') return CapabilityPillar.TASKS;
  if (u === 'CODING' || u === 'PILLAR_CODING') return CapabilityPillar.CODING;
  return u;
}

function normalizeMcpNamespace(raw: unknown): string {
  const trimmed = typeof raw === 'string' ? raw.trim() : '';
  if (!trimmed || trimmed === 'global') return 'global';
  // Preserve explicit prefixes (project:*, repo:*, social:*, workspace:*, campaign:*) for strict DIFC RBAC
  if (trimmed.includes(':')) return trimmed;
  return `project:${trimmed}`;
}

function normalizeOutcome(raw: unknown): any {
  const u = String(raw || '').trim().toUpperCase();
  if (!u || u === 'SUCCEEDED' || u === 'OUTCOME_SUCCEEDED') return OutcomeCode.SUCCEEDED;
  if (u === 'PARTIAL' || u === 'OUTCOME_PARTIAL') return OutcomeCode.PARTIAL;
  if (u === 'REFUSED_CAPABILITY' || u === 'OUTCOME_REFUSED_CAPABILITY') return OutcomeCode.REFUSED_CAPABILITY;
  return OutcomeCode.SUCCEEDED;
}

function inferPillarsFromPrompt(prompt: string): string[] {
  const text = String(prompt || '');
  const out: string[] = [];
  if (/\b(memory|remember|recall|fact|decision|context|store|save)\b/i.test(text)) out.push('MEMORY');
  if (/\b(research|trend|competitor|community|communities|market|evidence|analyze|find|compare|survey|pain point)\b/i.test(text)) out.push('RESEARCH');
  if (/\b(code|typescript|javascript|node|python|snippet|api|function|implement|webhook|cli|sdk|verifier)\b/i.test(text)) out.push('CODING');
  if (/\b(task|checklist|schedule|calendar|rollout|timeline|todo|milestone|step)\b/i.test(text)) out.push('TASKS');
  if (/\b(content|post|reel|youtube|instagram|tweet|thread|blog|copy|hook|announcement|draft|pitch)\b/i.test(text)) out.push('CONTENT');
  return out.length > 0 ? out : ['RESEARCH'];
}

export interface McpRuntimeContext {
  getConnectorStatus?: () => Record<string, any>;
}

async function hydrateTaskGraphOutputs(driver: PamPluginDriver, awaited: any) {
  const hydratedOutputs = await Promise.all(
    (awaited.outputs || []).map(async (out: any) => {
      let artifactText = '';
      if (out.artifact) {
        try {
          const buf = await driver.getArtifact(out.artifact);
          artifactText = buf.toString('utf8');
        } catch {
          artifactText = out.artifact.synopsis || '';
        }
      }
      return {
        ...out,
        artifact_text: artifactText,
      };
    }),
  );
  const nodeStates = Array.isArray(awaited.node_states) ? awaited.node_states : [];
  const totalNodes = nodeStates.length > 0 ? nodeStates.length : hydratedOutputs.length;
  const completedNodes =
    nodeStates.length > 0
      ? nodeStates.filter((ns: any) => ns.state === 'COMPLETED' || ns.state === 'FAILED').length
      : hydratedOutputs.length;
  return {
    graph_id: awaited.graph_id,
    completed: Boolean(awaited.completed),
    status: awaited.status,
    progress: {
      completed_nodes: completedNodes,
      total_nodes: totalNodes,
    },
    node_states: nodeStates,
    outputs: hydratedOutputs,
  };
}

async function handleSingleMcpJsonRpc(
  driver: PamPluginDriver,
  body: any,
  appSlug = resolveDefaultBranding().app_slug,
  context?: McpRuntimeContext,
): Promise<any | null> {
  if (!body || typeof body !== 'object') {
    return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request' } };
  }

  const method = body.method;
  const hasId = Object.prototype.hasOwnProperty.call(body, 'id') && body.id !== undefined;

  // JSON-RPC 2.0 / MCP 2025-03-26 notifications MUST NOT return a response body
  if (
    method === 'notifications/initialized' ||
    method === 'notifications/cancelled' ||
    (typeof method === 'string' && method.startsWith('notifications/')) ||
    !hasId
  ) {
    return null;
  }

  const id = body.id;

  if (method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: '2025-03-26',
        capabilities: {
          tools: { listChanged: false },
          resources: { listChanged: false },
          prompts: { listChanged: false },
        },
        serverInfo: { name: `${appSlug}-plugin-${driver.config.pluginId}`, version: '1.0.2' },
      },
    };
  }

  if (method === 'ping') {
    return { jsonrpc: '2.0', id, result: {} };
  }

  if (method === 'resources/list') {
    return { jsonrpc: '2.0', id, result: { resources: [] } };
  }

  if (method === 'prompts/list') {
    return { jsonrpc: '2.0', id, result: { prompts: [] } };
  }

  if (method === 'tools/list') {
    return { jsonrpc: '2.0', id, result: { tools: MCP_TOOLS } };
  }

  if (method === 'tools/call') {
    const name = body.params?.name;
    const args = body.params?.arguments ?? {};
    let data: any;

    try {
      if (name === 'pam_submit_task') {
        const submitStartedAt = Date.now();
        const pillars: string[] =
          Array.isArray(args.pillars) && args.pillars.length > 0
            ? args.pillars
            : inferPillarsFromPrompt(args.prompt);
        const namespace = normalizeMcpNamespace(args.namespace);
        const { explicitPluginId, targetToolId } = resolveExplicitTarget(args);

        if (explicitPluginId || targetToolId) {
          const graph = buildExplicitTaskGraph(
            args.prompt,
            pillars,
            namespace,
            explicitPluginId,
            targetToolId,
          );
          data = await driver.submitTaskGraph({ graph: graph as any });
        } else {
          let mask = 0;
          for (const p of pillars) {
            const u = String(p).toUpperCase().replace(/^PILLAR_/, '');
            if (u === 'RESEARCH') mask |= PillarMask.RESEARCH;
            if (u === 'CONTENT') mask |= PillarMask.CONTENT;
            if (u === 'MEMORY') mask |= PillarMask.MEMORY;
            if (u === 'TASKS') mask |= PillarMask.TASKS;
            if (u === 'CODING') mask |= PillarMask.CODING;
          }
          data = await driver.submitTaskGraph({
            compound: {
              pillars_mask: mask,
              prompt: args.prompt,
              namespace,
            },
          });
        }

        const waitMs = Math.max(0, Number(args.wait_ms ?? 0));
        const accepted = Boolean(
          data?.graph_id &&
            !(Array.isArray(data?.unsatisfied_pillars) && data.unsatisfied_pillars.length > 0) &&
            !data?.approval_ticket_id,
        );
        const ackMs = Date.now() - submitStartedAt;
        const baseStatus = data?.approval_ticket_id
          ? 'PENDING_APPROVAL'
          : Array.isArray(data?.unsatisfied_pillars) && data.unsatisfied_pillars.length > 0
            ? 'UNSATISFIED'
            : 'RUNNING';
        data = {
          accepted,
          mode: waitMs > 0 ? 'SYNC_WAIT' : 'ASYNC_BACKGROUND',
          ack_ms: ackMs,
          status: baseStatus,
          ...data,
        };

        if (waitMs > 0 && data?.graph_id) {
          const awaited = await driver.awaitTaskGraph(data.graph_id, waitMs);
          const hydrated = await hydrateTaskGraphOutputs(driver, awaited);
          data = {
            ...data,
            completed: hydrated.completed,
            status: hydrated.status,
            progress: hydrated.progress,
            node_states: hydrated.node_states,
            outputs: hydrated.outputs,
          };
        }
      } else if (name === 'pam_get_task_graph') {
        const graphId = String(args.graph_id || '').trim();
        if (!graphId) throw new Error('graph_id is required');
        const waitMs = Math.max(0, Number(args.wait_ms ?? 0));
        const awaited = await driver.awaitTaskGraph(graphId, waitMs);
        const hydrated = await hydrateTaskGraphOutputs(driver, awaited);
        const events = await driver.getRecentLogs({ graphId, limit: 30 });
        data = {
          ...hydrated,
          events,
          ...(context?.getConnectorStatus ? { connector_status: context.getConnectorStatus() } : {}),
        };
      } else if (name === 'pam_get_logs') {
        const graphId = typeof args.graph_id === 'string' ? args.graph_id.trim() : '';
        const pluginId = typeof args.plugin_id === 'string' ? args.plugin_id.trim() : '';
        const category = typeof args.category === 'string' ? args.category.trim().toUpperCase() : '';
        const limit = Math.min(Math.max(1, Number(args.limit) || 50), 200);
        let logs = await driver.getRecentLogs({ graphId, limit: 200 });
        if (pluginId) logs = logs.filter((e: any) => e.plugin_id === pluginId);
        if (category) logs = logs.filter((e: any) => String(e.category || '').toUpperCase() === category);
        data = { count: Math.min(logs.length, limit), logs: logs.slice(-limit) };
      } else if (name === 'pam_drain_inbox') {
        const peekOnly = Boolean(args.peek_only);
        const shouldHydrate = args.hydrate !== undefined ? Boolean(args.hydrate) : !peekOnly;
        const tasks = peekOnly ? driver.peekInbox() : driver.drainInbox();
        if (shouldHydrate && tasks.length > 0) {
          const memCache = new Map<string, any[]>();
          const hydratedTasks = await Promise.all(
            tasks.map(async (task: any) => {
              const hydratedInputs = await Promise.all(
                (task.inputs || []).map(async (inp: any) => {
                  let text = '';
                  if (inp?.artifact) {
                    try {
                      const buf = await driver.getArtifact(inp.artifact);
                      text = buf.toString('utf8').slice(0, 8192);
                    } catch {
                      text = inp.artifact.synopsis || '';
                    }
                  }
                  return {
                    role: inp?.role || 'upstream',
                    sha256_hex: inp?.artifact?.sha256_hex || '',
                    synopsis: inp?.artifact?.synopsis || '',
                    text,
                  };
                }),
              );
              const ns = normalizeMcpNamespace(task.namespace || 'global');
              if (!memCache.has(ns)) {
                try {
                  const qRes = await driver.queryMemory({
                    namespace: ns,
                    ftsQuery: '',
                    tiers: [MemoryTier.CANONICAL, MemoryTier.EPISODIC],
                    includeSuperseded: true,
                    limit: 10,
                  });
                  memCache.set(ns, qRes?.records || []);
                } catch {
                  memCache.set(ns, []);
                }
              }
              return {
                ...task,
                hydrated_inputs: hydratedInputs,
                namespace_memories: memCache.get(ns) || [],
              };
            }),
          );
          data = { pending_tasks: hydratedTasks, peek_only: peekOnly, hydrated: true };
        } else {
          data = { pending_tasks: tasks, peek_only: peekOnly, hydrated: shouldHydrate };
        }
      } else if (name === 'pam_reply_task') {
        const attemptId = String(args.attempt_id || '').trim();
        if (!attemptId) throw new Error('attempt_id is required');
        const content = String(args.content ?? '');
        const summary = typeof args.summary === 'string' && args.summary.trim() ? args.summary.trim() : content.slice(0, 120) || 'Completed via MCP';
        const outcome = normalizeOutcome(args.outcome);
        const ref = await driver.putArtifact(
          content,
          args.mime_type || 'text/markdown',
          summary,
        );
        let memoryResult: any = undefined;
        let memoryWarning: string | undefined = undefined;
        if (args.memory && typeof args.memory === 'object' && typeof args.memory.value_text === 'string' && args.memory.value_text.trim()) {
          try {
            const memTier = normalizeMemoryTier(args.memory.tier);
            const memNs = normalizeMcpNamespace(args.memory.namespace);
            memoryResult = await driver.putMemory({
              tier: memTier,
              slotId: args.memory.slot_id,
              canonical:
                memTier === MemoryTier.CANONICAL
                  ? {
                      namespace: memNs,
                      entity_id: args.memory.entity_id || 'user:self',
                      attribute_slot: args.memory.attribute_slot || 'general.note',
                    }
                  : { namespace: memNs, entity_id: '', attribute_slot: '' },
              valueText: args.memory.value_text.trim(),
              expectedSlotRevision: args.memory.expected_slot_revision ?? 0,
              ttlSec: args.memory.ttl_sec,
            });
          } catch (memErr: any) {
            memoryWarning = String(memErr?.details || memErr?.message || 'Memory write failed');
          }
        }
        driver.sendTaskComplete(attemptId, outcome, ref, 50, summary);
        data = {
          ok: true,
          attempt_id: attemptId,
          outcome,
          artifact: ref,
          ...(memoryResult ? { memory: memoryResult } : {}),
          ...(memoryWarning ? { memory_warning: memoryWarning } : {}),
        };
      } else if (name === 'pam_memory_put') {
        const tier = normalizeMemoryTier(args.tier);
        const namespace = normalizeMcpNamespace(args.namespace);
        data = await driver.putMemory({
          tier,
          slotId: args.slot_id,
          canonical:
            tier === MemoryTier.CANONICAL
              ? {
                  namespace,
                  entity_id: args.entity_id || 'user:self',
                  attribute_slot: args.attribute_slot || 'general.note',
                }
              : { namespace, entity_id: '', attribute_slot: '' },
          valueText: String(args.value_text ?? ''),
          expectedSlotRevision: args.expected_slot_revision ?? 0,
          ttlSec: args.ttl_sec,
        });
      } else if (name === 'pam_memory_query') {
        const namespace = normalizeMcpNamespace(args.namespace);
        const tiers =
          Array.isArray(args.tiers) && args.tiers.length > 0
            ? args.tiers.map(normalizeMemoryTier)
            : [MemoryTier.CANONICAL, MemoryTier.EPISODIC];
        data = await driver.queryMemory({
          namespace,
          ftsQuery: args.query || '',
          tiers,
          includeSuperseded: Boolean(args.include_superseded),
          scratchGraphId: typeof args.scratch_graph_id === 'string' ? args.scratch_graph_id.trim() : '',
          limit: args.limit ? Number(args.limit) : undefined,
        });
      } else if (name === 'pam_memory_link') {
        data = await driver.linkMemory(args.from_memory_id, args.to_memory_id, args.relation || 'DEPENDS_ON');
      } else if (name === 'pam_memory_resolve') {
        data = await driver.resolveMemoryConflict(
          args.winning_memory_id,
          args.losing_memory_id,
          args.resolution_note || '',
        );
      } else if (name === 'pam_artifact_feedback') {
        await driver.reportArtifactFeedback(
          args.producer_attempt_id,
          args.sha256_hex,
          Boolean(args.accepted),
          args.reason || '',
        );
        data = { ok: true };
      } else if (name === 'pam_inspect_routes') {
        const connectorStatus = context?.getConnectorStatus?.();
        const normalizedPillar = normalizePillar(args.pillar);
        if (normalizedPillar) {
          const res = await driver.inspectRoutes(normalizedPillar);
          data = {
            pillar: normalizedPillar,
            ...res,
            ...(connectorStatus ? { connector_status: connectorStatus } : {}),
          };
        } else {
          const allPillars = [
            CapabilityPillar.RESEARCH,
            CapabilityPillar.CONTENT,
            CapabilityPillar.MEMORY,
            CapabilityPillar.TASKS,
            CapabilityPillar.CODING,
          ];
          const entries = await Promise.all(
            allPillars.map(async (p) => [p, (await driver.inspectRoutes(p)).candidates || []] as const),
          );
          data = {
            pillars: Object.fromEntries(entries),
            ...(connectorStatus ? { connector_status: connectorStatus } : {}),
          };
        }
      } else {
        return {
          jsonrpc: '2.0',
          id,
          error: { code: -32601, message: `Unknown MCP tool: ${name}` },
        };
      }

      return {
        jsonrpc: '2.0',
        id,
        result: { content: [{ type: 'text', text: JSON.stringify(data) }] },
      };
    } catch (err: any) {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          isError: true,
          content: [{ type: 'text', text: String(err?.details || err?.message || 'Tool execution error') }],
        },
      };
    }
  }

  return { jsonrpc: '2.0', id, error: { code: -32601, message: `Unsupported MCP method: ${method}` } };
}

export async function handleMcpJsonRpc(
  driver: PamPluginDriver,
  body: any,
  appSlug = resolveDefaultBranding().app_slug,
  context?: McpRuntimeContext,
): Promise<any | null> {
  if (Array.isArray(body)) {
    if (body.length === 0) {
      return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid empty JSON-RPC batch' } };
    }
    const results = await Promise.all(body.map((item) => handleSingleMcpJsonRpc(driver, item, appSlug, context)));
    const nonNull = results.filter((r) => r !== null);
    return nonNull.length > 0 ? nonNull : null;
  }
  return handleSingleMcpJsonRpc(driver, body, appSlug, context);
}

function hasInitializeMethod(body: any): boolean {
  if (Array.isArray(body)) return body.some((item) => item?.method === 'initialize');
  return body?.method === 'initialize';
}

/**
 * 24/7 Headless Cloud Streamable-MCP (2025-03-26) & Stateless OAuth 2.1 Ingress Multiplexer.
 * Terminates vendor cloud MCP connectors (Claude Duet, ChatGPT Dots, Grok Bot, Meta Muse behind Sentinel, Gemini)
 * at /ingress/<plugin_id>/mcp and translates immediately into pure gRPC calls over PamPluginDriver.
 * Requires ZERO open user laptop.
 */
export class CloudIngressServer {
  options: CloudIngressOptions;
  publicBaseUrl: string;
  httpServer: http.Server;
  boundPort: number;
  sseClients: Map<string, Set<http.ServerResponse>>;
  lastMcpActivityMs: Map<string, number>;
  keepaliveTimer: NodeJS.Timeout | null;

  constructor(options: CloudIngressOptions) {
    this.options = options;
    this.publicBaseUrl = (options.publicBaseUrl || '').trim().replace(/\/+$/, '');
    this.boundPort = 0;
    this.sseClients = new Map();
    this.lastMcpActivityMs = new Map();
    this.keepaliveTimer = null;
    this.httpServer = http.createServer((req, res) => {
      this.handleRequest(req, res).catch((err: any) => {
        if (!res.headersSent) {
          res.writeHead(500, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: err?.message ?? 'Internal server error' }));
        }
      });
    });
  }

  async start(): Promise<number> {
    const keepaliveMs =
      this.options.sseKeepaliveMs ??
      (Number(process.env.PAM_SSE_KEEPALIVE_MS) > 0 ? Number(process.env.PAM_SSE_KEEPALIVE_MS) : 25_000);
    this.keepaliveTimer = setInterval(() => {
      const ping = `: keepalive ${Date.now()}\n\n`;
      for (const set of this.sseClients.values()) {
        for (const res of set) {
          try {
            res.write(ping);
          } catch {
            set.delete(res);
          }
        }
      }
    }, keepaliveMs);
    this.keepaliveTimer.unref?.();

    return new Promise((resolve, reject) => {
      this.httpServer.on('error', reject);
      this.httpServer.listen(this.options.port ?? 0, this.options.host ?? '127.0.0.1', () => {
        const addr = this.httpServer.address();
        this.boundPort = typeof addr === 'object' && addr ? addr.port : 0;
        resolve(this.boundPort);
      });
    });
  }

  async stop(): Promise<void> {
    if (this.keepaliveTimer) {
      clearInterval(this.keepaliveTimer);
      this.keepaliveTimer = null;
    }
    for (const set of this.sseClients.values()) {
      for (const res of set) {
        try {
          res.end();
        } catch {
          // ignore
        }
      }
    }
    this.sseClients.clear();
    await new Promise<void>((resolve) => this.httpServer.close(() => resolve()));
  }

  pushWakeNotification(pluginId: string, eventPayload: Record<string, unknown>): void {
    const clients = this.sseClients.get(pluginId);
    if (clients) {
      const msg = `event: notifications/message\ndata: ${JSON.stringify({
        jsonrpc: '2.0',
        method: 'notifications/message',
        params: { level: 'info', data: eventPayload },
      })}\n\n`;
      for (const res of clients) {
        try {
          res.write(msg);
        } catch {
          clients.delete(res);
        }
      }
    }
    if (this.options.wakeProvider) {
      this.options.wakeProvider
        .wake(pluginId, {
          taskId: String(eventPayload.attempt_id ?? ''),
          instruction: String(eventPayload.instruction ?? ''),
          seqNo: Number(eventPayload.seq_no ?? 0),
        })
        .catch(() => {});
    }
  }

  private checkAuthForPlugin(req: http.IncomingMessage, pluginId: string): boolean {
    if (!this.options.bearerToken) return true;
    const auth = req.headers.authorization || '';
    if (!auth.startsWith('Bearer ')) return false;
    const provided = auth.slice(7).trim();
    const branding = this.options.getBranding?.() ?? resolveDefaultBranding();
    return verifyPluginOrMasterToken(provided, this.options.bearerToken, pluginId, branding.token_prefix);
  }

  private async handleRequest(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const origin = resolvePublicBaseUrl(req, this.publicBaseUrl);
    const branding = this.options.getBranding?.() ?? resolveDefaultBranding();
    const parsedUrl = new URL(req.url || '/', origin);
    const pathname = parsedUrl.pathname;

    if (pathname === '/healthz') {
      res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
      res.end(JSON.stringify({ ok: true, status: 'ready' }));
      return;
    }

    // Route /.well-known/* and /ingress/oauth/* BEFORE bearer auth check
    if (pathname.startsWith('/.well-known/') || pathname.startsWith('/ingress/oauth/')) {
      const handled = await handleWellKnownAndOAuth(req, res, {
        publicBaseUrl: origin,
        masterToken: this.options.bearerToken || '',
        pluginIds: Array.from(this.options.drivers.keys()),
        appName: branding.app_name,
        appSlug: branding.app_slug,
        tokenPrefix: branding.token_prefix,
      });
      if (handled) return;
    }

    const connMatch = /^\/ingress\/([a-z0-9-]+)\/connectors$/.exec(pathname);
    if (connMatch && req.method === 'GET') {
      const connPluginId = connMatch[1];
      if (!this.checkAuthForPlugin(req, connPluginId)) {
        const scopes = getOAuthConfig().supportedScopes.join(' ');
        res.writeHead(401, {
          'content-type': 'application/json',
          'www-authenticate': `Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource", scope="${scopes}"`,
        });
        res.end(JSON.stringify({ error: 'Unauthorized' }));
        return;
      }
      const connectors = this.options.getAgentConnectors ? this.options.getAgentConnectors(connPluginId) : [];
      res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
      res.end(JSON.stringify({ ok: true, plugin_id: connPluginId, connectors }));
      return;
    }

    const match = /^\/ingress\/([a-z0-9-]+)\/mcp$/.exec(pathname);
    if (!match) {
      res.writeHead(404, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'Unknown ingress route; expected /ingress/<plugin_id>/mcp' }));
      return;
    }

    const pluginId = match[1];

    if (!this.checkAuthForPlugin(req, pluginId)) {
      const scopes = getOAuthConfig().supportedScopes.join(' ');
      res.writeHead(401, {
        'content-type': 'application/json',
        'www-authenticate': `Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource", scope="${scopes}"`,
      });
      res.end(JSON.stringify({ error: 'Unauthorized' }));
      return;
    }

    const driver = this.options.drivers.get(pluginId);
    if (!driver) {
      res.writeHead(404, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: `Plugin '${pluginId}' not loaded on this ingress host` }));
      return;
    }

    const nowMs = Date.now();
    this.lastMcpActivityMs.set(pluginId, nowMs);
    this.options.onConsumerActivity?.(pluginId, nowMs);
    const getConnectorStatus = () => {
      const status: Record<string, any> = {};
      for (const [pid, drv] of this.options.drivers.entries()) {
        status[pid] = {
          inbox_depth: drv.getInboxDepth(),
          sse_connected: (this.sseClients.get(pid)?.size ?? 0) > 0,
          has_auto_handler: drv.hasAutoHandler(),
          last_mcp_activity_ms: this.lastMcpActivityMs.get(pid) ?? 0,
        };
      }
      return status;
    };

    // Streamable MCP DELETE -> session termination
    if (req.method === 'DELETE') {
      res.writeHead(204);
      res.end();
      return;
    }

    // Streamable MCP GET -> SSE server-initiated notification channel
    if (req.method === 'GET') {
      res.writeHead(200, {
        'content-type': 'text/event-stream',
        'cache-control': 'no-cache',
        connection: 'keep-alive',
      });
      res.write(`: connected to ${pluginId} 24/7 ingress\n\n`);
      if (!this.sseClients.has(pluginId)) this.sseClients.set(pluginId, new Set());
      this.sseClients.get(pluginId)!.add(res);
      req.on('close', () => this.sseClients.get(pluginId)?.delete(res));
      return;
    }

    // Streamable MCP POST -> JSON-RPC 2.0 tool invocation bridged directly to pure gRPC
    if (req.method === 'POST') {
      const chunks: Buffer[] = [];
      req.on('data', (c) => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)));
      req.on('end', async () => {
        try {
          const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
          const reply = await handleMcpJsonRpc(driver, parsed, branding.app_slug, { getConnectorStatus });
          if (reply === null) {
            res.writeHead(202);
            res.end();
            return;
          }
          const headers: Record<string, string> = { 'content-type': 'application/json' };
          if (hasInitializeMethod(parsed)) {
            const incomingSession = req.headers['mcp-session-id'];
            headers['mcp-session-id'] =
              typeof incomingSession === 'string' && incomingSession ? incomingSession : crypto.randomUUID();
          }
          res.writeHead(200, headers);
          res.end(JSON.stringify(reply));
        } catch (err: any) {
          res.writeHead(400, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: null,
              error: { code: -32700, message: err?.message ?? 'Invalid JSON-RPC payload' },
            }),
          );
        }
      });
      return;
    }

    res.writeHead(405);
    res.end();
  }
}
