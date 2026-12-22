import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import grpc from '@grpc/grpc-js';
import {
  IntegrityLevel,
  MemoryTier,
  OutcomeCode,
  WireLimits,
  loadPamProto,
} from '@let-them-talk/proto';
import type {
  ApprovalTicketView,
  ArtifactRef,
  AwaitTaskGraphResponse,
  CapabilityPillarName,
  CompoundPrompt,
  ContextSlice,
  IntegrityLevelName,
  MemoryRecord,
  MemoryTierName,
  OutcomeCodeName,
  PillarRegistration,
  TaskDispatch,
  TaskGraph,
} from '@let-them-talk/proto';

export interface PluginDriverConfig {
  pluginId: string;
  serverAddress: string; // 'unix:///tmp/...' OR 'host:50051'
  authToken?: string;
  supportsLocalCas?: boolean;
  supportsYield?: boolean;
  maxConcurrency?: number;
  sourceIntegrityCeiling?: IntegrityLevelName;
  pillars: PillarRegistration[];
  allowedNamespaces?: string[];
  tls?: boolean;
  tlsRootCerts?: Buffer;
}

export interface TaskHandlerContext {
  dispatch: TaskDispatch;
  progress: (stage: string, detail: string) => void;
  putArtifact: (data: Buffer | string, mimeType: string, synopsis: string) => Promise<ArtifactRef>;
  getArtifact: (ref: ArtifactRef, selector?: string) => Promise<Buffer>;
  yieldClarification: (opts: {
    question: string;
    targetNodeId?: string;
    targetPluginId?: string;
    targetPillar?: CapabilityPillarName;
    slotReleased?: boolean;
    continuationState?: Record<string, unknown>;
  }) => Promise<ContextSlice[]>;
  putMemory: (req: {
    tier: MemoryTierName;
    valueText: string;
    slotId?: string;
    canonical?: { namespace: string; entity_id: string; attribute_slot: string };
    expectedSlotRevision?: number;
    declaredIntegrity?: IntegrityLevelName;
    confMask?: number;
    causalDepth?: number;
    isBackgroundTrigger?: boolean;
    sourceUri?: string;
    ttlSec?: number;
  }) => Promise<any>;
  queryMemory: (req: {
    namespace: string;
    ftsQuery?: string;
    tiers?: MemoryTierName[];
    scratchGraphId?: string;
    minIntegrity?: IntegrityLevelName;
    includeSuperseded?: boolean;
    limit?: number;
  }) => Promise<any>;
  reportFeedback: (producerAttemptId: string, sha256Hex: string, accepted: boolean, reason: string) => Promise<void>;
}

export type TaskHandler = (ctx: TaskHandlerContext) => Promise<{
  outcome?: OutcomeCodeName;
  output?: ArtifactRef;
  detail?: string;
}>;

export class PamPluginDriver {
  config: PluginDriverConfig;
  instanceNonce: string;
  leaseEpoch: number;
  sessionId: string;
  localCasDir: string;
  lastAckedSeqNo: number;
  connected: boolean;

  controlClient: any;
  casClient: any;
  govClient: any;
  stream: grpc.ClientDuplexStream<any, any> | null;
  heartbeatTimer: NodeJS.Timeout | null;

  private taskHandler: TaskHandler | null;
  private resumeWaiters: Map<string, { resolve: (slices: ContextSlice[]) => void; reject: (err: Error) => void }>;
  private inboxQueue: TaskDispatch[];
  private errorListeners: Array<(err: any) => void>;
  private manuallyClosed: boolean;
  private fenced: boolean;
  private reconnectTimer: NodeJS.Timeout | null;
  private lastHeartbeatSec: number;

  constructor(config: PluginDriverConfig) {
    this.config = config;
    this.instanceNonce = crypto.randomUUID();
    this.leaseEpoch = 0;
    this.sessionId = '';
    this.localCasDir = '';
    this.lastAckedSeqNo = 0;
    this.connected = false;
    this.stream = null;
    this.heartbeatTimer = null;
    this.taskHandler = null;
    this.resumeWaiters = new Map();
    this.inboxQueue = [];
    this.errorListeners = [];
    this.manuallyClosed = false;
    this.fenced = false;
    this.reconnectTimer = null;
    this.lastHeartbeatSec = 25;

    const pam = loadPamProto();
    const creds =
      config.tlsRootCerts || config.tls
        ? grpc.credentials.createSsl(config.tlsRootCerts)
        : grpc.credentials.createInsecure();
    const chanOpts = {
      'grpc.max_receive_message_length': WireLimits.MAX_DATA_FRAME_BYTES,
      'grpc.max_send_message_length': WireLimits.MAX_DATA_FRAME_BYTES,
      'grpc.keepalive_time_ms': 45_000,
      'grpc.keepalive_timeout_ms': 10_000,
      'grpc.keepalive_permit_without_calls': 0,
    };

    this.controlClient = new pam.ControlPlaneService(config.serverAddress, creds, chanOpts);
    this.casClient = new pam.ArtifactCasService(config.serverAddress, creds, chanOpts);
    this.govClient = new pam.MemoryGovernanceService(config.serverAddress, creds, chanOpts);
  }

  onTask(handler: TaskHandler): void {
    this.taskHandler = handler;
  }

  onErrorFrame(listener: (err: any) => void): void {
    this.errorListeners.push(listener);
  }

  drainInbox(): TaskDispatch[] {
    const out = [...this.inboxQueue];
    this.inboxQueue = [];
    return out;
  }

  peekInbox(): TaskDispatch[] {
    return [...this.inboxQueue];
  }

  getInboxDepth(): number {
    return this.inboxQueue.length;
  }

  hasAutoHandler(): boolean {
    return Boolean(this.taskHandler);
  }

  async connect(): Promise<{ sessionId: string; leaseEpoch: number; localCasDir: string }> {
    this.manuallyClosed = false;
    this.fenced = false;
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    const hs: any = await new Promise((resolve, reject) => {
      this.controlClient.Handshake(
        {
          plugin_id: this.config.pluginId,
          instance_nonce: this.instanceNonce,
          protocol_version: WireLimits.PROTOCOL_VERSION,
          auth_token: this.config.authToken ?? (process.env.PAM_DEFAULT_DEV_SECRET || 'ltt-dev-secret'),
          last_acked_seq_no: this.lastAckedSeqNo,
          supports_local_cas: Boolean(this.config.supportsLocalCas),
          supports_yield: this.config.supportsYield ?? true,
          max_concurrency: this.config.maxConcurrency ?? 4,
          source_integrity_ceiling: this.config.sourceIntegrityCeiling ?? IntegrityLevel.AGENT_INFERRED,
          pillars: this.config.pillars,
          allowed_namespaces: this.config.allowedNamespaces ?? ['global', 'project:*'],
        },
        (err: any, resp: any) => (err ? reject(err) : resolve(resp)),
      );
    });

    this.sessionId = hs.session_id;
    this.leaseEpoch = Number(hs.lease_epoch);
    this.localCasDir = hs.local_cas_dir || '';
    this.lastHeartbeatSec = Number(hs.heartbeat_interval_sec || 25);
    this.openStream(this.lastHeartbeatSec);

    return {
      sessionId: this.sessionId,
      leaseEpoch: this.leaseEpoch,
      localCasDir: this.localCasDir,
    };
  }

  private openStream(heartbeatSec: number): void {
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    if (this.heartbeatTimer) clearInterval(this.heartbeatTimer);
    if (this.stream) {
      try {
        this.stream.end();
      } catch {
        // ignore
      }
    }

    const stream = this.controlClient.OpenControlStream();
    this.stream = stream;
    this.connected = true;

    // Immediate initial heartbeat registers the stream on ControlPlaneServer
    let tick = 1;
    stream.write({
      plugin_id: this.config.pluginId,
      lease_epoch: this.leaseEpoch,
      heartbeat: { tick, acked_seq_no: this.lastAckedSeqNo, active_slots: 0 },
    });

    this.heartbeatTimer = setInterval(() => {
      tick += 1;
      if (!this.connected) return;
      try {
        stream.write({
          plugin_id: this.config.pluginId,
          lease_epoch: this.leaseEpoch,
          heartbeat: { tick, acked_seq_no: this.lastAckedSeqNo, active_slots: 0 },
        });
      } catch {
        // ignore
      }
    }, Math.max(5, heartbeatSec) * 1000);
    this.heartbeatTimer.unref?.();

    stream.on('data', (frame: any) => {
      if (frame.error) {
        if (frame.error.code === 'STALE_LEASE_EPOCH') {
          this.fenced = true;
          this.connected = false;
        }
        for (const fn of this.errorListeners) fn(frame.error);
        if (frame.error.attempt_id && this.resumeWaiters.has(frame.error.attempt_id)) {
          const w = this.resumeWaiters.get(frame.error.attempt_id)!;
          this.resumeWaiters.delete(frame.error.attempt_id);
          w.reject(new Error(`${frame.error.code}: ${frame.error.message}`));
        }
        return;
      }

      if (frame.rotate) {
        // Graceful stream rotation before cloud proxy max_stream_duration
        this.openStream(heartbeatSec);
        return;
      }

      if (frame.resume) {
        this.ackSeq(frame.resume.seq_no);
        const w = this.resumeWaiters.get(frame.resume.attempt_id);
        if (w) {
          this.resumeWaiters.delete(frame.resume.attempt_id);
          w.resolve(frame.resume.resolved_inputs || []);
        }
        return;
      }

      if (frame.cancel?.attempt_id) {
        this.inboxQueue = this.inboxQueue.filter((item) => item.attempt_id !== frame.cancel.attempt_id);
        return;
      }

      if (frame.dispatch) {
        const dispatch: TaskDispatch = frame.dispatch;
        this.ackSeq(dispatch.seq_no);
        if (this.taskHandler) {
          this.executeInboundTask(dispatch).catch(() => {});
        } else {
          this.inboxQueue.push(dispatch);
        }
      }
    });

    const onStreamClosed = () => {
      if (this.stream !== stream) return;
      this.connected = false;
      if (!this.manuallyClosed && !this.fenced && !this.reconnectTimer) {
        this.reconnectTimer = setTimeout(() => {
          this.reconnectTimer = null;
          if (!this.manuallyClosed && !this.fenced && this.leaseEpoch > 0) {
            this.openStream(this.lastHeartbeatSec);
          }
        }, 1500);
        this.reconnectTimer.unref?.();
      }
    };
    stream.on('end', onStreamClosed);
    stream.on('error', onStreamClosed);
  }

  private ackSeq(seqNo: number): void {
    if (!seqNo || seqNo <= this.lastAckedSeqNo) return;
    this.lastAckedSeqNo = seqNo;
    try {
      this.stream?.write({
        plugin_id: this.config.pluginId,
        lease_epoch: this.leaseEpoch,
        ack: { acked_seq_no: seqNo, receive_credits: 8 },
      });
    } catch {
      // ignore
    }
  }

  private async executeInboundTask(dispatch: TaskDispatch): Promise<void> {
    const start = Date.now();
    const ctx: TaskHandlerContext = {
      dispatch,
      progress: (stage, detail) => {
        this.stream?.write({
          plugin_id: this.config.pluginId,
          lease_epoch: this.leaseEpoch,
          progress: { attempt_id: dispatch.attempt_id, stage, detail },
        });
      },
      putArtifact: (data, mimeType, synopsis) => this.putArtifact(data, mimeType, synopsis),
      getArtifact: (ref, selector) => this.getArtifact(ref, selector),
      yieldClarification: async (opts) => {
        const contBuf = Buffer.from(JSON.stringify(opts.continuationState ?? {}), 'utf8');
        const contRef = await this.putArtifact(contBuf, 'application/json', 'TaskYield continuation');
        const waitPromise = new Promise<ContextSlice[]>((resolve, reject) => {
          this.resumeWaiters.set(dispatch.attempt_id, { resolve, reject });
        });
        this.stream?.write({
          plugin_id: this.config.pluginId,
          lease_epoch: this.leaseEpoch,
          yield: {
            seq_no: this.lastAckedSeqNo,
            attempt_id: dispatch.attempt_id,
            continuation_state: contRef,
            slot_released: opts.slotReleased ?? (this.config.supportsYield ?? true),
            clarify: {
              target_node_id: opts.targetNodeId ?? '',
              target_plugin_id: opts.targetPluginId ?? '',
              target_pillar: opts.targetPillar ?? 'PILLAR_UNSPECIFIED',
              question: opts.question,
            },
          },
        });
        return waitPromise;
      },
      putMemory: (req) => this.putMemory({ ...req, turnId: dispatch.turn_id }),
      queryMemory: (req) => this.queryMemory({ ...req, turnId: dispatch.turn_id }),
      reportFeedback: (producerAttemptId, sha256Hex, accepted, reason) =>
        this.reportArtifactFeedback(producerAttemptId, sha256Hex, accepted, reason),
    };

    try {
      const res = await this.taskHandler!(ctx);
      this.sendTaskComplete(
        dispatch.attempt_id,
        res.outcome ?? OutcomeCode.SUCCEEDED,
        res.output,
        Date.now() - start,
        res.detail ?? 'OK',
      );
    } catch (err: any) {
      this.sendTaskComplete(
        dispatch.attempt_id,
        OutcomeCode.REFUSED_CAPABILITY,
        undefined,
        Date.now() - start,
        err?.message ?? 'Handler error',
      );
    }
  }

  sendTaskComplete(
    attemptId: string,
    outcome: OutcomeCodeName,
    output?: ArtifactRef,
    computeMs = 10,
    detail = 'OK',
  ): void {
    this.stream?.write({
      plugin_id: this.config.pluginId,
      lease_epoch: this.leaseEpoch,
      complete: {
        seq_no: this.lastAckedSeqNo,
        attempt_id: attemptId,
        outcome,
        output,
        compute_ms: computeMs,
        detail,
      },
    });
  }

  /**
   * Stores an artifact using zero-copy local CAS FS when co-located,
   * or chunked 64 KiB gRPC UploadArtifact streaming when running on a remote 24/7 cloud container.
   */
  async putArtifact(data: Buffer | string, mimeType: string, synopsis: string): Promise<ArtifactRef> {
    const buf = Buffer.isBuffer(data) ? data : Buffer.from(data, 'utf8');
    const sha256Hex = crypto.createHash('sha256').update(buf).digest('hex');

    if (this.localCasDir) {
      const target = path.join(this.localCasDir, 'sha256', sha256Hex.slice(0, 2), sha256Hex);
      fs.mkdirSync(path.dirname(target), { recursive: true });
      if (!fs.existsSync(target)) {
        const tmp = path.join(this.localCasDir, 'tmp', `${sha256Hex}.${crypto.randomUUID()}.tmp`);
        fs.mkdirSync(path.dirname(tmp), { recursive: true });
        fs.writeFileSync(tmp, buf, { mode: 0o600 });
        try {
          fs.renameSync(tmp, target);
        } catch {
          if (fs.existsSync(tmp)) fs.unlinkSync(tmp);
        }
      }
      const ref: ArtifactRef = {
        sha256_hex: sha256Hex,
        mime_type: mimeType,
        size_bytes: buf.length,
        token_estimate: Math.max(1, Math.ceil(buf.length / 4)),
        synopsis,
      };
      if (buf.length <= WireLimits.INLINE_CAS_MAX_BYTES) ref.inline_small = buf;
      return ref;
    }

    // Remote 24/7 multi-container cloud path: stream 64 KiB chunks over ArtifactCasService
    return new Promise((resolve, reject) => {
      const upload = this.casClient.UploadArtifact((err: any, ref: ArtifactRef) => {
        if (err) reject(err);
        else resolve(ref);
      });
      let offset = 0;
      if (buf.length === 0) {
        upload.write({ sha256_hex: sha256Hex, mime_type: mimeType, synopsis, offset: 0, data: Buffer.alloc(0) });
      } else {
        while (offset < buf.length) {
          const end = Math.min(buf.length, offset + WireLimits.MAX_DATA_CHUNK_BYTES);
          upload.write({
            sha256_hex: sha256Hex,
            mime_type: offset === 0 ? mimeType : '',
            synopsis: offset === 0 ? synopsis : '',
            offset,
            data: buf.subarray(offset, end),
          });
          offset = end;
        }
      }
      upload.end();
    });
  }

  async getArtifact(ref: ArtifactRef, selector?: string): Promise<Buffer> {
    if (!selector && ref.inline_small && ref.inline_small.length > 0) {
      return Buffer.isBuffer(ref.inline_small) ? ref.inline_small : Buffer.from(ref.inline_small);
    }
    if (!selector && this.localCasDir) {
      const p = path.join(this.localCasDir, 'sha256', ref.sha256_hex.slice(0, 2), ref.sha256_hex);
      if (fs.existsSync(p)) return fs.readFileSync(p);
    }
    return new Promise((resolve, reject) => {
      const chunks: Buffer[] = [];
      const dl = this.casClient.DownloadArtifact({
        sha256_hex: ref.sha256_hex,
        offset: 0,
        selector: selector || '',
      });
      dl.on('data', (c: any) => chunks.push(Buffer.isBuffer(c.data) ? c.data : Buffer.from(c.data)));
      dl.on('end', () => resolve(Buffer.concat(chunks)));
      dl.on('error', reject);
    });
  }

  async submitTaskGraph(opts: {
    turnId?: string;
    graph?: TaskGraph;
    compound?: CompoundPrompt;
    stepUpTicketId?: string;
    stepUpSignature?: Buffer;
  }): Promise<any> {
    return new Promise((resolve, reject) => {
      const req: any = {
        caller_plugin_id: this.config.pluginId,
        caller_turn_id: opts.turnId ?? `turn_${this.config.pluginId}_${crypto.randomBytes(4).toString('hex')}`,
        step_up_ticket_id: opts.stepUpTicketId ?? '',
        step_up_signature: opts.stepUpSignature ?? Buffer.alloc(0),
      };
      if (opts.graph) req.graph = opts.graph;
      else if (opts.compound) req.compound = opts.compound;

      this.controlClient.SubmitTaskGraph(req, (err: any, resp: any) => (err ? reject(err) : resolve(resp)));
    });
  }

  async awaitTaskGraph(graphId: string, timeoutMs = 30_000): Promise<AwaitTaskGraphResponse> {
    return new Promise((resolve, reject) => {
      this.controlClient.AwaitTaskGraph(
        { graph_id: graphId, timeout_ms: timeoutMs },
        (err: any, resp: AwaitTaskGraphResponse) => (err ? reject(err) : resolve(resp)),
      );
    });
  }

  async putMemory(req: {
    turnId?: string;
    tier: MemoryTierName;
    valueText: string;
    slotId?: string;
    canonical?: { namespace: string; entity_id: string; attribute_slot: string };
    expectedSlotRevision?: number;
    declaredIntegrity?: IntegrityLevelName;
    confMask?: number;
    causalDepth?: number;
    isBackgroundTrigger?: boolean;
    sourceUri?: string;
    ttlSec?: number;
  }): Promise<any> {
    return new Promise((resolve, reject) => {
      this.govClient.PutMemory(
        {
          plugin_id: this.config.pluginId,
          turn_id: req.turnId ?? `turn_${this.config.pluginId}`,
          idempotency_key: crypto.randomUUID(),
          tier: req.tier,
          slot_id: req.slotId ?? '',
          canonical: req.canonical,
          value_text: req.valueText,
          expected_slot_revision: req.expectedSlotRevision ?? 0,
          declared_integrity: req.declaredIntegrity ?? this.config.sourceIntegrityCeiling ?? IntegrityLevel.AGENT_INFERRED,
          conf_mask: req.confMask ?? 0,
          causal_depth: req.causalDepth ?? 0,
          is_background_trigger: Boolean(req.isBackgroundTrigger),
          source_uri: req.sourceUri ?? '',
          ttl_sec: req.ttlSec ?? 3600,
        },
        (err: any, resp: any) => (err ? reject(err) : resolve(resp)),
      );
    });
  }

  async queryMemory(req: {
    turnId?: string;
    namespace: string;
    ftsQuery?: string;
    tiers?: MemoryTierName[];
    scratchGraphId?: string;
    minIntegrity?: IntegrityLevelName;
    includeSuperseded?: boolean;
    limit?: number;
  }): Promise<any> {
    return new Promise((resolve, reject) => {
      this.govClient.QueryMemory(
        {
          plugin_id: this.config.pluginId,
          turn_id: req.turnId ?? `turn_${this.config.pluginId}`,
          namespace: req.namespace,
          fts_query: req.ftsQuery ?? '',
          tiers: req.tiers ?? [MemoryTier.CANONICAL],
          scratch_graph_id: req.scratchGraphId ?? '',
          min_integrity: req.minIntegrity ?? '',
          include_superseded: Boolean(req.includeSuperseded),
          limit: req.limit ?? 10,
        },
        (err: any, resp: any) => (err ? reject(err) : resolve(resp)),
      );
    });
  }

  async linkMemory(fromMemoryId: string, toMemoryId: string, relation: string): Promise<any> {
    return new Promise((resolve, reject) => {
      this.govClient.LinkMemory(
        {
          plugin_id: this.config.pluginId,
          from_memory_id: fromMemoryId,
          to_memory_id: toMemoryId,
          relation,
        },
        (err: any, resp: any) => (err ? reject(err) : resolve(resp)),
      );
    });
  }

  async inspectRoutes(pillar: CapabilityPillarName, reqFeatures = 0, optFeatures = 0): Promise<any> {
    return new Promise((resolve, reject) => {
      this.govClient.InspectRoutes(
        { pillar, req_features: reqFeatures, opt_features: optFeatures },
        (err: any, resp: any) => (err ? reject(err) : resolve(resp)),
      );
    });
  }

  async resolveMemoryConflict(winningId: string, losingId: string, note = ''): Promise<MemoryRecord> {
    return new Promise((resolve, reject) => {
      this.govClient.ResolveMemoryConflict(
        {
          plugin_id: this.config.pluginId,
          winning_memory_id: winningId,
          losing_memory_id: losingId,
          resolution_note: note,
        },
        (err: any, resp: MemoryRecord) => (err ? reject(err) : resolve(resp)),
      );
    });
  }

  async listApprovalTickets(includeResolved = false): Promise<{ tickets: ApprovalTicketView[] }> {
    return new Promise((resolve, reject) => {
      this.govClient.ListApprovalTickets(
        { include_resolved: includeResolved },
        (err: any, resp: { tickets: ApprovalTicketView[] }) => (err ? reject(err) : resolve(resp)),
      );
    });
  }

  async grantStepUpApproval(
    ticketId: string,
    approved: boolean,
    signature: Buffer,
    note = '',
  ): Promise<{ ok: boolean; message: string }> {
    return new Promise((resolve, reject) => {
      this.govClient.GrantStepUpApproval(
        {
          ticket_id: ticketId,
          approved,
          ed25519_signature: signature,
          note,
        },
        (err: any, resp: { ok: boolean; message: string }) => (err ? reject(err) : resolve(resp)),
      );
    });
  }

  async reportArtifactFeedback(
    producerAttemptId: string,
    sha256Hex: string,
    accepted: boolean,
    reason: string,
  ): Promise<void> {
    await new Promise((resolve, reject) => {
      this.controlClient.ReportArtifactFeedback(
        {
          sha256_hex: sha256Hex,
          producer_attempt_id: producerAttemptId,
          reporter_plugin_id: this.config.pluginId,
          accepted,
          reason,
        },
        (err: any, resp: any) => (err ? reject(err) : resolve(resp)),
      );
    });
  }

  async getRecentLogs(opts: { graphId?: string; limit?: number; settleMs?: number } = {}): Promise<any[]> {
    const limit = Math.min(Math.max(1, Number(opts.limit) || 50), 200);
    const settleMs = Math.min(Math.max(20, Number(opts.settleMs) || 80), 1000);
    return new Promise((resolve) => {
      const events: any[] = [];
      let done = false;
      const stream = this.govClient.WatchMeshEvents({ graph_id: opts.graphId || '' });
      const finish = () => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        try {
          stream.cancel();
        } catch {
          // ignore
        }
        resolve(events.slice(-limit));
      };
      let timer = setTimeout(finish, settleMs);
      timer.unref?.();
      stream.on('data', (evt: any) => {
        events.push(evt);
        clearTimeout(timer);
        timer = setTimeout(finish, 30);
        timer.unref?.();
      });
      stream.on('end', finish);
      stream.on('error', finish);
    });
  }

  async disconnect(): Promise<void> {
    this.manuallyClosed = true;
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    this.connected = false;
    if (this.heartbeatTimer) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }
    if (this.stream) {
      try {
        this.stream.end();
      } catch {
        // ignore
      }
      this.stream = null;
    }
    this.controlClient.close();
    this.casClient.close();
    this.govClient.close();
  }
}
