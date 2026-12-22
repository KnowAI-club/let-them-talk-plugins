import crypto from 'node:crypto';
import fs from 'node:fs';
import type http from 'node:http';
import { resolveDefaultBranding } from '@let-them-talk/proto';

export interface OAuthHandlerOptions {
  publicBaseUrl: string;
  masterToken: string;
  pluginIds: string[];
  appName?: string;
  appSlug?: string;
  tokenPrefix?: string;
}

interface SignedOAuthPayload {
  typ: 'code' | 'access' | 'refresh';
  sub: string;
  scope: string;
  exp: number;
  redirect_uri?: string;
  code_challenge?: string;
}

const DEFAULT_SUPPORTED_SCOPES = ['mcp:tools', 'mcp:memory', 'offline_access'];

export function getOAuthConfig(env: Record<string, string | undefined> = process.env): {
  supportedScopes: string[];
  accessTokenTtlSec: number;
  refreshTokenTtlSec: number;
  authCodeTtlMs: number;
} {
  const rawScopes = (env.PAM_OAUTH_SCOPES || '').trim();
  const supportedScopes = rawScopes
    ? rawScopes.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean)
    : [...DEFAULT_SUPPORTED_SCOPES];
  const parsePos = (val: string | undefined, fallback: number): number => {
    const n = Number(val);
    return Number.isFinite(n) && n > 0 ? n : fallback;
  };
  return {
    supportedScopes: supportedScopes.length > 0 ? supportedScopes : [...DEFAULT_SUPPORTED_SCOPES],
    accessTokenTtlSec: parsePos(env.PAM_OAUTH_ACCESS_TTL_SEC, 86_400),
    refreshTokenTtlSec: parsePos(env.PAM_OAUTH_REFRESH_TTL_SEC, 30 * 86_400),
    authCodeTtlMs: parsePos(env.PAM_OAUTH_CODE_TTL_MS, 5 * 60_000),
  };
}

function timingSafeEqualStr(a: string, b: string): boolean {
  const ba = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function signOAuthPayload(masterToken: string, payload: SignedOAuthPayload, tokenPrefix?: string): string {
  const pfx = (tokenPrefix || resolveDefaultBranding().token_prefix || 'ltt').replace(/[^a-z0-9]/gi, '').toLowerCase() || 'ltt';
  const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', masterToken).update(`oauth:${encoded}`).digest('base64url');
  return `${pfx}o_${encoded}.${sig}`;
}

function verifyOAuthPayload(
  token: string,
  masterToken: string,
  expectedTyp: SignedOAuthPayload['typ'],
): SignedOAuthPayload | null {
  const prefixMatch = /^[a-z0-9]{2,12}o_/.exec(token || '');
  if (!prefixMatch) return null;
  const body = token.slice(prefixMatch[0].length);
  const dotIdx = body.indexOf('.');
  if (dotIdx <= 0) return null;
  const encoded = body.slice(0, dotIdx);
  const providedSig = body.slice(dotIdx + 1);
  if (!encoded || !providedSig) return null;

  const expectedSig = crypto.createHmac('sha256', masterToken).update(`oauth:${encoded}`).digest('base64url');
  if (!timingSafeEqualStr(providedSig, expectedSig)) return null;

  try {
    const parsed = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8')) as SignedOAuthPayload;
    if (!parsed || parsed.typ !== expectedTyp) return null;
    if (typeof parsed.exp !== 'number' || parsed.exp <= Date.now()) return null;
    if (typeof parsed.sub !== 'string' || !parsed.sub) return null;
    return parsed;
  } catch {
    return null;
  }
}

/**
 * Resolves the public origin for a self-hosted Know-Mesh deployment without hardcoding any vendor domain.
 * Priority: explicit configuredBaseUrl -> PAM_PUBLIC_URL -> https://${PAM_DOMAIN} -> X-Forwarded-Proto/Host -> Host.
 */
export function resolvePublicBaseUrl(req?: http.IncomingMessage, configuredBaseUrl?: string): string {
  const explicit = (configuredBaseUrl || '').trim();
  if (explicit) return explicit.replace(/\/+$/, '');

  const envUrl = (process.env.PAM_PUBLIC_URL || '').trim();
  if (envUrl) return envUrl.replace(/\/+$/, '');

  const envDomain = (process.env.PAM_DOMAIN || '').trim();
  if (envDomain) return `https://${envDomain.replace(/^https?:\/\//, '').replace(/\/+$/, '')}`;

  if (req) {
    const xfProto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim();
    const proto = xfProto || 'http';
    const xfHost = String(req.headers['x-forwarded-host'] || '').split(',')[0].trim();
    const host = xfHost || String(req.headers.host || 'localhost:8443').trim();
    return `${proto}://${host}`.replace(/\/+$/, '');
  }

  return 'http://localhost:8443';
}

/**
 * Deterministically derives a per-agent scoped ingress bearer token from the master token.
 */
export function derivePluginIngressToken(masterToken: string, pluginId: string, tokenPrefix?: string): string {
  const pfx = (tokenPrefix || resolveDefaultBranding().token_prefix || 'ltt').replace(/[^a-z0-9]/gi, '').toLowerCase() || 'ltt';
  const digest = crypto
    .createHmac('sha256', masterToken)
    .update(`ingress:${pluginId}`)
    .digest('hex')
    .slice(0, 40);
  return `${pfx}_${pluginId.replace(/-/g, '')}_${digest}`;
}

/**
 * Constant-time verification accepting:
 * (a) masterToken
 * (b) per-agent derived token with active tokenPrefix (or legacy 'km' prefix)
 * (c) valid HMAC-signed OAuth access token whose sub is pluginId or '*' and exp > Date.now()
 */
export function verifyPluginOrMasterToken(
  provided: string,
  masterToken: string,
  pluginId: string,
  tokenPrefix?: string,
): boolean {
  if (!provided || !masterToken) return false;
  if (timingSafeEqualStr(provided, masterToken)) return true;

  const scoped = derivePluginIngressToken(masterToken, pluginId, tokenPrefix);
  if (timingSafeEqualStr(provided, scoped)) return true;

  const legacyScoped = derivePluginIngressToken(masterToken, pluginId, 'km');
  if (timingSafeEqualStr(provided, legacyScoped)) return true;

  const oauth = verifyOAuthPayload(provided, masterToken, 'access');
  if (oauth && (oauth.sub === pluginId || oauth.sub === '*')) {
    return true;
  }
  return false;
}

async function readBodyParams(req: http.IncomingMessage): Promise<Record<string, any>> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  if (!raw) return {};

  const ct = String(req.headers['content-type'] || '').toLowerCase();
  if (ct.includes('application/x-www-form-urlencoded')) {
    const sp = new URLSearchParams(raw);
    const out: Record<string, string> = {};
    for (const [k, v] of sp.entries()) out[k] = v;
    return out;
  }
  try {
    return JSON.parse(raw);
  } catch {
    const sp = new URLSearchParams(raw);
    const out: Record<string, string> = {};
    for (const [k, v] of sp.entries()) out[k] = v;
    return out;
  }
}

function sendJson(res: http.ServerResponse, status: number, body: Record<string, unknown>): void {
  res.writeHead(status, {
    'content-type': 'application/json',
    'cache-control': 'no-store',
  });
  res.end(JSON.stringify(body));
}

function resolveTokenSubject(
  providedToken: string,
  masterToken: string,
  requestedPluginId: string,
  pluginIds: string[],
  tokenPrefix?: string,
): string | null {
  if (!providedToken) return null;
  if (timingSafeEqualStr(providedToken, masterToken)) {
    if (requestedPluginId && pluginIds.includes(requestedPluginId)) return requestedPluginId;
    return '*';
  }
  const matchesPlugin = (pid: string): boolean =>
    timingSafeEqualStr(providedToken, derivePluginIngressToken(masterToken, pid, tokenPrefix)) ||
    timingSafeEqualStr(providedToken, derivePluginIngressToken(masterToken, pid, 'km'));

  if (requestedPluginId && pluginIds.includes(requestedPluginId)) {
    return matchesPlugin(requestedPluginId) ? requestedPluginId : null;
  }
  for (const pid of pluginIds) {
    if (matchesPlugin(pid)) {
      return pid;
    }
  }
  return null;
}

function renderConsentHtml(params: {
  appName: string;
  tokenPrefix: string;
  clientId: string;
  redirectUri: string;
  state: string;
  codeChallenge: string;
  codeChallengeMethod: string;
  scope: string;
  pluginId: string;
  error?: string;
}): string {
  const errBanner = params.error
    ? `<p style="color:#f87171;background:#2a1215;padding:10px 12px;border-radius:8px;font-size:13px;">${escapeHtml(params.error)}</p>`
    : '';
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Authorize ${escapeHtml(params.appName)} Agent Access</title>
  <style>
    body{font-family:system-ui,-apple-system,sans-serif;background:#0b1020;color:#e5e7eb;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:16px}
    .card{background:#121a30;border:1px solid #263354;border-radius:14px;max-width:420px;width:100%;padding:28px;box-shadow:0 20px 50px rgba(0,0,0,.45)}
    h1{font-size:20px;margin:0 0 8px;color:#fff}
    p{font-size:14px;color:#9ca3af;margin:0 0 16px;line-height:1.5}
    .meta{background:#0d1426;border:1px solid #1f2b47;border-radius:8px;padding:10px 12px;font-size:12px;margin-bottom:16px;color:#cbd5e1}
    label{display:block;font-size:13px;font-weight:600;margin-bottom:6px;color:#e2e8f0}
    input[type=password]{width:100%;box-sizing:border-box;padding:10px 12px;border-radius:8px;border:1px solid #334155;background:#090e1c;color:#fff;font-size:14px;margin-bottom:16px}
    button{width:100%;padding:11px 16px;border:none;border-radius:8px;background:#3b82f6;color:#fff;font-size:14px;font-weight:600;cursor:pointer}
    button:hover{background:#2563eb}
  </style>
</head>
<body>
  <div class="card">
    <h1>${escapeHtml(params.appName)} OAuth 2.1 Authorization</h1>
    <p>Enter your ${escapeHtml(params.appName)} master token or scoped agent token to authorize this MCP client.</p>
    <div class="meta">
      <div><strong>Client:</strong> ${escapeHtml(params.clientId || 'mcp-client')}</div>
      <div><strong>Agent Scope:</strong> ${escapeHtml(params.pluginId || '*')}</div>
      <div><strong>Scopes:</strong> ${escapeHtml(params.scope || DEFAULT_SUPPORTED_SCOPES.join(' '))}</div>
    </div>
    ${errBanner}
    <form method="POST" action="/ingress/oauth/authorize">
      <input type="hidden" name="client_id" value="${escapeHtml(params.clientId)}" />
      <input type="hidden" name="redirect_uri" value="${escapeHtml(params.redirectUri)}" />
      <input type="hidden" name="state" value="${escapeHtml(params.state)}" />
      <input type="hidden" name="code_challenge" value="${escapeHtml(params.codeChallenge)}" />
      <input type="hidden" name="code_challenge_method" value="${escapeHtml(params.codeChallengeMethod)}" />
      <input type="hidden" name="scope" value="${escapeHtml(params.scope)}" />
      <input type="hidden" name="plugin_id" value="${escapeHtml(params.pluginId)}" />
      <label for="token">${escapeHtml(params.appName)} Token</label>
      <input id="token" name="token" type="password" autocomplete="off" required placeholder="${escapeHtml(params.tokenPrefix)}_... or master token" />
      <button type="submit">Approve &amp; Connect</button>
    </form>
  </div>
</body>
</html>`;
}

/**
 * Stateless OAuth 2.1 + RFC 9728 Protected Resource Metadata + RFC 7591 Dynamic Client Registration
 * handler for Know-Mesh 24/7 Cloud Ingress.
 * Returns true if the request was handled, false otherwise.
 */
export async function handleWellKnownAndOAuth(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  opts: OAuthHandlerOptions,
): Promise<boolean> {
  const baseUrl = opts.publicBaseUrl.replace(/\/+$/, '');
  const parsedUrl = new URL(req.url || '/', baseUrl);
  const pathname = parsedUrl.pathname;
  const method = (req.method || 'GET').toUpperCase();
  const oauthCfg = getOAuthConfig();
  const branding = resolveDefaultBranding();
  const appName = opts.appName || branding.app_name;
  const tokenPrefix = opts.tokenPrefix || branding.token_prefix;

  // 0. OpenAI Apps & Plugins Domain Verification Challenge (plain text token only)
  if ((method === 'GET' || method === 'HEAD') && pathname === '/.well-known/openai-apps-challenge') {
    let challenge = (process.env.PAM_OPENAI_APPS_CHALLENGE || '').trim();
    if (!challenge) {
      const candidates = [
        process.env.PAM_OPENAI_CHALLENGE_FILE || '/var/lib/know-mesh/openai-apps-challenge.txt',
        './data/openai-apps-challenge.txt',
      ];
      for (const filePath of candidates) {
        try {
          if (filePath && fs.existsSync(filePath)) {
            const txt = fs.readFileSync(filePath, 'utf8').trim();
            if (txt) {
              challenge = txt;
              break;
            }
          }
        } catch {
          // ignore unreadable candidate
        }
      }
    }
    if (challenge) {
      res.writeHead(200, {
        'content-type': 'text/plain; charset=utf-8',
        'cache-control': 'no-store',
      });
      res.end(method === 'HEAD' ? undefined : challenge);
    } else {
      res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' });
      res.end(method === 'HEAD' ? undefined : 'Not configured');
    }
    return true;
  }

  // 1. RFC 9728 OAuth 2.0 Protected Resource Metadata
  if (
    method === 'GET' &&
    (pathname === '/.well-known/oauth-protected-resource' ||
      pathname.startsWith('/.well-known/oauth-protected-resource/'))
  ) {
    sendJson(res, 200, {
      resource: baseUrl,
      authorization_servers: [baseUrl],
      scopes_supported: [...oauthCfg.supportedScopes],
      bearer_methods_supported: ['header'],
      resource_documentation: `${baseUrl}/docs`,
    });
    return true;
  }

  // 2. RFC 8414 OAuth Authorization Server Metadata & OpenID Connect Discovery
  if (
    method === 'GET' &&
    (pathname === '/.well-known/oauth-authorization-server' || pathname === '/.well-known/openid-configuration')
  ) {
    sendJson(res, 200, {
      issuer: baseUrl,
      authorization_endpoint: `${baseUrl}/ingress/oauth/authorize`,
      token_endpoint: `${baseUrl}/ingress/oauth/token`,
      registration_endpoint: `${baseUrl}/ingress/oauth/register`,
      response_types_supported: ['code'],
      grant_types_supported: ['authorization_code', 'refresh_token', 'client_credentials'],
      code_challenge_methods_supported: ['S256'],
      scopes_supported: [...oauthCfg.supportedScopes],
      token_endpoint_auth_methods_supported: ['none', 'client_secret_post', 'client_secret_basic'],
    });
    return true;
  }

  // 3. RFC 7591 Dynamic Client Registration
  if (method === 'POST' && pathname === '/ingress/oauth/register') {
    const body = await readBodyParams(req);
    const clientId = `${tokenPrefix}_client_${crypto.randomBytes(12).toString('hex')}`;
    const redirectUris = Array.isArray(body.redirect_uris) ? body.redirect_uris : [];
    const grantTypes = Array.isArray(body.grant_types)
      ? body.grant_types
      : ['authorization_code', 'refresh_token'];
    sendJson(res, 201, {
      client_id: clientId,
      client_name: typeof body.client_name === 'string' && body.client_name ? body.client_name : `${appName} MCP Client`,
      redirect_uris: redirectUris,
      grant_types: grantTypes,
      response_types: ['code'],
      token_endpoint_auth_method: 'none',
      client_id_issued_at: Math.floor(Date.now() / 1000),
    });
    return true;
  }

  // 4. OAuth 2.1 Authorization Endpoint (GET consent form)
  if (method === 'GET' && pathname === '/ingress/oauth/authorize') {
    const html = renderConsentHtml({
      appName,
      tokenPrefix,
      clientId: parsedUrl.searchParams.get('client_id') || '',
      redirectUri: parsedUrl.searchParams.get('redirect_uri') || '',
      state: parsedUrl.searchParams.get('state') || '',
      codeChallenge: parsedUrl.searchParams.get('code_challenge') || '',
      codeChallengeMethod: parsedUrl.searchParams.get('code_challenge_method') || 'S256',
      scope: parsedUrl.searchParams.get('scope') || oauthCfg.supportedScopes.join(' '),
      pluginId: parsedUrl.searchParams.get('plugin_id') || '',
    });
    res.writeHead(200, {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
    });
    res.end(html);
    return true;
  }

  // 5. OAuth 2.1 Authorization Endpoint (POST approval & stateless code minting)
  if (method === 'POST' && pathname === '/ingress/oauth/authorize') {
    const body = await readBodyParams(req);
    const token = String(body.token || body.access_token || '');
    const clientId = String(body.client_id || '');
    const redirectUri = String(body.redirect_uri || '');
    const state = String(body.state || '');
    const codeChallenge = String(body.code_challenge || '');
    const codeChallengeMethod = String(body.code_challenge_method || 'S256');
    const scope = String(body.scope || oauthCfg.supportedScopes.join(' '));
    const pluginId = String(body.plugin_id || '');
    const wantsJson = String(req.headers.accept || '').toLowerCase().includes('application/json');

    const sub = resolveTokenSubject(token, opts.masterToken, pluginId, opts.pluginIds, tokenPrefix);
    if (!sub) {
      if (wantsJson) {
        sendJson(res, 401, { error: 'access_denied', error_description: `Invalid ${appName} token` });
      } else {
        const html = renderConsentHtml({
          appName,
          tokenPrefix,
          clientId,
          redirectUri,
          state,
          codeChallenge,
          codeChallengeMethod,
          scope,
          pluginId,
          error: `Invalid ${appName} token. Please verify your master or per-agent token.`,
        });
        res.writeHead(401, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
        res.end(html);
      }
      return true;
    }

    const code = signOAuthPayload(opts.masterToken, {
      typ: 'code',
      sub,
      redirect_uri: redirectUri,
      code_challenge: codeChallenge,
      scope,
      exp: Date.now() + oauthCfg.authCodeTtlMs,
    }, tokenPrefix);

    let redirectTo = redirectUri;
    if (redirectUri) {
      try {
        const dest = new URL(redirectUri);
        dest.searchParams.set('code', code);
        if (state) dest.searchParams.set('state', state);
        redirectTo = dest.toString();
      } catch {
        const sep = redirectUri.includes('?') ? '&' : '?';
        redirectTo = `${redirectUri}${sep}code=${encodeURIComponent(code)}${state ? `&state=${encodeURIComponent(state)}` : ''}`;
      }
    }

    if (wantsJson || !redirectTo) {
      sendJson(res, 200, { code, redirect_to: redirectTo });
    } else {
      res.writeHead(302, { location: redirectTo, 'cache-control': 'no-store' });
      res.end();
    }
    return true;
  }

  // 6. OAuth 2.1 Token Endpoint (authorization_code + PKCE S256, refresh_token, client_credentials)
  if (method === 'POST' && pathname === '/ingress/oauth/token') {
    const body = await readBodyParams(req);
    const grantType = String(body.grant_type || '');

    if (grantType === 'authorization_code') {
      const code = String(body.code || '');
      const codeVerifier = String(body.code_verifier || '');
      const redirectUri = String(body.redirect_uri || '');
      const payload = verifyOAuthPayload(code, opts.masterToken, 'code');
      if (!payload) {
        sendJson(res, 400, { error: 'invalid_grant', error_description: 'Invalid or expired authorization code' });
        return true;
      }
      if (payload.redirect_uri && redirectUri && payload.redirect_uri !== redirectUri) {
        sendJson(res, 400, { error: 'invalid_grant', error_description: 'redirect_uri mismatch' });
        return true;
      }
      if (payload.code_challenge) {
        if (!codeVerifier) {
          sendJson(res, 400, { error: 'invalid_grant', error_description: 'Missing PKCE code_verifier' });
          return true;
        }
        const computed = crypto.createHash('sha256').update(codeVerifier).digest('base64url');
        if (!timingSafeEqualStr(computed, payload.code_challenge)) {
          sendJson(res, 400, { error: 'invalid_grant', error_description: 'PKCE S256 verification failed' });
          return true;
        }
      }

      const accessToken = signOAuthPayload(opts.masterToken, {
        typ: 'access',
        sub: payload.sub,
        scope: payload.scope,
        exp: Date.now() + oauthCfg.accessTokenTtlSec * 1000,
      }, tokenPrefix);
      const refreshToken = signOAuthPayload(opts.masterToken, {
        typ: 'refresh',
        sub: payload.sub,
        scope: payload.scope,
        exp: Date.now() + oauthCfg.refreshTokenTtlSec * 1000,
      }, tokenPrefix);
      sendJson(res, 200, {
        access_token: accessToken,
        token_type: 'Bearer',
        expires_in: oauthCfg.accessTokenTtlSec,
        refresh_token: refreshToken,
        scope: payload.scope,
      });
      return true;
    }

    if (grantType === 'refresh_token') {
      const refresh = String(body.refresh_token || '');
      const payload = verifyOAuthPayload(refresh, opts.masterToken, 'refresh');
      if (!payload) {
        sendJson(res, 400, { error: 'invalid_grant', error_description: 'Invalid or expired refresh_token' });
        return true;
      }
      const accessToken = signOAuthPayload(opts.masterToken, {
        typ: 'access',
        sub: payload.sub,
        scope: payload.scope,
        exp: Date.now() + oauthCfg.accessTokenTtlSec * 1000,
      }, tokenPrefix);
      const newRefreshToken = signOAuthPayload(opts.masterToken, {
        typ: 'refresh',
        sub: payload.sub,
        scope: payload.scope,
        exp: Date.now() + oauthCfg.refreshTokenTtlSec * 1000,
      }, tokenPrefix);
      sendJson(res, 200, {
        access_token: accessToken,
        token_type: 'Bearer',
        expires_in: oauthCfg.accessTokenTtlSec,
        refresh_token: newRefreshToken,
        scope: payload.scope,
      });
      return true;
    }

    if (grantType === 'client_credentials') {
      let clientId = String(body.client_id || '');
      let clientSecret = String(body.client_secret || '');
      const authHeader = String(req.headers.authorization || '');
      if ((!clientId || !clientSecret) && authHeader.toLowerCase().startsWith('basic ')) {
        const decoded = Buffer.from(authHeader.slice(6).trim(), 'base64').toString('utf8');
        const colon = decoded.indexOf(':');
        if (colon > 0) {
          clientId = clientId || decoded.slice(0, colon);
          clientSecret = clientSecret || decoded.slice(colon + 1);
        }
      }

      const validClient = clientId === '*' || opts.pluginIds.includes(clientId);
      const validSecret =
        validClient &&
        (timingSafeEqualStr(clientSecret, opts.masterToken) ||
          (clientId !== '*' &&
            (timingSafeEqualStr(clientSecret, derivePluginIngressToken(opts.masterToken, clientId, tokenPrefix)) ||
              timingSafeEqualStr(clientSecret, derivePluginIngressToken(opts.masterToken, clientId, 'km')))));

      if (!validSecret) {
        sendJson(res, 401, { error: 'invalid_client', error_description: 'Invalid client_id or client_secret' });
        return true;
      }

      const scope = String(body.scope || oauthCfg.supportedScopes.join(' '));
      const accessToken = signOAuthPayload(opts.masterToken, {
        typ: 'access',
        sub: clientId,
        scope,
        exp: Date.now() + oauthCfg.accessTokenTtlSec * 1000,
      }, tokenPrefix);
      sendJson(res, 200, {
        access_token: accessToken,
        token_type: 'Bearer',
        expires_in: oauthCfg.accessTokenTtlSec,
        scope,
      });
      return true;
    }

    sendJson(res, 400, { error: 'unsupported_grant_type', error_description: `Unsupported grant_type: ${grantType}` });
    return true;
  }

  return false;
}
