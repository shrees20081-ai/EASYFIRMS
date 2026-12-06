import type { NextFunction, Request, Response } from 'express';
import zlib from 'zlib';
import { decryptSensitive, encryptSensitive } from './crypto';
import { db, exportDatabaseBuffer, initDatabase, replaceDatabaseFromBuffer } from './db';
import {
  type CloudflareD1Config,
  getEnvCloudflareD1Config,
  hydrateDatabaseFromCloudflareD1,
  syncDatabaseToCloudflareD1,
  validateCloudflareD1Config,
} from './cloudflareD1';
import {
  buildCloudflareR2Endpoint,
  DEFAULT_TRIGIS_ENDPOINT,
  getEnvCloudflareR2Config,
  getEnvTrigisConfig,
  getVaultObject,
  normalizeBaseEndpointForBucket,
  putRemoteS3Object,
  type S3AddressingStyle,
  type S3StorageConfig,
} from './trigisVault';

export const MASTER_DB_GZ_KEY = 'platform/_database/easyfirms-master.db.gz';
export const PLATFORM_SECRETS_VAULT_KEY = 'platform/_secrets/easyfirms-platform-secrets.enc';

export interface CloudPersistenceSnapshotResult {
  ok: boolean;
  provider: string;
  routedTarget: 'TrigisAPI' | 'Cloudflare R2 + D1' | 'Cloudflare R2' | 'Cloudflare D1' | 'None';
  trigisAttempted: number;
  trigisFullCount: number;
  r2Synced: boolean;
  d1Synced: boolean;
  bytes: number;
  error?: string;
}

interface CloudRuntimeState {
  initialized: boolean;
  lastHydratedFrom: 'TrigisAPI' | 'Cloudflare R2' | 'Cloudflare D1' | 'Fresh Schema Seed';
  lastHydratedAt: string;
  lastSyncedAt: string;
  lastSyncTarget: string;
  lastSyncBytes: number;
  lastSyncCount: number;
  lastError: string;
}

const runtimeState: CloudRuntimeState = {
  initialized: false,
  lastHydratedFrom: 'Fresh Schema Seed',
  lastHydratedAt: '',
  lastSyncedAt: '',
  lastSyncTarget: 'Unconfigured',
  lastSyncBytes: 0,
  lastSyncCount: 0,
  lastError: '',
};

export function parseAllProviderS3Keys(provider: 'TrigisAPI' | 'Cloudflare R2', includeFull = false): S3StorageConfig[] {
  const statusFilter = includeFull ? "status != 'Error'" : "status NOT IN ('Full', 'Error')";
  const rows = db
    .prepare(
      `SELECT id, firm_id, provider, label, config_enc, is_active, status, capacity_mb, used_bytes
       FROM integration_keys
       WHERE provider = ? AND ${statusFilter}
       ORDER BY is_active DESC, created_at ASC`
    )
    .all(provider) as any[];

  const configs: S3StorageConfig[] = [];
  for (const row of rows) {
    try {
      const raw = decryptSensitive(row.config_enc);
      if (!raw) continue;
      const parsed = JSON.parse(raw);
      if (!parsed.accessKeyId || !parsed.secretAccessKey || !parsed.bucket) continue;
      const bucket = String(parsed.bucket).trim();
      const endpoint =
        provider === 'Cloudflare R2'
          ? buildCloudflareR2Endpoint(parsed.accountId, parsed.endpoint)
          : normalizeBaseEndpointForBucket(parsed.endpoint, DEFAULT_TRIGIS_ENDPOINT, bucket);
      configs.push({
        id: row.id,
        provider,
        accessKeyId: String(parsed.accessKeyId).trim(),
        secretAccessKey: String(parsed.secretAccessKey).trim(),
        bucket,
        endpoint,
        region: String(parsed.region || 'auto').trim() || 'auto',
        accountId: parsed.accountId ? String(parsed.accountId).trim() : '',
        addressingStyle: (parsed.addressingStyle as S3AddressingStyle) || 'auto',
        capacityMb: Number(row.capacity_mb || parsed.capacityMb || 0),
        usedBytes: Number(row.used_bytes || 0),
        label: String(row.label || parsed.label || provider),
      });
    } catch {
      // ignore invalid row
    }
  }

  const envCfg = provider === 'Cloudflare R2' ? getEnvCloudflareR2Config() : getEnvTrigisConfig();
  if (envCfg) {
    const dup = configs.some(
      (c) => c.bucket === envCfg.bucket && c.accessKeyId === envCfg.accessKeyId && c.endpoint === envCfg.endpoint
    );
    if (!dup) configs.push(envCfg);
  }
  return configs;
}

export function parseAllCloudflareD1Keys(includeFull = false): CloudflareD1Config[] {
  const statusFilter = includeFull ? "status != 'Error'" : "status NOT IN ('Full', 'Error')";
  const rows = db
    .prepare(
      `SELECT id, label, config_enc, is_active, status, capacity_mb, used_bytes
       FROM integration_keys
       WHERE provider = 'Cloudflare D1' AND ${statusFilter}
       ORDER BY is_active DESC, created_at ASC`
    )
    .all() as any[];

  const configs: CloudflareD1Config[] = [];
  for (const row of rows) {
    try {
      const raw = decryptSensitive(row.config_enc);
      if (!raw) continue;
      const parsed = JSON.parse(raw);
      const cfg: CloudflareD1Config = {
        id: row.id,
        label: String(row.label || parsed.label || 'Cloudflare D1'),
        accountId: String(parsed.accountId || '').trim(),
        databaseId: String(parsed.databaseId || '').trim(),
        apiToken: String(parsed.apiToken || '').trim(),
        capacityMb: Number(row.capacity_mb || parsed.capacityMb || 500),
        usedBytes: Number(row.used_bytes || 0),
      };
      validateCloudflareD1Config(cfg);
      configs.push(cfg);
    } catch {
      // ignore invalid row
    }
  }

  const envD1 = getEnvCloudflareD1Config();
  if (envD1) {
    const dup = configs.some((c) => c.databaseId === envD1.databaseId && c.accountId === envD1.accountId);
    if (!dup) configs.push(envD1);
  }
  return configs;
}

export function hasConfiguredCloudTargets(): boolean {
  const envConfigured = Boolean(getEnvTrigisConfig() || getEnvCloudflareR2Config() || getEnvCloudflareD1Config());
  if (envConfigured) return true;
  const row = db
    .prepare(
      `SELECT COUNT(*) as cnt FROM integration_keys
       WHERE provider IN ('TrigisAPI', 'Cloudflare R2', 'Cloudflare D1')
         AND status != 'Error'`
    )
    .get() as { cnt: number };
  return Number(row?.cnt || 0) > 0;
}

function updateIntegrationKeyState(
  keyId: string | undefined,
  status: 'Connected' | 'Full' | 'Error',
  isActive: boolean,
  lastError = '',
  usedBytesDelta = 0
) {
  if (!keyId) return;
  const keyRow = db.prepare('SELECT firm_id, provider FROM integration_keys WHERE id = ?').get(keyId) as
    | { firm_id: string; provider: string }
    | undefined;
  if (!keyRow) return;

  if (isActive) {
    db.prepare('UPDATE integration_keys SET is_active = 0 WHERE firm_id = ? AND provider = ?').run(
      keyRow.firm_id,
      keyRow.provider
    );
  }

  db.prepare(
    `UPDATE integration_keys
     SET status = ?,
         is_active = ?,
         last_error = ?,
         last_tested_at = datetime('now'),
         used_bytes = CASE WHEN ? > 0 THEN ? ELSE used_bytes + ? END
     WHERE id = ?`
  ).run(
    status,
    isActive ? 1 : 0,
    lastError,
    usedBytesDelta < 0 ? 1 : 0,
    usedBytesDelta < 0 ? 0 : usedBytesDelta,
    usedBytesDelta > 0 ? usedBytesDelta : 0,
    keyId
  );

  if (isActive) {
    const configRow = db.prepare('SELECT config_enc, created_by FROM integration_keys WHERE id = ?').get(keyId) as any;
    db.prepare(
      `INSERT INTO integrations (id, firm_id, provider, status, config_enc, connected_by, last_tested_at, last_error)
       VALUES (?, ?, ?, ?, ?, ?, datetime('now'), ?)
       ON CONFLICT(firm_id, provider) DO UPDATE SET
         status = excluded.status,
         config_enc = excluded.config_enc,
         last_tested_at = datetime('now'),
         last_error = excluded.last_error`
    ).run(
      `int_${keyId}`,
      keyRow.firm_id,
      keyRow.provider,
      status === 'Error' ? 'Error' : 'Connected',
      configRow?.config_enc || '',
      configRow?.created_by || 'System Failover',
      lastError
    );
  }
}

export async function syncPlatformSecretsToCloudVault(): Promise<boolean> {
  try {
    const saUser = db
      .prepare("SELECT id, password_hash FROM users WHERE lower(email) = 'admin@easyfirms.in'")
      .get() as { id: string; password_hash?: string } | undefined;
    const metaRows = db
      .prepare('SELECT key, value, updated_at FROM platform_secrets_meta')
      .all() as Array<{ key: string; value: string; updated_at: string }>;
    const famKeys = db
      .prepare("SELECT * FROM integration_keys WHERE provider = 'FamGateway'")
      .all() as any[];
    const famIntegrations = db
      .prepare("SELECT * FROM integrations WHERE provider = 'FamGateway'")
      .all() as any[];

    const payload = JSON.stringify({
      version: 1,
      updatedAt: new Date().toISOString(),
      superadmin: saUser?.password_hash ? { id: saUser.id, password_hash: saUser.password_hash } : null,
      platform_secrets_meta: metaRows,
      famgateway_keys: famKeys,
      famgateway_integrations: famIntegrations,
    });
    const encryptedBuf = Buffer.from(encryptSensitive(payload), 'utf8');

    const targets = [
      ...parseAllProviderS3Keys('TrigisAPI', false),
      ...parseAllProviderS3Keys('Cloudflare R2', false),
    ];
    let anyOk = false;
    for (const cfg of targets) {
      const res = await putRemoteS3Object(PLATFORM_SECRETS_VAULT_KEY, encryptedBuf, 'application/octet-stream', cfg);
      if (res.ok) {
        anyOk = true;
        break;
      }
    }
    return anyOk;
  } catch {
    return false;
  }
}

async function hydratePlatformSecretsFromCloud(): Promise<void> {
  const targets = [getEnvTrigisConfig(), getEnvCloudflareR2Config()].filter(Boolean) as S3StorageConfig[];
  if (targets.length === 0) return;
  for (const cfg of targets) {
    try {
      const buf = await getVaultObject(PLATFORM_SECRETS_VAULT_KEY, [cfg]);
      if (!buf || buf.length === 0) continue;
      const plain = decryptSensitive(buf.toString('utf8'));
      if (!plain) continue;
      const parsed = JSON.parse(plain) as {
        superadmin?: { id: string; password_hash: string } | null;
        platform_secrets_meta?: Array<{ key: string; value: string; updated_at?: string }>;
        famgateway_keys?: any[];
        famgateway_integrations?: any[];
      };

      db.transaction(() => {
        if (Array.isArray(parsed.platform_secrets_meta)) {
          const stmt = db.prepare(
            "INSERT OR REPLACE INTO platform_secrets_meta (key, value, updated_at) VALUES (?, ?, COALESCE(?, datetime('now')))"
          );
          for (const row of parsed.platform_secrets_meta) {
            if (row?.key) stmt.run(row.key, row.value ?? '', row.updated_at || null);
          }
        }
        if (parsed.superadmin?.password_hash) {
          const existingSa = db
            .prepare("SELECT id FROM users WHERE lower(email) = 'admin@easyfirms.in'")
            .get() as { id: string } | undefined;
          if (existingSa) {
            db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(
              parsed.superadmin.password_hash,
              existingSa.id
            );
          } else {
            db.prepare(
              `INSERT INTO users (id, full_name, short_name, email, mobile, password_hash, email_verified, mobile_verified)
               VALUES (?, 'Platform Super Admin', 'SA', 'admin@easyfirms.in', '', ?, 1, 1)`
            ).run(parsed.superadmin.id || 'user_superadmin', parsed.superadmin.password_hash);
          }
        }
        if (Array.isArray(parsed.famgateway_keys) && parsed.famgateway_keys.length > 0) {
          const upsertKey = db.prepare(
            `INSERT OR REPLACE INTO integration_keys
             (id, firm_id, provider, label, key_preview, endpoint_or_target, config_enc, is_active, status, capacity_mb, used_bytes, assignment_scope, assigned_firm_id, last_tested_at, last_error, created_by, created_at)
             VALUES (?, ?, 'FamGateway', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
          );
          for (const k of parsed.famgateway_keys) {
            const firmExists = db.prepare('SELECT id FROM firms WHERE id = ?').get(k.firm_id);
            if (!firmExists) continue;
            upsertKey.run(
              k.id,
              k.firm_id,
              k.label || 'FamGateway',
              k.key_preview || '',
              k.endpoint_or_target || '',
              k.config_enc || '',
              Number(k.is_active || 0),
              k.status || 'Connected',
              Number(k.capacity_mb || 0),
              Number(k.used_bytes || 0),
              k.assignment_scope || 'global',
              k.assigned_firm_id || '',
              k.last_tested_at || '',
              k.last_error || '',
              k.created_by || 'Super Admin',
              k.created_at || new Date().toISOString()
            );
          }
        }
      })();
      return;
    } catch {
      // try next vault target
    }
  }
}

export async function hydrateDatabaseOnStartup(): Promise<{
  hydrated: boolean;
  source: CloudRuntimeState['lastHydratedFrom'];
  detail: string;
}> {
  const envTrigis = getEnvTrigisConfig();
  const envR2 = getEnvCloudflareR2Config();
  const envD1 = getEnvCloudflareD1Config();

  // 1. Primary cloud boot hydration: TrigisAPI compressed master DB
  if (envTrigis) {
    try {
      const gz = await getVaultObject(MASTER_DB_GZ_KEY, [envTrigis]);
      if (gz && gz.length > 0) {
        const rawDb = zlib.gunzipSync(gz);
        replaceDatabaseFromBuffer(rawDb);
        initDatabase();
        await hydratePlatformSecretsFromCloud();
        runtimeState.initialized = true;
        runtimeState.lastHydratedFrom = 'TrigisAPI';
        runtimeState.lastHydratedAt = new Date().toISOString();
        runtimeState.lastSyncTarget = `TrigisAPI (${envTrigis.bucket})`;
        return { hydrated: true, source: 'TrigisAPI', detail: `Hydrated ${rawDb.length} bytes from TrigisAPI` };
      }
    } catch (err) {
      runtimeState.lastError = err instanceof Error ? err.message : 'TrigisAPI hydration check skipped';
    }
  }

  // 2. Secondary cloud boot hydration: Cloudflare R2 compressed master DB
  if (envR2) {
    try {
      const gz = await getVaultObject(MASTER_DB_GZ_KEY, [envR2]);
      if (gz && gz.length > 0) {
        const rawDb = zlib.gunzipSync(gz);
        replaceDatabaseFromBuffer(rawDb);
        initDatabase();
        await hydratePlatformSecretsFromCloud();
        runtimeState.initialized = true;
        runtimeState.lastHydratedFrom = 'Cloudflare R2';
        runtimeState.lastHydratedAt = new Date().toISOString();
        runtimeState.lastSyncTarget = `Cloudflare R2 (${envR2.bucket})`;
        return { hydrated: true, source: 'Cloudflare R2', detail: `Hydrated ${rawDb.length} bytes from Cloudflare R2` };
      }
    } catch (err) {
      runtimeState.lastError = err instanceof Error ? err.message : 'Cloudflare R2 hydration check skipped';
    }
  }

  // Ensure ephemeral schema exists before relational D1 hydration or fresh seed
  initDatabase();

  // 3. Tertiary cloud boot hydration: Cloudflare D1 REST API
  if (envD1) {
    try {
      const d1Res = await hydrateDatabaseFromCloudflareD1(envD1);
      if (d1Res.ok) {
        initDatabase();
        await hydratePlatformSecretsFromCloud();
        runtimeState.initialized = true;
        runtimeState.lastHydratedFrom = 'Cloudflare D1';
        runtimeState.lastHydratedAt = new Date().toISOString();
        runtimeState.lastSyncTarget = `Cloudflare D1 (${envD1.databaseId.slice(0, 8)}…)`;
        return {
          hydrated: true,
          source: 'Cloudflare D1',
          detail: `Hydrated ${d1Res.rowsRestored} rows across ${d1Res.tablesRestored} tables from Cloudflare D1`,
        };
      }
    } catch (err) {
      runtimeState.lastError = err instanceof Error ? err.message : 'Cloudflare D1 hydration skipped';
    }
  }

  await hydratePlatformSecretsFromCloud();
  runtimeState.initialized = true;
  runtimeState.lastHydratedFrom = 'Fresh Schema Seed';
  runtimeState.lastHydratedAt = new Date().toISOString();
  return { hydrated: false, source: 'Fresh Schema Seed', detail: 'Started fresh ephemeral query mirror' };
}

let inFlightCommit: Promise<CloudPersistenceSnapshotResult> | null = null;
let queuedCommitRequested = false;

async function executeCloudDatabaseSnapshot(options?: {
  reason?: string;
  forceCloudflareFailover?: boolean;
}): Promise<CloudPersistenceSnapshotResult> {
  const rawBuf = exportDatabaseBuffer();
  const gzBuf = zlib.gzipSync(rawBuf, { level: 6 });

  const trigisKeys = parseAllProviderS3Keys('TrigisAPI', false);
  const r2Keys = parseAllProviderS3Keys('Cloudflare R2', false);
  const d1Keys = parseAllCloudflareD1Keys(false);

  let trigisAttempted = 0;
  let trigisFullCount = 0;
  const errors: string[] = [];

  // Step 1: Primary storage on TrigisAPI (auto-rotate across all Trigis keys when full)
  if (!options?.forceCloudflareFailover) {
    for (const cfg of trigisKeys) {
      const capBytes = (cfg.capacityMb || 0) > 0 ? (cfg.capacityMb || 0) * 1024 * 1024 : 0;
      const used = cfg.usedBytes || 0;
      if (capBytes > 0 && used + gzBuf.length > capBytes) {
        trigisFullCount++;
        updateIntegrationKeyState(
          cfg.id,
          'Full',
          false,
          'TrigisAPI capacity limit reached — shifted automatically to next key / Cloudflare'
        );
        continue;
      }

      trigisAttempted++;
      const putRes = await putRemoteS3Object(MASTER_DB_GZ_KEY, gzBuf, 'application/gzip', cfg);
      if (putRes.ok) {
        updateIntegrationKeyState(cfg.id, 'Connected', true, '', gzBuf.length);
        void syncPlatformSecretsToCloudVault();
        runtimeState.lastSyncedAt = new Date().toISOString();
        runtimeState.lastSyncTarget = `TrigisAPI · ${cfg.label || cfg.bucket}`;
        runtimeState.lastSyncBytes = gzBuf.length;
        runtimeState.lastSyncCount++;
        runtimeState.lastError = '';
        return {
          ok: true,
          provider: `TrigisAPI (${cfg.label || cfg.bucket})`,
          routedTarget: 'TrigisAPI',
          trigisAttempted,
          trigisFullCount,
          r2Synced: false,
          d1Synced: false,
          bytes: gzBuf.length,
        };
      }

      if (putRes.quotaFull) {
        trigisFullCount++;
        updateIntegrationKeyState(
          cfg.id,
          'Full',
          false,
          'Remote TrigisAPI bucket quota exceeded — failing over to next TrigisAPI key / Cloudflare APIs'
        );
      } else {
        errors.push(`TrigisAPI (${cfg.bucket}): ${putRes.error || 'write failed'}`);
      }
    }
  }

  // Step 2: All TrigisAPI keys/buckets exhausted or unavailable -> Fail over to Cloudflare R2 + Cloudflare D1
  let r2Synced = false;
  let r2ProviderLabel = '';
  for (const r2Cfg of r2Keys) {
    const capBytes = (r2Cfg.capacityMb || 0) > 0 ? (r2Cfg.capacityMb || 0) * 1024 * 1024 : 0;
    const used = r2Cfg.usedBytes || 0;
    if (capBytes > 0 && used + gzBuf.length > capBytes) {
      updateIntegrationKeyState(r2Cfg.id, 'Full', false, 'Cloudflare R2 key capacity reached — shifted to next R2 key');
      continue;
    }

    const r2Res = await putRemoteS3Object(MASTER_DB_GZ_KEY, gzBuf, 'application/gzip', r2Cfg);
    if (r2Res.ok) {
      r2Synced = true;
      r2ProviderLabel = `Cloudflare R2 (${r2Cfg.label || r2Cfg.bucket})`;
      updateIntegrationKeyState(r2Cfg.id, 'Connected', true, '', gzBuf.length);
      break;
    }
    if (r2Res.quotaFull) {
      updateIntegrationKeyState(r2Cfg.id, 'Full', false, 'Cloudflare R2 bucket quota exceeded');
    } else {
      errors.push(`Cloudflare R2 (${r2Cfg.bucket}): ${r2Res.error || 'write failed'}`);
    }
  }

  let d1Synced = false;
  let d1ProviderLabel = '';
  for (const d1Cfg of d1Keys) {
    const capBytes = (d1Cfg.capacityMb || 0) > 0 ? (d1Cfg.capacityMb || 0) * 1024 * 1024 : 0;
    const used = d1Cfg.usedBytes || 0;
    if (capBytes > 0 && used + rawBuf.length > capBytes) {
      updateIntegrationKeyState(d1Cfg.id, 'Full', false, 'Cloudflare D1 capacity limit reached');
      continue;
    }

    const d1Res = await syncDatabaseToCloudflareD1(d1Cfg);
    if (d1Res.ok) {
      d1Synced = true;
      d1ProviderLabel = `Cloudflare D1 (${d1Cfg.label || d1Cfg.databaseId.slice(0, 8)})`;
      updateIntegrationKeyState(d1Cfg.id, 'Connected', true, '', d1Res.bytesEstimated);
      break;
    }
    if (d1Res.quotaFull) {
      updateIntegrationKeyState(d1Cfg.id, 'Full', false, 'Cloudflare D1 storage limit exceeded');
    } else {
      errors.push(`Cloudflare D1 (${d1Cfg.databaseId.slice(0, 8)}): ${d1Res.error || 'sync failed'}`);
    }
  }

  if (r2Synced || d1Synced) {
    const target =
      r2Synced && d1Synced
        ? 'Cloudflare R2 + D1'
        : r2Synced
          ? 'Cloudflare R2'
          : 'Cloudflare D1';
    const providerStr = [r2ProviderLabel, d1ProviderLabel].filter(Boolean).join(' + ');
    runtimeState.lastSyncedAt = new Date().toISOString();
    runtimeState.lastSyncTarget = providerStr;
    runtimeState.lastSyncBytes = gzBuf.length;
    runtimeState.lastSyncCount++;
    runtimeState.lastError = '';
    return {
      ok: true,
      provider: providerStr,
      routedTarget: target,
      trigisAttempted,
      trigisFullCount,
      r2Synced,
      d1Synced,
      bytes: gzBuf.length,
    };
  }

  const finalError =
    errors.join(' | ') ||
    'No healthy TrigisAPI, Cloudflare R2, or Cloudflare D1 targets are available for persistence.';
  runtimeState.lastError = finalError;
  return {
    ok: false,
    provider: 'None',
    routedTarget: 'None',
    trigisAttempted,
    trigisFullCount,
    r2Synced: false,
    d1Synced: false,
    bytes: gzBuf.length,
    error: finalError,
  };
}

export async function commitCloudDatabaseSnapshot(options?: {
  reason?: string;
  forceCloudflareFailover?: boolean;
}): Promise<CloudPersistenceSnapshotResult> {
  if (inFlightCommit) {
    queuedCommitRequested = true;
    await inFlightCommit.catch(() => undefined);
    if (!queuedCommitRequested && !options?.forceCloudflareFailover) {
      // Another coalesced commit already flushed while waiting
    }
  }

  queuedCommitRequested = false;
  inFlightCommit = executeCloudDatabaseSnapshot(options).finally(() => {
    inFlightCommit = null;
  });
  return inFlightCommit;
}

export function getCloudPersistenceStatus() {
  const allTrigis = parseAllProviderS3Keys('TrigisAPI', true);
  const activeTrigis = parseAllProviderS3Keys('TrigisAPI', false);
  const allR2 = parseAllProviderS3Keys('Cloudflare R2', true);
  const activeR2 = parseAllProviderS3Keys('Cloudflare R2', false);
  const allD1 = parseAllCloudflareD1Keys(true);
  const activeD1 = parseAllCloudflareD1Keys(false);

  const envTrigis = Boolean(getEnvTrigisConfig());
  const envR2 = Boolean(getEnvCloudflareR2Config());
  const envD1 = Boolean(getEnvCloudflareD1Config());

  const trigisAllFull = allTrigis.length > 0 && activeTrigis.length === 0;
  const activeMode =
    activeTrigis.length > 0
      ? 'Primary: TrigisAPI (Cloudflare Failover Ready)'
      : activeR2.length > 0 || activeD1.length > 0
        ? `Cloudflare Failover Active (${[activeR2.length > 0 ? 'R2' : '', activeD1.length > 0 ? 'D1' : ''].filter(Boolean).join(' + ')})`
        : 'Bootstrap Mode (Add TrigisAPI / Cloudflare Keys)';

  return {
    storageMode: 'Ephemeral Memory Mirror + Strict Cloud Persistence',
    zeroLocalPersistence: true,
    configured: hasConfiguredCloudTargets(),
    activeMode,
    trigisAllFull,
    lastHydratedFrom: runtimeState.lastHydratedFrom,
    lastHydratedAt: runtimeState.lastHydratedAt,
    lastSyncedAt: runtimeState.lastSyncedAt,
    lastSyncTarget: runtimeState.lastSyncTarget,
    lastSyncBytes: runtimeState.lastSyncBytes,
    lastSyncCount: runtimeState.lastSyncCount,
    lastError: runtimeState.lastError,
    providers: {
      trigis: {
        configured: allTrigis.length > 0,
        envConfigured: envTrigis,
        totalKeys: allTrigis.length,
        availableKeys: activeTrigis.length,
        fullKeys: allTrigis.length - activeTrigis.length,
      },
      cloudflareR2: {
        configured: allR2.length > 0,
        envConfigured: envR2,
        totalKeys: allR2.length,
        availableKeys: activeR2.length,
        fullKeys: allR2.length - activeR2.length,
      },
      cloudflareD1: {
        configured: allD1.length > 0,
        envConfigured: envD1,
        totalKeys: allD1.length,
        availableKeys: activeD1.length,
        fullKeys: allD1.length - activeD1.length,
      },
    },
  };
}

const STRICT_EXEMPT_PREFIXES = [
  '/auth/login',
  '/auth/logout',
  '/auth/session-keepalive',
  '/auth/superadmin-status',
  '/auth/superadmin-claim',
  '/auth/switch-firm',
  '/books',
  '/integrations',
  '/superadmin/sync-all-storage',
  '/extension/worker/ping',
  '/public/',
];

function isStrictWriteExempt(pathName: string): boolean {
  return STRICT_EXEMPT_PREFIXES.some((prefix) => pathName === prefix || pathName.startsWith(prefix));
}

export function strictCloudWriteMiddleware(req: Request, res: Response, next: NextFunction) {
  const method = req.method.toUpperCase();
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') {
    return next();
  }
  if (isStrictWriteExempt(req.path)) {
    return next();
  }

  const strictForced = process.env.STRICT_CLOUD_PERSISTENCE === 'true';
  const cloudEnabled = hasConfiguredCloudTargets();
  if (!cloudEnabled && !strictForced) {
    return next();
  }

  const preSnapshot = exportDatabaseBuffer();
  const origJson = res.json.bind(res);
  let intercepted = false;

  (res as any).json = (body: unknown) => {
    if (intercepted) {
      return origJson(body);
    }
    intercepted = true;

    if (res.statusCode >= 400) {
      return origJson(body);
    }

    void commitCloudDatabaseSnapshot({ reason: `${method} ${req.path}` })
      .then((syncRes) => {
        if (!syncRes.ok) {
          try {
            replaceDatabaseFromBuffer(preSnapshot);
          } catch {
            // ignore rollback edge errors
          }
          res.status(503);
          return origJson({
            error:
              syncRes.error ||
              'Cloud database write failed across TrigisAPI and Cloudflare failover. Add or inspect keys in Super Admin -> Integrations.',
            code: 'CLOUD_PERSISTENCE_FAILED',
          });
        }
        return origJson(body);
      })
      .catch((err) => {
        try {
          replaceDatabaseFromBuffer(preSnapshot);
        } catch {
          // ignore
        }
        res.status(503);
        return origJson({
          error: err instanceof Error ? err.message : 'Cloud write failed.',
          code: 'CLOUD_PERSISTENCE_FAILED',
        });
      });

    return res;
  };

  return next();
}
