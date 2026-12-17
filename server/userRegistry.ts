import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { AdminAuthStatus, RegisteredUserRecord } from '../src/types/security.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DATA_DIR = path.resolve(__dirname, '..', 'data');
const USERS_FILE = path.resolve(DATA_DIR, 'users.json');
const ADMIN_AUTH_FILE = path.resolve(DATA_DIR, 'admin-auth.json');

// Verify path confinement inside DATA_DIR
function assertInsideDataDir(targetPath: string): void {
  if (!targetPath.startsWith(DATA_DIR + path.sep)) {
    throw new Error('Invalid storage path boundary');
  }
}

function ensureDataDir(): void {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
}

interface StoredAdminCredential {
  salt: string;
  hash: string;
  claimedAt: string;
}

// Ephemeral fallback signing key when SESSION_SECRET env var is unset
const EPHEMERAL_SIGNING_KEY = crypto.randomBytes(32);

function getSigningKey(): Buffer | string {
  const configured = process.env.SESSION_SECRET?.trim();
  return configured && configured.length >= 16 ? configured : EPHEMERAL_SIGNING_KEY;
}

function readUsersFile(): RegisteredUserRecord[] {
  assertInsideDataDir(USERS_FILE);
  if (!fs.existsSync(USERS_FILE)) return [];
  try {
    const raw = fs.readFileSync(USERS_FILE, 'utf8');
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as RegisteredUserRecord[]) : [];
  } catch {
    return [];
  }
}

function writeUsersFile(users: RegisteredUserRecord[]): void {
  assertInsideDataDir(USERS_FILE);
  ensureDataDir();
  const tmpFile = `${USERS_FILE}.tmp`;
  fs.writeFileSync(tmpFile, JSON.stringify(users, null, 2), 'utf8');
  fs.renameSync(tmpFile, USERS_FILE);
}

function readClaimedAdmin(): StoredAdminCredential | null {
  assertInsideDataDir(ADMIN_AUTH_FILE);
  if (!fs.existsSync(ADMIN_AUTH_FILE)) return null;
  try {
    const raw = fs.readFileSync(ADMIN_AUTH_FILE, 'utf8');
    const parsed = JSON.parse(raw) as Partial<StoredAdminCredential>;
    if (typeof parsed.salt === 'string' && typeof parsed.hash === 'string') {
      return parsed as StoredAdminCredential;
    }
    return null;
  } catch {
    return null;
  }
}

function getEnvAdminPasscode(): string | null {
  const raw = process.env.ADMIN_PASSCODE?.trim();
  return raw && raw.length > 0 ? raw : null;
}

function getConfiguredWebhookUrl(): string | null {
  const raw = process.env.GOOGLE_SHEETS_WEBHOOK_URL?.trim();
  if (!raw) return null;
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== 'https:') return null;
    return parsed.toString();
  } catch {
    return null;
  }
}

export function getAdminAuthStatus(): AdminAuthStatus {
  const envPass = getEnvAdminPasscode();
  const claimed = readClaimedAdmin();
  return {
    mode: envPass ? 'env-configured' : claimed ? 'claimed' : 'unclaimed',
    webhookConfigured: Boolean(getConfiguredWebhookUrl()),
  };
}

export function claimFirstRunAdminPasscode(passcode: string): { ok: boolean; error?: string } {
  if (getEnvAdminPasscode()) {
    return { ok: false, error: 'Admin passcode is already managed via server environment configuration.' };
  }
  if (readClaimedAdmin()) {
    return { ok: false, error: 'Admin passcode has already been claimed. Please sign in.' };
  }
  if (passcode.length < 6 || passcode.length > 128) {
    return { ok: false, error: 'Passcode must be between 6 and 128 characters.' };
  }

  assertInsideDataDir(ADMIN_AUTH_FILE);
  ensureDataDir();

  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(passcode, salt, 64).toString('hex');
  const record: StoredAdminCredential = {
    salt,
    hash,
    claimedAt: new Date().toISOString(),
  };

  try {
    // 'wx' ensures atomic first-claim creation
    fs.writeFileSync(ADMIN_AUTH_FILE, JSON.stringify(record, null, 2), { encoding: 'utf8', flag: 'wx' });
    return { ok: true };
  } catch {
    return { ok: false, error: 'Admin passcode was already claimed.' };
  }
}

export function verifyAdminPasscode(candidate: string): boolean {
  const envPass = getEnvAdminPasscode();
  if (envPass) {
    const a = Buffer.from(candidate, 'utf8');
    const b = Buffer.from(envPass, 'utf8');
    if (a.length !== b.length) return false;
    return crypto.timingSafeEqual(a, b);
  }

  const claimed = readClaimedAdmin();
  if (!claimed) return false;

  const candidateHash = crypto.scryptSync(candidate, claimed.salt, 64);
  const storedHash = Buffer.from(claimed.hash, 'hex');
  if (candidateHash.length !== storedHash.length) return false;
  return crypto.timingSafeEqual(candidateHash, storedHash);
}

export function issueAdminToken(): string {
  const payload = Buffer.from(
    JSON.stringify({
      role: 'admin',
      iat: Date.now(),
      exp: Date.now() + 8 * 60 * 60 * 1000, // 8 hours
      jti: crypto.randomUUID(),
    }),
    'utf8'
  ).toString('base64url');

  const sig = crypto.createHmac('sha256', getSigningKey()).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

export function verifyAdminToken(authHeader: string | undefined): boolean {
  if (!authHeader || !authHeader.startsWith('Bearer ')) return false;
  const token = authHeader.slice(7).trim();
  const parts = token.split('.');
  if (parts.length !== 2) return false;

  const [payload, providedSig] = parts;
  const expectedSig = crypto.createHmac('sha256', getSigningKey()).update(payload).digest('base64url');

  const a = Buffer.from(providedSig, 'utf8');
  const b = Buffer.from(expectedSig, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return false;

  try {
    const decoded = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as {
      role?: string;
      exp?: number;
    };
    return decoded.role === 'admin' && typeof decoded.exp === 'number' && Date.now() < decoded.exp;
  } catch {
    return false;
  }
}

export function getRegisteredUsersCount(): number {
  return readUsersFile().length;
}

export function listRegisteredUsers(): RegisteredUserRecord[] {
  return readUsersFile().sort((a, b) => b.registeredAt.localeCompare(a.registeredAt));
}

export function deleteRegisteredUser(id: string): boolean {
  const users = readUsersFile();
  const filtered = users.filter((u) => u.id !== id);
  if (filtered.length === users.length) return false;
  writeUsersFile(filtered);
  return true;
}

async function forwardToGoogleSheetWebhook(record: RegisteredUserRecord): Promise<boolean> {
  const webhookUrl = getConfiguredWebhookUrl();
  if (!webhookUrl) return false;

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 5000);
  try {
    const res = await fetch(webhookUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        event: 'user_checkin',
        app: 'AI CyberShield',
        id: record.id,
        name: record.name,
        email: record.email ?? '',
        role: record.role ?? '',
        registeredAt: record.registeredAt,
      }),
      signal: controller.signal,
    });
    return res.ok;
  } catch {
    return false;
  } finally {
    clearTimeout(timeout);
  }
}

export async function registerUserCheckIn(input: {
  name: string;
  email?: string;
  role?: string;
}): Promise<{ user: RegisteredUserRecord; totalUsers: number }> {
  const users = readUsersFile();

  const cleanName = input.name.trim().slice(0, 80);
  const cleanEmail = input.email?.trim().slice(0, 120) || undefined;
  const cleanRole = input.role?.trim().slice(0, 60) || undefined;

  const record: RegisteredUserRecord = {
    id: crypto.randomUUID(),
    name: cleanName,
    email: cleanEmail,
    role: cleanRole,
    registeredAt: new Date().toISOString(),
  };

  const webhookSynced = await forwardToGoogleSheetWebhook(record);
  if (webhookSynced) {
    record.webhookSynced = true;
  }

  users.unshift(record);
  writeUsersFile(users.slice(0, 2000));

  return {
    user: record,
    totalUsers: Math.min(users.length, 2000),
  };
}
