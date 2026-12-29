import 'dotenv/config';
import crypto from 'node:crypto';
import path from 'node:path';
import express, { type NextFunction, type Request, type Response } from 'express';
import { SignJWT, jwtVerify } from 'jose';
import QRCode from 'qrcode';
import { z } from 'zod';
import {
  BEP20_DEPOSIT_ADDRESS,
  db,
  generateUniqueReferralCode,
  hashPassword,
  verifyPassword,
  VIP_PLANS,
} from './server/db.ts';
import {
  BEP20_CONTRACTS,
  executeBep20Withdrawal,
  getBep20WalletBalances,
  getBscNetworkSnapshot,
  getTreasuryWalletAddress,
  verifyBep20Deposit,
} from './server/bsc.ts';

const PORT = Number(process.env.PORT) || 3000;
const JWT_SECRET_KEY = new TextEncoder().encode(
  process.env.JWT_SECRET?.trim() || crypto.randomBytes(32).toString('hex')
);

interface AuthRequest extends Request {
  user?: {
    id: string;
    email: string;
    role: string;
  };
}

async function signAuthToken(payload: { id: string; email: string; role: string }): Promise<string> {
  return new SignJWT(payload)
    .setProtectedHeader({ alg: 'HS256' })
    .setIssuedAt()
    .setExpirationTime('24h')
    .sign(JWT_SECRET_KEY);
}

async function requireAuth(req: AuthRequest, res: Response, next: NextFunction): Promise<void> {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Authentication required. Please register or sign in.' });
    return;
  }

  const token = header.slice(7).trim();
  try {
    const { payload } = await jwtVerify(token, JWT_SECRET_KEY);
    if (typeof payload.id !== 'string' || typeof payload.email !== 'string') {
      res.status(401).json({ error: 'Invalid session token.' });
      return;
    }
    const row = db
      .prepare('SELECT id, email, role FROM users WHERE id = ?')
      .get(payload.id) as { id: string; email: string; role: string } | undefined;
    if (!row) {
      res.status(401).json({ error: 'Account is not registered.' });
      return;
    }
    req.user = row;
    next();
  } catch {
    res.status(401).json({ error: 'Session expired. Please sign in again.' });
  }
}

const registerSchema = z.object({
  name: z.string().trim().min(2).max(60),
  email: z.string().trim().email().max(120),
  password: z.string().min(6).max(128),
  referralCode: z.string().trim().max(200).optional().nullable().or(z.literal('')),
});

const loginSchema = z.object({
  email: z.string().trim().email().max(120),
  password: z.string().min(1).max(128),
});

const checkAccountSchema = z.object({
  email: z.string().trim().email().max(120),
});

function extractReferralCode(rawInput: string | undefined): string {
  const raw = (rawInput || '').trim();
  if (!raw) return '';
  try {
    if (raw.includes('ref=')) {
      const match = raw.match(/[?&]ref=([A-Za-z0-9_-]+)/i);
      if (match?.[1]) return match[1].trim().toUpperCase();
    }
  } catch {
    // ignore parse failure
  }
  return raw.toUpperCase();
}

const vipSubscribeSchema = z.object({
  tier: z.number().int().min(1).max(9),
  principalUsd: z.number().positive().max(1_000_000).optional(),
});

const verifyDepositSchema = z.object({
  txHash: z.string().trim().regex(/^0x[a-fA-F0-9]{64}$/),
});

const withdrawSchema = z.object({
  network: z.literal('BEP20'),
  asset: z.enum(['USDT', 'USDC', 'BNB']).optional().default('USDT'),
  address: z.string().trim().regex(/^0x[a-fA-F0-9]{40}$/),
  amountUsd: z.number().positive().min(10).max(500_000),
});

function getUserDepositStats(userId: string): { totalDepositedUsd: number; depositCount: number; hasDeposited: boolean } {
  const row = db
    .prepare(
      "SELECT COUNT(*) as deposit_count, COALESCE(SUM(amount_usd), 0) as total_deposited_usd FROM transactions WHERE user_id = ? AND type = 'deposit' AND status = 'completed'"
    )
    .get(userId) as { deposit_count: number; total_deposited_usd: number } | undefined;
  const depositCount = Number(row?.deposit_count || 0);
  const totalDepositedUsd = Number(Number(row?.total_deposited_usd || 0).toFixed(2));
  return {
    totalDepositedUsd,
    depositCount,
    hasDeposited: depositCount > 0 && totalDepositedUsd > 0,
  };
}

function maskEmail(email: string): string {
  const [local, domain] = email.split('@');
  if (!domain) return '***';
  const head = local.slice(0, 2);
  return `${head}${'*'.repeat(Math.max(2, local.length - 2))}@${domain}`;
}

function buildUserPortfolioPayload(userId: string) {
  const user = db
    .prepare('SELECT id, email, name, role, balance_usd, referral_code, referred_by, created_at FROM users WHERE id = ?')
    .get(userId) as
    | {
        id: string;
        email: string;
        name: string;
        role: string;
        balance_usd: number;
        referral_code: string;
        referred_by: string | null;
        created_at: string;
      }
    | undefined;

  if (!user) return null;

  const vipRows = db
    .prepare('SELECT * FROM vip_subscriptions WHERE user_id = ? ORDER BY started_at DESC')
    .all(userId) as Array<{
    id: string;
    tier: number;
    name: string;
    principal_usd: number;
    daily_rate: number;
    duration_days: number;
    claimed_days: number;
    total_claimed_usd: number;
    status: string;
    last_claimed_at: string;
    started_at: string;
  }>;

  const now = Date.now();
  const subscriptions = vipRows.map((v) => {
    const lastClaimMs = new Date(v.last_claimed_at).getTime();
    const hoursSinceLastClaim = Math.max(0, (now - lastClaimMs) / (1000 * 60 * 60));
    const elapsedDays = Math.min(
      v.duration_days - v.claimed_days,
      Math.floor(hoursSinceLastClaim / 24)
    );
    const dailyYieldUsd = Number((v.principal_usd * v.daily_rate).toFixed(2));
    const claimableUsd =
      v.status === 'active' ? Number((elapsedDays * dailyYieldUsd).toFixed(2)) : 0;

    return {
      ...v,
      dailyYieldUsd,
      claimableDays: elapsedDays,
      claimableUsd,
      nextClaimAt: new Date(lastClaimMs + 24 * 60 * 60 * 1000).toISOString(),
    };
  });

  const transactions = db
    .prepare('SELECT * FROM transactions WHERE user_id = ? ORDER BY created_at DESC LIMIT 60')
    .all(userId);

  const invitedRows = db
    .prepare('SELECT id, name, email, created_at FROM users WHERE referred_by = ? ORDER BY created_at DESC')
    .all(userId) as Array<{ id: string; name: string; email: string; created_at: string }>;

  const bonusByDepositorRows = db
    .prepare(
      "SELECT address as depositor_id, COALESCE(SUM(amount_usd), 0) as total_usd FROM transactions WHERE user_id = ? AND type = 'referral_bonus' GROUP BY address"
    )
    .all(userId) as Array<{ depositor_id: string | null; total_usd: number }>;

  const bonusByDepositor = new Map<string, number>();
  let totalEarnedUsd = 0;
  for (const row of bonusByDepositorRows) {
    totalEarnedUsd += Number(row.total_usd || 0);
    if (row.depositor_id) {
      bonusByDepositor.set(row.depositor_id, Number(row.total_usd || 0));
    }
  }

  const depositStats = getUserDepositStats(userId);
  const vipPrincipalUsd = subscriptions
    .filter((s) => s.status === 'active')
    .reduce((acc, s) => acc + s.principal_usd, 0);
  const totalNetWorthUsd = Number((user.balance_usd + vipPrincipalUsd).toFixed(2));

  return {
    user: {
      ...user,
      registered: true,
    },
    summary: {
      cashBalanceUsd: Number(user.balance_usd.toFixed(2)),
      vipPrincipalUsd: Number(vipPrincipalUsd.toFixed(2)),
      totalNetWorthUsd,
      totalDepositedUsd: depositStats.totalDepositedUsd,
      depositCount: depositStats.depositCount,
      hasDeposited: depositStats.hasDeposited,
    },
    referrals: {
      code: user.referral_code,
      totalInvited: invitedRows.length,
      totalEarnedUsd: Number(totalEarnedUsd.toFixed(2)),
      invitedUsers: invitedRows.map((inv) => ({
        id: inv.id,
        name: inv.name,
        emailMasked: maskEmail(inv.email),
        created_at: inv.created_at,
        bonusGeneratedUsd: Number((bonusByDepositor.get(inv.id) ?? 0).toFixed(2)),
      })),
    },
    subscriptions,
    transactions,
  };
}

function isAllowedOrigin(origin: string | undefined, req: Request): boolean {
  if (!origin) return false;
  try {
    const parsed = new URL(origin);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return false;
    }
    if (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1') {
      return true;
    }

    const requestHosts = [
      String(req.headers['x-forwarded-host'] || ''),
      String(req.headers.host || ''),
    ]
      .join(',')
      .split(',')
      .map((h) => h.trim().toLowerCase())
      .filter(Boolean);

    if (requestHosts.includes(parsed.host.toLowerCase())) {
      return true;
    }

    if (parsed.hostname.endsWith('.run.app')) {
      return true;
    }

    const configured = [
      process.env.APP_URL || '',
      process.env.ALLOWED_ORIGIN || '',
    ]
      .join(',')
      .split(',')
      .map((s) => s.trim())
      .filter((s) => /^https?:\/\//i.test(s));
    return configured.some((entry) => {
      try {
        return new URL(entry).origin === parsed.origin;
      } catch {
        return entry === parsed.origin;
      }
    });
  } catch {
    return false;
  }
}

async function createServer() {
  const app = express();
  app.set('trust proxy', 1);

  app.use('/api', (req, res, next) => {
    const origin = req.headers.origin;
    if (origin && isAllowedOrigin(origin, req)) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Vary', 'Origin');
      res.setHeader('Access-Control-Allow-Methods', 'GET,POST,OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type,Authorization');
    }
    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }
    next();
  });

  app.use(express.json({ limit: '256kb' }));
  app.use((err: unknown, _req: Request, res: Response, next: NextFunction) => {
    if (err instanceof SyntaxError) {
      res.status(400).json({ error: 'Invalid JSON request body.' });
      return;
    }
    next(err);
  });

  app.get('/api/health', (_req, res) => {
    res.json({ ok: true });
  });

  // Explicitly checks whether an email is registered or not registered
  app.post('/api/auth/check', (req, res) => {
    const parsed = checkAccountSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Enter a valid email address.' });
      return;
    }
    const email = parsed.data.email.trim().toLowerCase();
    const row = db
      .prepare('SELECT id, name, created_at FROM users WHERE lower(email) = ?')
      .get(email) as { id: string; name: string; created_at: string } | undefined;

    res.json({
      email,
      registered: Boolean(row),
      status: row ? 'Registered' : 'Not Registered',
      memberName: row?.name ?? null,
    });
  });

  app.post('/api/auth/register', async (req, res) => {
    const parsed = registerSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Provide a valid full name (2+ chars), email address, and password (6+ characters).' });
      return;
    }

    const email = parsed.data.email.trim().toLowerCase();
    try {
      const existing = db.prepare('SELECT id FROM users WHERE lower(email) = ?').get(email);
      if (existing) {
        res.status(409).json({
          registered: true,
          error: 'This email is already a registered account. Please sign in instead.',
        });
        return;
      }

      let referredById: string | null = null;
      const rawReferralCode = extractReferralCode(parsed.data.referralCode ?? undefined);
      if (rawReferralCode) {
        const referrer = db
          .prepare('SELECT id FROM users WHERE upper(referral_code) = ?')
          .get(rawReferralCode) as { id: string } | undefined;
        if (!referrer) {
          res.status(400).json({ error: 'Referral code not found. Check the code or leave it blank.' });
          return;
        }
        referredById = referrer.id;
      }

      const countRow = db.prepare('SELECT COUNT(*) as total FROM users').get() as { total: number };
      const role = countRow.total === 0 ? 'admin' : 'user';
      const id = crypto.randomUUID();
      const personalReferralCode = generateUniqueReferralCode();
      const now = new Date().toISOString();

      db.prepare(
        'INSERT INTO users (id, email, name, password_hash, role, balance_usd, referral_code, referred_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)'
      ).run(id, email, parsed.data.name, hashPassword(parsed.data.password), role, 0, personalReferralCode, referredById, now);

      const token = await signAuthToken({ id, email, role });
      res.status(201).json({
        token,
        user: {
          id,
          email,
          name: parsed.data.name,
          role,
          balance_usd: 0,
          referral_code: personalReferralCode,
          referred_by: referredById,
          registered: true,
          created_at: now,
        },
      });
    } catch (err) {
      const message = err instanceof Error ? err.message : '';
      if (message.includes('UNIQUE constraint')) {
        res.status(409).json({
          registered: true,
          error: 'This email is already a registered account. Please sign in instead.',
        });
        return;
      }
      res.status(500).json({ error: 'Unable to complete registration. Please try again.' });
    }
  });

  app.post('/api/auth/login', async (req, res) => {
    const parsed = loginSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Provide a valid email address and password.' });
      return;
    }

    const email = parsed.data.email.trim().toLowerCase();
    try {
      const user = db
        .prepare('SELECT id, email, name, password_hash, role, balance_usd, referral_code, referred_by, created_at FROM users WHERE lower(email) = ?')
        .get(email) as
        | {
            id: string;
            email: string;
            name: string;
            password_hash: string;
            role: string;
            balance_usd: number;
            referral_code: string;
            referred_by: string | null;
            created_at: string;
          }
        | undefined;

      if (!user) {
        res.status(401).json({
          registered: false,
          error: 'Account is not registered. Please create an account first.',
        });
        return;
      }

      if (!verifyPassword(parsed.data.password, user.password_hash)) {
        res.status(401).json({
          registered: true,
          error: 'Incorrect password for this registered account.',
        });
        return;
      }

      const token = await signAuthToken({ id: user.id, email: user.email, role: user.role });
      res.json({
        token,
        user: {
          id: user.id,
          email: user.email,
          name: user.name,
          role: user.role,
          balance_usd: user.balance_usd,
          referral_code: user.referral_code,
          referred_by: user.referred_by,
          registered: true,
          created_at: user.created_at,
        },
      });
    } catch {
      res.status(500).json({ error: 'Unable to sign in right now. Please try again.' });
    }
  });

  // Protected routes below: nothing accessible before register or sign in
  app.get('/api/auth/me', requireAuth, (req: AuthRequest, res) => {
    const user = db
      .prepare('SELECT id, email, name, role, balance_usd, referral_code, referred_by, created_at FROM users WHERE id = ?')
      .get(req.user!.id);
    res.json({ user: user ? { ...user, registered: true } : null });
  });

  app.get('/api/vip/plans', requireAuth, (_req: AuthRequest, res) => {
    res.json({ plans: VIP_PLANS });
  });

  app.get('/api/portfolio', requireAuth, (req: AuthRequest, res) => {
    try {
      const payload = buildUserPortfolioPayload(req.user!.id);
      res.json(payload);
    } catch {
      res.status(500).json({ error: 'Unable to compute portfolio state.' });
    }
  });

  app.get('/api/treasury/info', requireAuth, async (_req: AuthRequest, res) => {
    try {
      const [network, wallet, treasuryBalances] = await Promise.all([
        getBscNetworkSnapshot().catch(() => ({
          chainId: 56,
          network: 'BEP20 (BNB Smart Chain)',
          blockNumber: null,
          gasPriceGwei: null,
          rpcReachable: false,
          rpcEndpoint: null,
        })),
        Promise.resolve(getTreasuryWalletAddress()),
        getBep20WalletBalances(BEP20_DEPOSIT_ADDRESS).catch(() => null),
      ]);

      const qrDataUrl = await QRCode.toDataURL(BEP20_DEPOSIT_ADDRESS, {
        width: 240,
        margin: 1,
        color: { dark: '#0f172a', light: '#ffffff' },
      });

      res.json({
        address: BEP20_DEPOSIT_ADDRESS,
        signerAddress: wallet.signerAddress,
        depositNetwork: 'BEP20 (BNB Smart Chain)',
        withdrawalNetwork: 'BEP20 (BNB Smart Chain)',
        automatedWithdrawalsEnabled: wallet.automatedWithdrawalsEnabled,
        qrDataUrl,
        treasuryBalances: treasuryBalances
          ? {
              bnb: treasuryBalances.bnb,
              usdt: treasuryBalances.usdt,
              usdc: treasuryBalances.usdc,
            }
          : null,
        contracts: BEP20_CONTRACTS,
        network,
      });
    } catch {
      res.status(500).json({ error: 'Unable to load treasury info right now.' });
    }
  });

  app.get('/api/treasury/wallet-balance', requireAuth, async (req: AuthRequest, res) => {
    const address = typeof req.query.address === 'string' ? req.query.address.trim() : BEP20_DEPOSIT_ADDRESS;
    try {
      const balances = await getBep20WalletBalances(address);
      res.json(balances);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Unable to fetch BEP20 balance.' });
    }
  });

  app.post('/api/treasury/deposit/verify', requireAuth, async (req: AuthRequest, res) => {
    const parsed = verifyDepositSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Provide a valid 0x-prefixed BEP20 transaction hash.' });
      return;
    }

    try {
      const verified = await verifyBep20Deposit(parsed.data.txHash);
      const userId = req.user!.id;
      const now = new Date().toISOString();

      db.exec('BEGIN IMMEDIATE');
      const dup = db
        .prepare('SELECT id FROM transactions WHERE lower(tx_hash) = lower(?) AND type = ?')
        .get(verified.txHash, 'deposit');
      if (dup) {
        db.exec('ROLLBACK');
        res.status(409).json({ error: 'This transaction hash has already been credited.' });
        return;
      }

      db.prepare('UPDATE users SET balance_usd = ROUND(balance_usd + ?, 2) WHERE id = ?').run(
        verified.amountUsd,
        userId
      );

      db.prepare(
        'INSERT INTO transactions (id, user_id, type, asset, amount_usd, token_amount, tx_hash, address, status, note, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
      ).run(
        crypto.randomUUID(),
        userId,
        'deposit',
        verified.asset,
        verified.amountUsd,
        verified.tokenAmount,
        verified.txHash,
        verified.fromAddress,
        'completed',
        `BEP20 (BNB Smart Chain) ${verified.asset} deposit · Block #${verified.blockNumber}`,
        now
      );

      // Credit 2% referral commission to the depositor's referrer if applicable
      let referralBonusUsd = 0;
      const depositor = db
        .prepare('SELECT name, referred_by FROM users WHERE id = ?')
        .get(userId) as { name: string; referred_by: string | null } | undefined;

      if (depositor?.referred_by && depositor.referred_by !== userId) {
        const referrer = db
          .prepare('SELECT id FROM users WHERE id = ?')
          .get(depositor.referred_by) as { id: string } | undefined;
        const commission = Number((verified.amountUsd * 0.02).toFixed(2));
        if (referrer && commission > 0) {
          referralBonusUsd = commission;
          db.prepare('UPDATE users SET balance_usd = ROUND(balance_usd + ?, 2) WHERE id = ?').run(
            commission,
            referrer.id
          );
          db.prepare(
            'INSERT INTO transactions (id, user_id, type, asset, amount_usd, token_amount, tx_hash, address, status, note, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
          ).run(
            crypto.randomUUID(),
            referrer.id,
            'referral_bonus',
            verified.asset,
            commission,
            Number((verified.tokenAmount * 0.02).toFixed(6)),
            verified.txHash,
            userId,
            'completed',
            `2% deposit commission from ${depositor.name}`,
            now
          );
        }
      }

      db.exec('COMMIT');

      const portfolio = buildUserPortfolioPayload(userId);
      res.json({ verified, referralBonusUsd, portfolio });
    } catch (err) {
      try {
        db.exec('ROLLBACK');
      } catch {
        // ignore
      }
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Unable to verify BEP20 transaction.',
      });
    }
  });

  app.post('/api/treasury/withdraw', requireAuth, async (req: AuthRequest, res) => {
    const parsed = withdrawSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({
        error: 'Only BEP20 (BNB Smart Chain) withdrawals are supported. Provide a valid 0x address and $10+ USD.',
      });
      return;
    }

    const userId = req.user!.id;
    const { address, amountUsd, asset } = parsed.data;
    const walletCfg = getTreasuryWalletAddress();

    try {
      db.exec('BEGIN IMMEDIATE');
      if (!getUserDepositStats(userId).hasDeposited) {
        db.exec('ROLLBACK');
        res.status(403).json({
          error: 'Withdrawal locked: you must complete at least one BEP20 deposit before withdrawing.',
        });
        return;
      }

      if (!walletCfg.automatedWithdrawalsEnabled) {
        db.exec('ROLLBACK');
        res.status(503).json({
          error:
            'On-chain BEP20 settlement signer is not configured on the server (BSC_TREASURY_PRIVATE_KEY).',
        });
        return;
      }

      const userRow = db
        .prepare('SELECT balance_usd FROM users WHERE id = ?')
        .get(userId) as { balance_usd: number };
      if (userRow.balance_usd < amountUsd) {
        db.exec('ROLLBACK');
        res.status(400).json({ error: 'Insufficient cash balance for BEP20 withdrawal.' });
        return;
      }

      db.prepare('UPDATE users SET balance_usd = ROUND(balance_usd - ?, 2) WHERE id = ?').run(
        amountUsd,
        userId
      );
      db.exec('COMMIT');
    } catch {
      try {
        db.exec('ROLLBACK');
      } catch {
        // ignore
      }
      res.status(500).json({ error: 'Failed to reserve withdrawal balance.' });
      return;
    }

    try {
      const result = await executeBep20Withdrawal(address, amountUsd, asset);
      const now = new Date().toISOString();
      db.prepare(
        'INSERT INTO transactions (id, user_id, type, asset, amount_usd, token_amount, tx_hash, address, status, note, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
      ).run(
        crypto.randomUUID(),
        userId,
        'withdrawal',
        result.asset,
        amountUsd,
        result.tokenAmount,
        result.txHash,
        address,
        'completed',
        `BEP20 (BNB Smart Chain) sent ${result.tokenAmount} ${result.asset} · Block #${result.blockNumber}`,
        now
      );

      const portfolio = buildUserPortfolioPayload(userId);
      res.json({ withdrawal: result, portfolio });
    } catch (err) {
      db.prepare('UPDATE users SET balance_usd = ROUND(balance_usd + ?, 2) WHERE id = ?').run(
        amountUsd,
        userId
      );
      res.status(400).json({
        error: err instanceof Error ? err.message : 'On-chain BEP20 withdrawal failed.',
      });
    }
  });

  app.post('/api/vip/subscribe', requireAuth, async (req: AuthRequest, res) => {
    const parsed = vipSubscribeSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Select a valid package tier (1-9).' });
      return;
    }

    const plan = VIP_PLANS.find((p) => p.tier === parsed.data.tier);
    if (!plan) {
      res.status(404).json({ error: 'Package not found.' });
      return;
    }

    const principalUsd = parsed.data.principalUsd ?? plan.minUsd;
    if (principalUsd < plan.minUsd || principalUsd > plan.maxUsd) {
      res.status(400).json({
        error: `${plan.name} package price is $${plan.minUsd.toFixed(2)}.`,
      });
      return;
    }

    const userId = req.user!.id;
    const now = new Date().toISOString();

    try {
      db.exec('BEGIN IMMEDIATE');
      if (!getUserDepositStats(userId).hasDeposited) {
        db.exec('ROLLBACK');
        res.status(403).json({
          error: `Deposit first: complete at least one verified On-Chain BEP20 deposit to ${BEP20_DEPOSIT_ADDRESS} before buying a package.`,
        });
        return;
      }

      const userRow = db
        .prepare('SELECT balance_usd FROM users WHERE id = ?')
        .get(userId) as { balance_usd: number };
      if (userRow.balance_usd < principalUsd) {
        db.exec('ROLLBACK');
        res.status(400).json({
          error: `Insufficient cash balance. Deposit via BEP20 (${BEP20_DEPOSIT_ADDRESS}) first.`,
        });
        return;
      }

      db.prepare('UPDATE users SET balance_usd = ROUND(balance_usd - ?, 2) WHERE id = ?').run(
        principalUsd,
        userId
      );

      db.prepare(
        'INSERT INTO vip_subscriptions (id, user_id, tier, name, principal_usd, daily_rate, duration_days, claimed_days, total_claimed_usd, status, last_claimed_at, started_at) VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0, ?, ?, ?)'
      ).run(
        crypto.randomUUID(),
        userId,
        plan.tier,
        plan.name,
        principalUsd,
        plan.dailyRate,
        plan.durationDays,
        'active',
        now,
        now
      );

      db.prepare(
        'INSERT INTO transactions (id, user_id, type, asset, amount_usd, token_amount, status, note, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)'
      ).run(
        crypto.randomUUID(),
        userId,
        'vip_subscribe',
        'USD',
        principalUsd,
        principalUsd,
        'completed',
        `Activated ${plan.name} ($${plan.minUsd.toFixed(2)} · 50% return -> $${plan.totalReturnAtMin.toFixed(2)})`,
        now
      );
      db.exec('COMMIT');

      const portfolio = buildUserPortfolioPayload(userId);
      res.status(201).json(portfolio);
    } catch {
      try {
        db.exec('ROLLBACK');
      } catch {
        // ignore
      }
      res.status(500).json({ error: 'Could not activate VIP subscription.' });
    }
  });

  app.post('/api/vip/claim/:id', requireAuth, async (req: AuthRequest, res) => {
    const subId = req.params.id;
    const userId = req.user!.id;

    const sub = db
      .prepare('SELECT * FROM vip_subscriptions WHERE id = ? AND user_id = ?')
      .get(subId, userId) as
      | {
          id: string;
          principal_usd: number;
          daily_rate: number;
          duration_days: number;
          claimed_days: number;
          total_claimed_usd: number;
          status: string;
          last_claimed_at: string;
        }
      | undefined;

    if (!sub || sub.status !== 'active') {
      res.status(404).json({ error: 'Active VIP subscription not found.' });
      return;
    }

    const hoursElapsed = (Date.now() - new Date(sub.last_claimed_at).getTime()) / (1000 * 60 * 60);
    const daysToClaim = Math.min(sub.duration_days - sub.claimed_days, Math.floor(hoursElapsed / 24));
    if (daysToClaim < 1) {
      res.status(400).json({ error: 'Next daily return unlocks 24 hours after the previous claim.' });
      return;
    }

    const yieldAmount = Number((sub.principal_usd * sub.daily_rate * daysToClaim).toFixed(2));
    const newClaimedDays = sub.claimed_days + daysToClaim;
    const matured = newClaimedDays >= sub.duration_days;
    const principalReturn = matured ? sub.principal_usd : 0;
    const creditTotal = Number((yieldAmount + principalReturn).toFixed(2));
    const now = new Date().toISOString();

    db.exec('BEGIN IMMEDIATE');
    db.prepare('UPDATE users SET balance_usd = ROUND(balance_usd + ?, 2) WHERE id = ?').run(
      creditTotal,
      userId
    );
    db.prepare(
      'UPDATE vip_subscriptions SET claimed_days = ?, total_claimed_usd = ROUND(total_claimed_usd + ?, 2), status = ?, last_claimed_at = ? WHERE id = ?'
    ).run(newClaimedDays, yieldAmount, matured ? 'matured' : 'active', now, sub.id);

    db.prepare(
      'INSERT INTO transactions (id, user_id, type, asset, amount_usd, token_amount, status, note, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)'
    ).run(
      crypto.randomUUID(),
      userId,
      'vip_claim',
      'USD',
      creditTotal,
      creditTotal,
      'completed',
      matured
        ? `Claimed ${daysToClaim}d yield ($${yieldAmount}) + $${principalReturn} matured principal`
        : `Claimed ${daysToClaim}d VIP return ($${yieldAmount})`,
      now
    );
    db.exec('COMMIT');

    const portfolio = buildUserPortfolioPayload(userId);
    res.json({ claimedUsd: creditTotal, portfolio });
  });

  app.all('/api/*', (_req, res) => {
    res.status(404).json({ error: 'API route not found.' });
  });

  const distDir = path.resolve(process.cwd(), 'dist');
  const publicDir = path.resolve(process.cwd(), 'public');
  if (process.env.NODE_ENV !== 'production') {
    try {
      const { createServer: createViteServer } = await import('vite');
      const vite = await createViteServer({
        server: { middlewareMode: true },
        appType: 'spa',
      });
      app.use(vite.middlewares);
    } catch {
      app.use(express.static(distDir));
      app.use(express.static(publicDir));
      app.get('*', (_req, res) => {
        res.sendFile(path.resolve(distDir, 'index.html'));
      });
    }
  } else {
    app.use(express.static(distDir));
    app.use(express.static(publicDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.resolve(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`NEPTO server running on http://0.0.0.0:${PORT}`);
  });
}

createServer().catch((err) => {
  console.error('Failed to start NEPTO server:', err);
  process.exit(1);
});
