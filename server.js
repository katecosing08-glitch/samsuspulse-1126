import "dotenv/config";
import express from "express";
import path from "path";
import crypto from "crypto";
import fs from "fs/promises";
import { fileURLToPath } from "url";
import pg from "pg";

const { Pool } = pg;

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const DATA_FILE = path.join(__dirname, "data.json");
const DATABASE_URL = String(process.env.DATABASE_URL || "").trim();
const IS_PROD =
  process.env.NODE_ENV === "production" || Boolean(process.env.RENDER);

const DEFAULT_FOUNDER_NAME =
  String(process.env.FOUNDER_NAME || "Samantha Kate Lumbre").trim() ||
  "Samantha Kate Lumbre";
const DEFAULT_FOUNDER_PASSWORD = String(
  process.env.FOUNDER_PASSWORD || "AthnamasEtakErbmul5088"
);
const ADMIN_INVITE_CODE = String(
  process.env.ADMIN_INVITE_CODE || "SAMSUS-ADMIN-2026"
).trim();
const MAX_ADMINS = Math.max(1, Number(process.env.MAX_ADMINS) || 5);
const PIN_TTL_MS = 5 * 60 * 1000;
const SESSION_TTL_MS = 24 * 60 * 60 * 1000;
const MAX_PIN_ATTEMPTS = 5;

app.use(express.json({ limit: "12mb" }));
app.use(express.static(path.join(__dirname, "public")));

const pool = DATABASE_URL
  ? new Pool({
      connectionString: DATABASE_URL,
      ssl: { rejectUnauthorized: false }
    })
  : null;

function formatManilaTimestamp(date = new Date()) {
  return date.toLocaleString("en-US", {
    timeZone: "Asia/Manila",
    year: "numeric",
    month: "numeric",
    day: "numeric",
    hour: "numeric",
    minute: "2-digit",
    second: "2-digit",
    hour12: true
  });
}

function normalizeNameKey(value) {
  return String(value || "").trim().replace(/\s+/g, " ").toLowerCase();
}

function createDefaultStore() {
  const nowStr = formatManilaTimestamp();
  return {
    founderCredentials: {
      name: DEFAULT_FOUNDER_NAME,
      password: DEFAULT_FOUNDER_PASSWORD,
      device: "Founder's Phone",
      updatedAt: nowStr
    },
    users: [
      {
        name: DEFAULT_FOUNDER_NAME,
        role: "Founder",
        device: "Founder's Phone",
        avatar: "👑",
        bio: "Founder of SamsusPulse",
        lastSeen: nowStr
      }
    ],
    admins: [],
    pendingAdminRequests: [],
    passwordChangeRecords: [],
    adminUsageLogs: [],
    loginLogs: [],
    auditLogs: [],
    posts: [
      {
        id: 1,
        author: "Admin",
        role: "Admin",
        avatar: "🛡️",
        bio: "",
        category: "General",
        title: "Welcome to SamsusPulse",
        content: "Express.js backend is active and serving live board updates.",
        attachments: [],
        timestamp: nowStr,
        editedAt: null,
        pinned: false,
        reactions: { heart: 0, fire: 0, clap: 0, laugh: 0 },
        replies: [],
        flags: []
      }
    ]
  };
}

function normalizeAvatarValue(rawAvatar, fallback = "✨") {
  const val = String(rawAvatar || "").trim();
  if (/^data:image\/(png|jpeg|jpg|webp|gif);base64,/i.test(val)) {
    return val.slice(0, 450_000);
  }
  const shortText = val.slice(0, 12);
  return shortText || fallback;
}

function normalizePostAttachments(rawAttachments) {
  if (!Array.isArray(rawAttachments)) return [];
  const allowedPrefixes = [
    "data:image/",
    "data:video/",
    "data:application/pdf",
    "data:text/",
    "data:application/msword",
    "data:application/vnd.openxmlformats-officedocument",
    "data:application/vnd.ms-excel",
    "data:application/zip",
    "data:application/x-zip-compressed"
  ];

  return rawAttachments
    .slice(0, 4)
    .map((item) => {
      if (!item || typeof item !== "object") return null;
      const name = String(item.name || "attachment").trim().slice(0, 180) || "attachment";
      const mimeType = String(item.mimeType || "application/octet-stream")
        .trim()
        .slice(0, 120);
      const kind = ["image", "video", "file"].includes(item.kind) ? item.kind : "file";
      const size = Math.max(0, Number(item.size) || 0);
      const dataUrl = String(item.dataUrl || "").trim();

      const validPrefix = allowedPrefixes.some((p) =>
        dataUrl.toLowerCase().startsWith(p)
      );
      if (!validPrefix || dataUrl.length > 5_200_000) return null;

      return {
        id: item.id || crypto.randomUUID(),
        name,
        mimeType,
        kind,
        size,
        dataUrl
      };
    })
    .filter(Boolean);
}

function normalizeStore(raw) {
  const fallback = createDefaultStore();
  const base = raw && typeof raw === "object" ? raw : {};
  const rawPosts = Array.isArray(base.posts) ? base.posts : fallback.posts;

  return {
    founderCredentials: {
      name:
        String(base.founderCredentials?.name || fallback.founderCredentials.name).trim() ||
        DEFAULT_FOUNDER_NAME,
      password: String(
        base.founderCredentials?.password ?? fallback.founderCredentials.password
      ),
      device: String(base.founderCredentials?.device || "Founder's Phone").trim(),
      updatedAt: String(
        base.founderCredentials?.updatedAt || formatManilaTimestamp()
      )
    },
    users:
      Array.isArray(base.users) && base.users.length > 0
        ? base.users.map((u) => ({
            ...u,
            name: String(u?.name || "Guest").trim() || "Guest",
            role: String(u?.role || "Guest").trim() || "Guest",
            device: String(u?.device || "This Device").trim() || "This Device",
            avatar: normalizeAvatarValue(u?.avatar, "✨"),
            bio: String(u?.bio || "").slice(0, 140),
            lastSeen: String(u?.lastSeen || formatManilaTimestamp())
          }))
        : fallback.users,
    admins: Array.isArray(base.admins) ? base.admins : [],
    pendingAdminRequests: Array.isArray(base.pendingAdminRequests)
      ? base.pendingAdminRequests
      : [],
    passwordChangeRecords: Array.isArray(base.passwordChangeRecords)
      ? base.passwordChangeRecords
      : [],
    adminUsageLogs: Array.isArray(base.adminUsageLogs) ? base.adminUsageLogs : [],
    loginLogs: Array.isArray(base.loginLogs) ? base.loginLogs : [],
    auditLogs: Array.isArray(base.auditLogs) ? base.auditLogs : [],
    posts: rawPosts.map((p, idx) => ({
      ...p,
      id: Number(p?.id) || idx + 1,
      avatar: normalizeAvatarValue(p?.avatar, "✨"),
      bio: String(p?.bio || "").slice(0, 140),
      attachments: normalizePostAttachments(p?.attachments),
      reactions: {
        heart: Number(p?.reactions?.heart) || 0,
        fire: Number(p?.reactions?.fire) || 0,
        clap: Number(p?.reactions?.clap) || 0,
        laugh: Number(p?.reactions?.laugh) || 0
      },
      replies: Array.isArray(p?.replies) ? p.replies : [],
      flags: Array.isArray(p?.flags) ? p.flags : []
    }))
  };
}

async function initDatabaseTable() {
  if (!pool) return;
  await pool.query(`
    CREATE TABLE IF NOT EXISTS samsuspulse_state (
      id INTEGER PRIMARY KEY,
      state_json JSONB NOT NULL,
      updated_at TIMESTAMPTZ DEFAULT NOW()
    )
  `);
}

async function loadInitialStore() {
  if (pool) {
    await initDatabaseTable();
    const res = await pool.query(
      "SELECT state_json FROM samsuspulse_state WHERE id = 1"
    );
    if (res.rows.length > 0 && res.rows[0].state_json) {
      return normalizeStore(res.rows[0].state_json);
    }
    const initial = createDefaultStore();
    await pool.query(
      `INSERT INTO samsuspulse_state (id, state_json, updated_at)
       VALUES (1, $1::jsonb, NOW())
       ON CONFLICT (id) DO NOTHING`,
      [JSON.stringify(initial)]
    );
    return initial;
  }

  try {
    const fileText = await fs.readFile(DATA_FILE, "utf8");
    return normalizeStore(JSON.parse(fileText));
  } catch {
    const initial = createDefaultStore();
    try {
      await fs.writeFile(DATA_FILE, JSON.stringify(initial, null, 2), "utf8");
    } catch {}
    return initial;
  }
}

let store = await loadInitialStore();
globalThis.samsuspulseData = store;

let writeQueue = Promise.resolve();
function persistStore() {
  globalThis.samsuspulseData = store;
  const snapshot = JSON.stringify(store);
  writeQueue = writeQueue
    .then(async () => {
      if (pool) {
        await pool.query(
          `INSERT INTO samsuspulse_state (id, state_json, updated_at)
           VALUES (1, $1::jsonb, NOW())
           ON CONFLICT (id) DO UPDATE
           SET state_json = EXCLUDED.state_json, updated_at = NOW()`,
          [snapshot]
        );
      } else {
        await fs.writeFile(DATA_FILE, JSON.stringify(store, null, 2), "utf8");
      }
    })
    .catch((err) => {
      console.error("Failed to persist store:", err?.message || err);
    });
  return writeQueue;
}

const pendingPins = globalThis.samsuspulsePendingPins || new Map();
globalThis.samsuspulsePendingPins = pendingPins;

const activeSessions = globalThis.activeSessions || new Map();
globalThis.activeSessions = activeSessions;

function getFounderName() {
  return (
    String(store.founderCredentials?.name || DEFAULT_FOUNDER_NAME).trim() ||
    DEFAULT_FOUNDER_NAME
  );
}

function getFounderPassword() {
  return String(store.founderCredentials?.password ?? DEFAULT_FOUNDER_PASSWORD);
}

function parseCookies(req) {
  const header = String(req.headers.cookie || "");
  const out = {};
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) {
      try {
        out[key] = decodeURIComponent(val);
      } catch {
        out[key] = val;
      }
    }
  }
  return out;
}

function extractToken(req) {
  const authHeader = String(req.headers.authorization || "");
  if (authHeader.toLowerCase().startsWith("bearer ")) {
    const t = authHeader.slice(7).trim();
    if (t) return t;
  }
  const cookies = parseCookies(req);
  if (cookies.samsuspulse_token) {
    return cookies.samsuspulse_token;
  }
  return "";
}

function getCurrentUser(req) {
  const token = extractToken(req);
  if (!token || !activeSessions.has(token)) return null;
  const sessionEntry = activeSessions.get(token);
  if (!sessionEntry || typeof sessionEntry !== "object") {
    activeSessions.delete(token);
    return null;
  }
  if (sessionEntry.expiresAt && Date.now() > sessionEntry.expiresAt) {
    activeSessions.delete(token);
    return null;
  }
  return sessionEntry.user || null;
}

function requireAuth(req, res, next) {
  const user = getCurrentUser(req);
  if (!user) {
    return res.status(401).json({ error: "Sign in required." });
  }
  req.currentUser = user;
  return next();
}

function requireFounder(req, res, next) {
  const user = getCurrentUser(req);
  if (!user) {
    return res.status(401).json({ error: "Authentication required." });
  }
  if (String(user.role || "").trim().toLowerCase() !== "founder") {
    return res.status(403).json({ error: "Founder access only." });
  }
  req.currentUser = user;
  return next();
}

function isAdminOrFounder(user) {
  const role = String(user?.role || "").trim().toLowerCase();
  return role === "admin" || role === "founder";
}

function appendLoginLog(entry) {
  store.loginLogs.unshift({
    id: crypto.randomUUID(),
    timestamp: formatManilaTimestamp(),
    ...entry
  });
  if (store.loginLogs.length > 200) store.loginLogs.length = 200;
}

function appendAuditLog(entry) {
  store.auditLogs.unshift({
    id: crypto.randomUUID(),
    timestamp: formatManilaTimestamp(),
    ...entry
  });
  if (store.auditLogs.length > 200) store.auditLogs.length = 200;
}

function hasDeviceMismatch(expectedDevice, incomingDevice) {
  const expected = String(expectedDevice || "").trim();
  const incoming = String(incomingDevice || "").trim();
  if (!expected || !incoming) return false;
  return expected.toLowerCase() !== incoming.toLowerCase();
}

function upsertRegisteredUser({ name, role, device, avatar, bio }) {
  const now = formatManilaTimestamp();
  const cleanName = String(name || "Guest").trim() || "Guest";
  const cleanRole = String(role || "Guest").trim() || "Guest";
  const cleanDevice = String(device || "This Device").trim() || "This Device";
  const defaultRoleAvatar =
    cleanRole.toLowerCase() === "founder"
      ? "👑"
      : cleanRole.toLowerCase() === "admin"
        ? "🛡️"
        : "✨";
  const hasExplicitAvatar = Boolean(String(avatar || "").trim());
  const cleanAvatar = normalizeAvatarValue(avatar, defaultRoleAvatar);

  const existing = store.users.find(
    (u) =>
      normalizeNameKey(u.name) === normalizeNameKey(cleanName) &&
      String(u.role || "").toLowerCase() === cleanRole.toLowerCase()
  );

  if (existing) {
    existing.name = cleanName;
    if (!existing.device) {
      existing.device = cleanDevice;
    }
    existing.lastSeen = now;
    if (hasExplicitAvatar) existing.avatar = cleanAvatar;
    else if (!existing.avatar) existing.avatar = defaultRoleAvatar;
    if (typeof bio === "string") existing.bio = bio;
    return existing;
  }

  const record = {
    name: cleanName,
    role: cleanRole,
    device: cleanDevice,
    avatar: cleanAvatar,
    bio: bio || "",
    lastSeen: now
  };
  store.users.unshift(record);
  return record;
}

app.get("/publisher.html", (req, res) => {
  const user = getCurrentUser(req);
  if (!user || String(user.role || "").trim().toLowerCase() === "guest") {
    return res.redirect("/index.html");
  }
  return res.sendFile(path.join(__dirname, "public", "publisher.html"));
});

app.get("/founder.html", (req, res) => {
  const user = getCurrentUser(req);
  if (user && String(user.role || "").trim().toLowerCase() !== "founder") {
    return res.redirect("/index.html");
  }
  return res.sendFile(path.join(__dirname, "public", "founder.html"));
});

app.get("/api/auth/me", (req, res) => {
  const user = getCurrentUser(req);
  if (!user) {
    return res.json({ authenticated: false, user: null });
  }
  const reg = store.users.find(
    (u) =>
      normalizeNameKey(u.name) === normalizeNameKey(user.name) &&
      String(u.role || "").toLowerCase() === String(user.role || "").toLowerCase()
  );
  const resolvedUser = {
    ...user,
    avatar: normalizeAvatarValue(reg?.avatar || user.avatar, "✨"),
    bio: typeof reg?.bio === "string" ? reg.bio : String(user.bio || "")
  };
  user.avatar = resolvedUser.avatar;
  user.bio = resolvedUser.bio;
  return res.json({ authenticated: true, user: resolvedUser });
});

app.post("/api/auth/request-pin", async (req, res) => {
  const role = String(req.body?.role || "Member").trim();
  const rawName = String(req.body?.name || "").trim();
  const device = String(req.body?.device || "").trim();
  const adminPassword = String(req.body?.adminPassword || "");
  const inviteCode = String(req.body?.inviteCode || "").trim();
  const founderName = getFounderName();
  const founderPassword = getFounderPassword();

  if (!device) {
    return res.status(400).json({ error: "Unique device name is required." });
  }

  const normalizedIncomingName = normalizeNameKey(rawName || "Guest");
  const conflictingDeviceUser = store.users.find(
    (u) =>
      String(u.device || "").trim().toLowerCase() === device.toLowerCase() &&
      normalizeNameKey(u.name) !== normalizedIncomingName &&
      String(u.role || "").toLowerCase() !== "guest"
  );
  if (conflictingDeviceUser) {
    return res.status(409).json({
      error: `Device "${device}" is already registered to ${conflictingDeviceUser.name}. Use your own unique device name.`
    });
  }

  if (role === "Founder") {
    if (!rawName || normalizeNameKey(rawName) !== normalizeNameKey(founderName)) {
      return res.status(403).json({
        error: "Founder name is incorrect."
      });
    }
    if (!adminPassword || adminPassword !== founderPassword) {
      return res.status(401).json({ error: "Founder password is incorrect." });
    }

    const founderUser = store.users.find(
      (u) => String(u.role || "").toLowerCase() === "founder"
    );
    const boundDevice = store.founderCredentials?.device || founderUser?.device || "";
    if (hasDeviceMismatch(boundDevice, device)) {
      return res.status(403).json({
        error:
          "Device mismatch: ERROR! YOU ARE NOT THE FOUNDER! STOP TRYING TO IMPERSONATE THE FOUNDER!!."
      });
    }
  } else if (role === "Admin") {
    if (!rawName) {
      return res.status(400).json({ error: "Admin Display name is required." });
    }
    if (!adminPassword || adminPassword.length < 4) {
      return res.status(400).json({
        error: "Personal Admin password must be at least 4 characters."
      });
    }

    const existingAdmin = store.admins.find(
      (a) => normalizeNameKey(a.name) === normalizeNameKey(rawName)
    );

    if (existingAdmin) {
      if (existingAdmin.password && existingAdmin.password !== adminPassword) {
        return res.status(401).json({ error: "Personal Admin password does not match." });
      }
      if (hasDeviceMismatch(existingAdmin.device, device)) {
        return res.status(403).json({
          error: `Device mismatch: Admin "${existingAdmin.name}" must use registered device "${existingAdmin.device}".`
        });
      }
      if (
        existingAdmin.password &&
        existingAdmin.password === adminPassword &&
        req.body?.updatePassword
      ) {
        store.passwordChangeRecords.unshift({
          id: crypto.randomUUID(),
          adminName: existingAdmin.name,
          device,
          timestamp: formatManilaTimestamp()
        });
      }
      existingAdmin.updatedAt = formatManilaTimestamp();
    } else {
      if (store.admins.length >= MAX_ADMINS) {
        return res.status(400).json({ error: `Maximum of ${MAX_ADMINS} Admins reached.` });
      }
      if (!inviteCode || inviteCode !== ADMIN_INVITE_CODE) {
        const existingPendingIdx = store.pendingAdminRequests.findIndex(
          (r) => normalizeNameKey(r.name) === normalizeNameKey(rawName)
        );
        const pendingEntry = {
          id:
            existingPendingIdx >= 0
              ? store.pendingAdminRequests[existingPendingIdx].id
              : crypto.randomUUID(),
          name: rawName,
          device,
          adminPassword,
          timestamp: formatManilaTimestamp()
        };
        if (existingPendingIdx >= 0) {
          store.pendingAdminRequests[existingPendingIdx] = pendingEntry;
        } else {
          store.pendingAdminRequests.unshift(pendingEntry);
        }
        await persistStore();
        return res.status(202).json({
          pendingApproval: true,
          message: "Admin registration request sent to the Founder for approval."
        });
      }

      store.admins.push({
        id: crypto.randomUUID(),
        name: rawName,
        device,
        password: adminPassword,
        updatedAt: formatManilaTimestamp()
      });
    }
  } else if (role === "Member") {
    if (rawName) {
      const existingMember = store.users.find(
        (u) =>
          String(u.role || "").toLowerCase() === "member" &&
          normalizeNameKey(u.name) === normalizeNameKey(rawName)
      );
      if (existingMember && hasDeviceMismatch(existingMember.device, device)) {
        return res.status(403).json({
          error: `Device mismatch: Member "${existingMember.name}" must sign in using registered device "${existingMember.device}".`
        });
      }
    }
  } else if (role !== "Guest") {
    return res.status(400).json({ error: "Unsupported role." });
  }

  const effectiveName =
    role === "Founder"
      ? founderName
      : rawName || (role === "Guest" ? "Guest" : "Member");
  const pin = String(crypto.randomInt(100000, 1000000));
  const requestId = crypto.randomUUID();

  pendingPins.set(requestId, {
    requestId,
    pin,
    role,
    name: effectiveName,
    device,
    attempts: 0,
    expiresAt: Date.now() + PIN_TTL_MS
  });

  appendLoginLog({
    name: effectiveName,
    role,
    device,
    event: "PIN_REQUESTED"
  });
  await persistStore();

  return res.json({
    requestId,
    message: `6-digit PIN generated for ${effectiveName} (${role}).`,
    deviceAlert: {
      pin,
      name: effectiveName,
      role,
      device,
      expiresInMinutes: Math.round(PIN_TTL_MS / 60000)
    }
  });
});

app.post("/api/auth/verify-pin", async (req, res) => {
  const requestId = String(req.body?.requestId || "").trim();
  const pin = String(req.body?.pin || "").trim();

  if (!requestId || !/^\d{6}$/.test(pin)) {
    return res.status(400).json({ error: "Valid request ID and 6-digit PIN are required." });
  }

  const entry = pendingPins.get(requestId);
  if (!entry) {
    return res.status(404).json({ error: "PIN request not found or expired." });
  }

  if (Date.now() > entry.expiresAt) {
    pendingPins.delete(requestId);
    return res.status(410).json({ error: "6-digit PIN has expired. Request a new PIN." });
  }

  if (entry.attempts >= MAX_PIN_ATTEMPTS) {
    pendingPins.delete(requestId);
    return res.status(429).json({ error: "Too many failed attempts. Request a new PIN." });
  }

  if (entry.pin !== pin) {
    entry.attempts += 1;
    return res.status(401).json({
      error: `Invalid PIN. ${MAX_PIN_ATTEMPTS - entry.attempts} attempt(s) remaining.`
    });
  }

  pendingPins.delete(requestId);

  const registered = upsertRegisteredUser({
    name: entry.name,
    role: entry.role,
    device: entry.device
  });

  if (String(entry.role).toLowerCase() === "founder" && !store.founderCredentials.device) {
    store.founderCredentials.device = registered.device;
  }

  const userSession = {
    name: registered.name,
    role: registered.role,
    device: registered.device,
    avatar: normalizeAvatarValue(registered.avatar, "✨"),
    bio: registered.bio
  };

  const token = crypto.randomBytes(24).toString("hex");
  activeSessions.set(token, {
    user: userSession,
    expiresAt: Date.now() + SESSION_TTL_MS
  });

  if (String(entry.role).toLowerCase() === "admin") {
    store.adminUsageLogs.unshift({
      id: crypto.randomUUID(),
      name: entry.name,
      device: entry.device,
      timestamp: formatManilaTimestamp()
    });
    if (store.adminUsageLogs.length > 200) store.adminUsageLogs.length = 200;
  }

  appendLoginLog({
    name: entry.name,
    role: entry.role,
    device: entry.device,
    event: "LOGIN_VERIFIED"
  });
  await persistStore();

  res.cookie("samsuspulse_token", token, {
    httpOnly: true,
    sameSite: "lax",
    secure: IS_PROD,
    maxAge: SESSION_TTL_MS,
    path: "/"
  });

  return res.json({
    ok: true,
    token,
    user: userSession
  });
});

app.patch("/api/auth/profile", requireAuth, async (req, res) => {
  const bio = String(req.body?.bio || "").trim().slice(0, 140);
  const user = req.currentUser;
  const nextAvatar = normalizeAvatarValue(req.body?.avatar, user.avatar || "✨");

  user.avatar = nextAvatar;
  user.bio = bio;

  const reg = store.users.find(
    (u) =>
      normalizeNameKey(u.name) === normalizeNameKey(user.name) &&
      String(u.role || "").toLowerCase() === String(user.role || "").toLowerCase()
  );
  if (reg) {
    reg.avatar = user.avatar;
    reg.bio = user.bio;
  }

  for (const post of store.posts) {
    if (normalizeNameKey(post.author) === normalizeNameKey(user.name)) {
      post.avatar = user.avatar;
      post.bio = user.bio;
    }
  }

  await persistStore();
  return res.json({ ok: true, user });
});

app.post("/api/auth/logout", (req, res) => {
  const token = extractToken(req);
  if (token) activeSessions.delete(token);
  res.clearCookie("samsuspulse_token", {
    path: "/",
    sameSite: "lax",
    secure: IS_PROD
  });
  return res.json({ ok: true });
});

app.get("/api/founder/overview", requireFounder, (req, res) => {
  return res.json({
    founderName: getFounderName(),
    founderPassword: getFounderPassword(),
    founderDevice: store.founderCredentials?.device || "",
    maxAdmins: MAX_ADMINS,
    users: store.users,
    admins: store.admins,
    pendingAdminRequests: store.pendingAdminRequests,
    passwordChangeRecords: store.passwordChangeRecords,
    adminUsageLogs: store.adminUsageLogs,
    loginLogs: store.loginLogs
  });
});

app.patch("/api/founder/profile", requireFounder, async (req, res) => {
  const nextName = String(req.body?.founderName ?? getFounderName()).trim();
  const nextPassword = String(req.body?.founderPassword ?? getFounderPassword()).trim();

  if (!nextName || nextName.length < 2) {
    return res.status(400).json({ error: "Founder name must be at least 2 characters." });
  }
  if (!nextPassword || nextPassword.length < 6) {
    return res.status(400).json({
      error: "Founder password must be at least 6 characters."
    });
  }

  const previousName = getFounderName();
  const now = formatManilaTimestamp();

  store.founderCredentials = {
    ...store.founderCredentials,
    name: nextName,
    password: nextPassword,
    updatedAt: now
  };

  const founderUser = store.users.find(
    (u) => String(u.role || "").toLowerCase() === "founder"
  );
  if (founderUser) {
    founderUser.name = nextName;
    founderUser.lastSeen = now;
  }

  for (const sessionEntry of activeSessions.values()) {
    if (
      sessionEntry?.user &&
      String(sessionEntry.user.role || "").toLowerCase() === "founder"
    ) {
      sessionEntry.user.name = nextName;
    }
  }
  req.currentUser.name = nextName;

  appendAuditLog({
    actor: nextName,
    role: "Founder",
    action: `Updated Founder credentials (Name: "${previousName}" -> "${nextName}", Password updated)`
  });
  await persistStore();

  return res.json({
    ok: true,
    message: "Founder name and password updated.",
    founderName: nextName,
    user: req.currentUser
  });
});

app.post("/api/founder/admin-requests/:requestId/approve", requireFounder, async (req, res) => {
  if (store.admins.length >= MAX_ADMINS) {
    return res.status(400).json({ error: `Maximum of ${MAX_ADMINS} Admins already reached.` });
  }

  const reqId = String(req.params.requestId || "");
  const idx = store.pendingAdminRequests.findIndex((r) => String(r.id) === reqId);
  if (idx === -1) {
    return res.status(404).json({ error: "Pending Admin request not found." });
  }

  const [approvedReq] = store.pendingAdminRequests.splice(idx, 1);
  const now = formatManilaTimestamp();

  const newAdmin = {
    id: approvedReq.id || crypto.randomUUID(),
    name: approvedReq.name,
    device: approvedReq.device,
    password: approvedReq.adminPassword || "",
    approvedBy: getFounderName(),
    updatedAt: now
  };
  store.admins.push(newAdmin);

  upsertRegisteredUser({
    name: approvedReq.name,
    role: "Admin",
    device: approvedReq.device,
    avatar: "🛡️"
  });

  appendAuditLog({
    actor: getFounderName(),
    role: "Founder",
    action: `Approved Admin "${approvedReq.name}" (${approvedReq.device})`
  });
  await persistStore();

  return res.json({
    ok: true,
    message: `Approved Admin "${approvedReq.name}" on device "${approvedReq.device}".`,
    admin: newAdmin
  });
});

app.post("/api/founder/admin-requests/:requestId/reject", requireFounder, async (req, res) => {
  const reqId = String(req.params.requestId || "");
  const idx = store.pendingAdminRequests.findIndex((r) => String(r.id) === reqId);
  if (idx === -1) {
    return res.status(404).json({ error: "Pending Admin request not found." });
  }

  const [rejectedReq] = store.pendingAdminRequests.splice(idx, 1);

  appendAuditLog({
    actor: getFounderName(),
    role: "Founder",
    action: `Rejected Admin request from "${rejectedReq.name}" (${rejectedReq.device})`
  });
  await persistStore();

  return res.json({
    ok: true,
    message: `Rejected Admin request from "${rejectedReq.name}".`
  });
});

app.patch("/api/founder/admins/:adminId/password", requireFounder, async (req, res) => {
  const adminId = String(req.params.adminId || "");
  const nextPassword = String(req.body?.password || "").trim();

  if (nextPassword.length < 4) {
    return res.status(400).json({
      error: "Personal Admin password must be at least 4 characters."
    });
  }

  const admin = store.admins.find((a) => String(a.id) === adminId);
  if (!admin) {
    return res.status(404).json({ error: "Registered Admin not found." });
  }

  const now = formatManilaTimestamp();
  admin.password = nextPassword;
  admin.updatedAt = now;

  store.passwordChangeRecords.unshift({
    id: crypto.randomUUID(),
    adminName: admin.name,
    device: admin.device || "Founder Reset",
    timestamp: now
  });
  if (store.passwordChangeRecords.length > 200) store.passwordChangeRecords.length = 200;

  appendAuditLog({
    actor: getFounderName(),
    role: "Founder",
    action: `Reset personal password for Admin "${admin.name}"`
  });
  await persistStore();

  return res.json({
    ok: true,
    message: `Updated personal password for Admin "${admin.name}".`
  });
});

app.delete("/api/founder/admins/:adminId", requireFounder, async (req, res) => {
  const adminId = String(req.params.adminId || "");
  const idx = store.admins.findIndex((a) => String(a.id) === adminId);
  if (idx === -1) {
    return res.status(404).json({ error: "Registered Admin not found." });
  }

  const [removedAdmin] = store.admins.splice(idx, 1);

  for (const [token, sessionEntry] of activeSessions.entries()) {
    if (
      sessionEntry?.user &&
      String(sessionEntry.user.role || "").toLowerCase() === "admin" &&
      normalizeNameKey(sessionEntry.user.name) === normalizeNameKey(removedAdmin.name)
    ) {
      activeSessions.delete(token);
    }
  }

  appendAuditLog({
    actor: getFounderName(),
    role: "Founder",
    action: `Removed Admin "${removedAdmin.name}" (${removedAdmin.device || "N/A"})`
  });
  await persistStore();

  return res.json({
    ok: true,
    message: `Removed Admin "${removedAdmin.name}".`
  });
});

app.get("/api/posts", (req, res) => {
  const sorted = [...store.posts].sort((a, b) => {
    if (Boolean(b.pinned) !== Boolean(a.pinned)) {
      return Number(Boolean(b.pinned)) - Number(Boolean(a.pinned));
    }
    return Number(b.id) - Number(a.id);
  });
  return res.json({ posts: sorted });
});

app.post("/api/posts", requireAuth, async (req, res) => {
  const user = req.currentUser;
  if (String(user.role || "").toLowerCase() === "guest") {
    return res.status(403).json({ error: "Guests cannot publish posts." });
  }

  const category = String(req.body?.category || "General").trim() || "General";
  const title = String(req.body?.title || "").trim().slice(0, 140);
  const content = String(req.body?.content || "").trim().slice(0, 4000);
  const wantsPin = Boolean(req.body?.pinned) && isAdminOrFounder(user);
  const attachments = normalizePostAttachments(req.body?.attachments);

  if (!title || !content) {
    return res.status(400).json({ error: "Title and message are required." });
  }

  const reg = store.users.find(
    (u) =>
      normalizeNameKey(u.name) === normalizeNameKey(user.name) &&
      String(u.role || "").toLowerCase() === String(user.role || "").toLowerCase()
  );
  const currentAvatar = normalizeAvatarValue(
    reg?.avatar || user.avatar,
    isAdminOrFounder(user) ? "🛡️" : "✨"
  );
  const currentBio =
    typeof reg?.bio === "string" ? reg.bio : String(user.bio || "").slice(0, 140);

  const nextId =
    store.posts.reduce((max, p) => Math.max(max, Number(p.id) || 0), 0) + 1;
  const nowStr = formatManilaTimestamp();
  const post = {
    id: nextId,
    author: user.name,
    role: user.role,
    avatar: currentAvatar,
    bio: currentBio,
    category,
    title,
    content,
    attachments,
    timestamp: nowStr,
    editedAt: null,
    pinned: wantsPin,
    reactions: { heart: 0, fire: 0, clap: 0, laugh: 0 },
    replies: [],
    flags: []
  };

  store.posts.unshift(post);
  appendAuditLog({
    actor: user.name,
    role: user.role,
    action: `Published post #${post.id}: "${post.title}"${wantsPin ? " (Pinned)" : ""}${
      attachments.length ? ` [${attachments.length} attachment(s)]` : ""
    }`
  });
  await persistStore();

  return res.status(201).json({ ok: true, post });
});

app.patch("/api/posts/:id", requireAuth, async (req, res) => {
  const postId = Number(req.params.id);
  const post = store.posts.find((p) => Number(p.id) === postId);
  if (!post) return res.status(404).json({ error: "Post not found." });

  const user = req.currentUser;
  const isOwner = normalizeNameKey(post.author) === normalizeNameKey(user.name);
  if (!isOwner && !isAdminOrFounder(user)) {
    return res.status(403).json({ error: "Not authorized to edit this post." });
  }

  const title = String(req.body?.title ?? post.title).trim().slice(0, 140);
  const content = String(req.body?.content ?? post.content).trim().slice(0, 4000);
  const category = String(req.body?.category ?? post.category).trim() || post.category;

  if (!title || !content) {
    return res.status(400).json({ error: "Title and message cannot be empty." });
  }

  post.title = title;
  post.content = content;
  post.category = category;
  if (Array.isArray(req.body?.attachments)) {
    post.attachments = normalizePostAttachments(req.body.attachments);
  }
  post.editedAt = formatManilaTimestamp();
  await persistStore();

  return res.json({ ok: true, post });
});

app.delete("/api/posts/:id", requireAuth, async (req, res) => {
  const postId = Number(req.params.id);
  const idx = store.posts.findIndex((p) => Number(p.id) === postId);
  if (idx === -1) return res.status(404).json({ error: "Post not found." });

  const post = store.posts[idx];
  const user = req.currentUser;
  const isOwner = normalizeNameKey(post.author) === normalizeNameKey(user.name);
  if (!isOwner && !isAdminOrFounder(user)) {
    return res.status(403).json({ error: "Not authorized to delete this post." });
  }

  store.posts.splice(idx, 1);
  appendAuditLog({
    actor: user.name,
    role: user.role,
    action: `Deleted post #${postId}: "${post.title}"`
  });
  await persistStore();

  return res.json({ ok: true });
});

app.patch("/api/posts/:id/pin", requireAuth, async (req, res) => {
  if (!isAdminOrFounder(req.currentUser)) {
    return res.status(403).json({ error: "Only Admins or Founder can pin posts." });
  }
  const postId = Number(req.params.id);
  const post = store.posts.find((p) => Number(p.id) === postId);
  if (!post) return res.status(404).json({ error: "Post not found." });

  post.pinned = !Boolean(post.pinned);
  await persistStore();
  return res.json({ ok: true, post });
});

app.post("/api/posts/:id/react", async (req, res) => {
  const postId = Number(req.params.id);
  const post = store.posts.find((p) => Number(p.id) === postId);
  if (!post) return res.status(404).json({ error: "Post not found." });

  const key = String(req.body?.reaction || "");
  const allowed = ["heart", "fire", "clap", "laugh"];
  if (!allowed.includes(key)) {
    return res.status(400).json({ error: "Invalid reaction type." });
  }

  post.reactions = post.reactions || { heart: 0, fire: 0, clap: 0, laugh: 0 };
  post.reactions[key] = (Number(post.reactions[key]) || 0) + 1;
  await persistStore();

  return res.json({ ok: true, reactions: post.reactions });
});

app.post("/api/posts/:id/replies", requireAuth, async (req, res) => {
  const user = req.currentUser;
  if (String(user.role || "").toLowerCase() === "guest") {
    return res.status(403).json({ error: "Guests cannot reply." });
  }

  const postId = Number(req.params.id);
  const post = store.posts.find((p) => Number(p.id) === postId);
  if (!post) return res.status(404).json({ error: "Post not found." });

  const text = String(req.body?.text || "").trim().slice(0, 600);
  if (!text) return res.status(400).json({ error: "Reply text is required." });

  post.replies = Array.isArray(post.replies) ? post.replies : [];
  post.replies.push({
    id: crypto.randomUUID(),
    author: user.name,
    role: user.role,
    text,
    timestamp: formatManilaTimestamp()
  });
  await persistStore();

  return res.status(201).json({ ok: true, replies: post.replies });
});

app.post("/api/posts/:id/flag", async (req, res) => {
  const postId = Number(req.params.id);
  const post = store.posts.find((p) => Number(p.id) === postId);
  if (!post) return res.status(404).json({ error: "Post not found." });

  const reason = String(req.body?.reason || "Flagged for review").trim().slice(0, 240);
  const user = getCurrentUser(req);
  post.flags = Array.isArray(post.flags) ? post.flags : [];
  post.flags.push({
    id: crypto.randomUUID(),
    by: user?.name || "Guest",
    reason,
    timestamp: formatManilaTimestamp()
  });
  await persistStore();

  return res.json({ ok: true, flags: post.flags });
});

app.delete("/api/posts/:id/flags", requireAuth, async (req, res) => {
  if (!isAdminOrFounder(req.currentUser)) {
    return res.status(403).json({ error: "Only Admins or Founder can clear flags." });
  }
  const postId = Number(req.params.id);
  const post = store.posts.find((p) => Number(p.id) === postId);
  if (!post) return res.status(404).json({ error: "Post not found." });

  post.flags = [];
  await persistStore();
  return res.json({ ok: true });
});

app.get("/", (req, res) => {
  return res.sendFile(path.join(__dirname, "public", "login.html"));
});

app.listen(PORT, () => {
  console.log(`SamsusPulse server running on port ${PORT}`);
});
