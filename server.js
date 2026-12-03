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
const PORT = process.env.PORT || 3000;
const DATA_FILE = path.join(__dirname, "data.json");
const DATABASE_URL = String(process.env.DATABASE_URL || "").trim();

const DEFAULT_FOUNDER_NAME = process.env.FOUNDER_NAME || "Samantha Kate Lumbre";
const DEFAULT_FOUNDER_PASSWORD = process.env.FOUNDER_PASSWORD || "SamsusFounder2026!";
const ADMIN_INVITE_CODE = process.env.ADMIN_INVITE_CODE || "SAMSUS-ADMIN-2026";
const MAX_ADMINS = Number(process.env.MAX_ADMINS || 5);
const PIN_TTL_MS = 5 * 60 * 1000;
const MAX_PIN_ATTEMPTS = 5;

app.use(express.json());
app.use(express.static(path.join(__dirname, "public")));

const pool = DATABASE_URL
  ? new Pool({
      connectionString: DATABASE_URL,
      ssl: { rejectUnauthorized: false }
    })
  : null;

function createDefaultStore() {
  return {
    founderCredentials: {
      name: DEFAULT_FOUNDER_NAME,
      password: DEFAULT_FOUNDER_PASSWORD,
      device: "Founder's Phone",
      updatedAt: new Date().toLocaleString()
    },
    users: [
      {
        name: DEFAULT_FOUNDER_NAME,
        role: "Founder",
        device: "Founder's Phone",
        avatar: "👑",
        bio: "Founder of SamsusPulse",
        lastSeen: new Date().toLocaleString()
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
        timestamp: new Date().toLocaleString(),
        editedAt: null,
        pinned: false,
        reactions: { heart: 0, fire: 0, clap: 0, laugh: 0 },
        replies: [],
        flags: []
      }
    ]
  };
}

function normalizeStore(raw) {
  const fallback = createDefaultStore();
  const base = raw && typeof raw === "object" ? raw : {};
  return {
    founderCredentials: {
      name:
        String(base.founderCredentials?.name || fallback.founderCredentials.name).trim() ||
        DEFAULT_FOUNDER_NAME,
      password: String(
        base.founderCredentials?.password || fallback.founderCredentials.password
      ),
      device: String(base.founderCredentials?.device || "Founder's Phone").trim(),
      updatedAt: String(base.founderCredentials?.updatedAt || new Date().toLocaleString())
    },
    users: Array.isArray(base.users) && base.users.length > 0 ? base.users : fallback.users,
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
    posts: Array.isArray(base.posts) ? base.posts : fallback.posts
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
    return createDefaultStore();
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
  return String(store.founderCredentials?.password || DEFAULT_FOUNDER_PASSWORD);
}

function parseCookies(req) {
  const header = String(req.headers.cookie || "");
  const out = {};
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) out[key] = decodeURIComponent(val);
  }
  return out;
}

function extractToken(req) {
  const authHeader = String(req.headers.authorization || "");
  if (authHeader.startsWith("Bearer ")) {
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
  if (token && activeSessions.has(token)) {
    return activeSessions.get(token);
  }
  return null;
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
    timestamp: new Date().toLocaleString(),
    ...entry
  });
  if (store.loginLogs.length > 200) store.loginLogs.length = 200;
}

function appendAuditLog(entry) {
  store.auditLogs.unshift({
    id: crypto.randomUUID(),
    timestamp: new Date().toLocaleString(),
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
  const now = new Date().toLocaleString();
  const cleanName = String(name || "Guest").trim() || "Guest";
  const cleanRole = String(role || "Guest").trim() || "Guest";
  const cleanDevice = String(device || "This Device").trim() || "This Device";

  const existing = store.users.find(
    (u) =>
      String(u.name || "").toLowerCase() === cleanName.toLowerCase() &&
      String(u.role || "").toLowerCase() === cleanRole.toLowerCase()
  );

  if (existing) {
    if (!existing.device) {
      existing.device = cleanDevice;
    }
    existing.lastSeen = now;
    if (avatar) existing.avatar = avatar;
    if (typeof bio === "string") existing.bio = bio;
    return existing;
  }

  const record = {
    name: cleanName,
    role: cleanRole,
    device: cleanDevice,
    avatar:
      avatar ||
      (cleanRole.toLowerCase() === "founder"
        ? "👑"
        : cleanRole.toLowerCase() === "admin"
          ? "🛡️"
          : "✨"),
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
  return res.json({ authenticated: true, user });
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

  const conflictingDeviceUser = store.users.find(
    (u) =>
      String(u.device || "").toLowerCase() === device.toLowerCase() &&
      String(u.name || "").toLowerCase() !== (rawName || "Guest").toLowerCase()
  );
  if (conflictingDeviceUser) {
    return res.status(409).json({
      error: `Device "${device}" is already registered to ${conflictingDeviceUser.name}. Use your own unique device name.`
    });
  }

  if (role === "Founder") {
    if (!rawName || rawName !== founderName) {
      return res.status(403).json({
        error: "Founder name is incorrect."
      });
    }
    if (!adminPassword || adminPassword !== founderPassword) {
      return res.status(401).json({ error: "Special Founder password is incorrect." });
    }

    const founderUser = store.users.find(
      (u) => String(u.role || "").toLowerCase() === "founder"
    );
    const boundDevice = store.founderCredentials?.device || founderUser?.device || "";
    if (hasDeviceMismatch(boundDevice, device)) {
      return res.status(403).json({
        error: `Device mismatch:  ERROR! YOU ARE NOT THE FOUNDER! STOP TRYING TO IMPERSONATE THE FOUNDER!!.`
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
      (a) => String(a.name || "").toLowerCase() === rawName.toLowerCase()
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
          timestamp: new Date().toLocaleString()
        });
      }
      existingAdmin.updatedAt = new Date().toLocaleString();
    } else {
      if (store.admins.length >= MAX_ADMINS) {
        return res.status(400).json({ error: `Maximum of ${MAX_ADMINS} Admins reached.` });
      }
      if (!inviteCode || inviteCode !== ADMIN_INVITE_CODE) {
        const alreadyPending = store.pendingAdminRequests.find(
          (r) => String(r.name || "").toLowerCase() === rawName.toLowerCase()
        );
        if (!alreadyPending) {
          store.pendingAdminRequests.unshift({
            id: crypto.randomUUID(),
            name: rawName,
            device,
            adminPassword,
            timestamp: new Date().toLocaleString()
          });
          await persistStore();
        }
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
        updatedAt: new Date().toLocaleString()
      });
    }
  } else if (role === "Member") {
    if (rawName) {
      const existingMember = store.users.find(
        (u) =>
          String(u.role || "").toLowerCase() === "member" &&
          String(u.name || "").toLowerCase() === rawName.toLowerCase()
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
    role === "Founder" ? founderName : rawName || (role === "Guest" ? "Guest" : "Member");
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
    avatar: registered.avatar,
    bio: registered.bio
  };

  const token = crypto.randomBytes(24).toString("hex");
  activeSessions.set(token, userSession);

  if (String(entry.role).toLowerCase() === "admin") {
    store.adminUsageLogs.unshift({
      id: crypto.randomUUID(),
      name: entry.name,
      device: entry.device,
      timestamp: new Date().toLocaleString()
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
    path: "/"
  });

  return res.json({
    ok: true,
    token,
    user: userSession
  });
});

app.patch("/api/auth/profile", requireAuth, async (req, res) => {
  const avatar = String(req.body?.avatar || "").trim().slice(0, 8);
  const bio = String(req.body?.bio || "").trim().slice(0, 140);
  const user = req.currentUser;

  if (avatar) user.avatar = avatar;
  user.bio = bio;

  const reg = store.users.find(
    (u) =>
      String(u.name || "").toLowerCase() === String(user.name || "").toLowerCase() &&
      String(u.role || "").toLowerCase() === String(user.role || "").toLowerCase()
  );
  if (reg) {
    reg.avatar = user.avatar;
    reg.bio = user.bio;
  }

  await persistStore();
  return res.json({ ok: true, user });
});

app.post("/api/auth/logout", (req, res) => {
  const token = extractToken(req);
  if (token) activeSessions.delete(token);
  res.clearCookie("samsuspulse_token", { path: "/" });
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
  const now = new Date().toLocaleString();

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

  for (const sessionUser of activeSessions.values()) {
    if (String(sessionUser.role || "").toLowerCase() === "founder") {
      sessionUser.name = nextName;
    }
  }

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
  const now = new Date().toLocaleString();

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

  const now = new Date().toLocaleString();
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

  if (!title || !content) {
    return res.status(400).json({ error: "Title and message are required." });
  }

  const nextId = store.posts.reduce((max, p) => Math.max(max, Number(p.id) || 0), 0) + 1;
  const post = {
    id: nextId,
    author: user.name,
    role: user.role,
    avatar: user.avatar || (isAdminOrFounder(user) ? "🛡️" : "✨"),
    bio: user.bio || "",
    category,
    title,
    content,
    timestamp: new Date().toLocaleString(),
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
    action: `Published post #${post.id}: "${post.title}"${wantsPin ? " (Pinned)" : ""}`
  });
  await persistStore();

  return res.status(201).json({ ok: true, post });
});

app.patch("/api/posts/:id", requireAuth, async (req, res) => {
  const postId = Number(req.params.id);
  const post = store.posts.find((p) => Number(p.id) === postId);
  if (!post) return res.status(404).json({ error: "Post not found." });

  const user = req.currentUser;
  const isOwner =
    String(post.author || "").toLowerCase() === String(user.name || "").toLowerCase();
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
  post.editedAt = new Date().toLocaleString();
  await persistStore();

  return res.json({ ok: true, post });
});

app.delete("/api/posts/:id", requireAuth, async (req, res) => {
  const postId = Number(req.params.id);
  const idx = store.posts.findIndex((p) => Number(p.id) === postId);
  if (idx === -1) return res.status(404).json({ error: "Post not found." });

  const post = store.posts[idx];
  const user = req.currentUser;
  const isOwner =
    String(post.author || "").toLowerCase() === String(user.name || "").toLowerCase();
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
    timestamp: new Date().toLocaleString()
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
    timestamp: new Date().toLocaleString()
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
