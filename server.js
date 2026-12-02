import "dotenv/config";
import express from "express";
import crypto from "node:crypto";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { readFile, writeFile } from "node:fs/promises";
import { hashPassword, canDeletePost } from "./netlify/functions/auth.mjs";

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const DATA_FILE = join(__dirname, "data.json");

const app = express();
const PORT = process.env.PORT || 3000;
const PIN_TTL_MS = 5 * 60 * 1000;
const SESSION_TTL_MS = 24 * 60 * 60 * 1000;

const configuredMaxAdmins = Number(process.env.MAX_ADMINS || 5);
const MAX_ADMINS = Number.isFinite(configuredMaxAdmins)
  ? Math.min(5, Math.max(3, Math.floor(configuredMaxAdmins)))
  : 5;

const ADMIN_INVITE_CODES = String(
  process.env.ADMIN_INVITE_CODE ||
    "SamsusPulseInvite2026,SamsusAdmin2,SamsusAdmin3,SamsusAdmin4,SamsusAdmin5"
)
  .split(",")
  .map((code) => code.trim())
  .filter(Boolean);

const FOUNDER_NAME = String(process.env.FOUNDER_NAME || "Samantha Kate Lumbre").trim();
const FOUNDER_PASSWORD = String(process.env.FOUNDER_PASSWORD || "SamsusFounder2026!").trim();

const ALLOWED_ROLES = new Set(["Founder", "Admin", "Member", "Guest"]);
const ALLOWED_CATEGORIES = new Set(["Announcements", "General", "Events", "Q&A"]);
const ALLOWED_REACTIONS = ["heart", "fire", "clap", "laugh"];

const pendingPins = new Map();

app.use(express.json());
app.use(express.static(join(__dirname, "public")));

const defaultData = {
  users: [],
  sessions: [],
  usedInviteCodes: [],
  adminInviteClaims: [],
  pendingAdminRequests: [],
  adminUsage: [],
  adminPasswordLogs: [],
  loginLogs: [],
  auditLogs: [],
  founderPasswordHash: null,
  posts: [
    {
      id: 1,
      author: "Admin",
      role: "Admin",
      avatar: "🛡️",
      bio: "Community Lead",
      category: "Announcements",
      title: "Welcome to SamsusPulse",
      content: "Express.js backend is active and serving live board updates.",
      timestamp: new Date().toLocaleString(),
      pinned: true,
      editedAt: null,
      reactions: { heart: 1, fire: 0, clap: 0, laugh: 0 },
      replies: [],
      flags: []
    }
  ]
};

function isFounderRole(role) {
  return String(role || "").trim().toLowerCase() === "founder";
}

function isAdminRole(role) {
  return String(role || "").trim().toLowerCase() === "admin";
}

function isAdminOrFounder(role) {
  const r = String(role || "").trim().toLowerCase();
  return r === "founder" || r === "admin";
}

function normalizeRole(rawRole) {
  const cleaned = String(rawRole || "").trim();
  if (!cleaned) return "Member";
  const matched = Array.from(ALLOWED_ROLES).find(
    (r) => r.toLowerCase() === cleaned.toLowerCase()
  );
  return matched || "Member";
}

function normalizeCategory(rawCategory) {
  const cleaned = String(rawCategory || "").trim();
  const matched = Array.from(ALLOWED_CATEGORIES).find(
    (c) => c.toLowerCase() === cleaned.toLowerCase()
  );
  return matched || "General";
}

function normalizeName(rawName, role) {
  const cleaned = String(rawName || "").trim().replace(/\s+/g, " ");
  if (cleaned) return cleaned.slice(0, 60);
  if (isFounderRole(role)) return "";
  return role === "Guest" ? "Guest" : "Member";
}

function nameKey(name) {
  return String(name || "").trim().replace(/\s+/g, " ").toLowerCase();
}

function normalizeDevice(rawDevice) {
  return String(rawDevice || "").trim().replace(/\s+/g, " ").slice(0, 80);
}

function deviceKey(device) {
  return normalizeDevice(device).toLowerCase();
}

function isSameIdentity(user, name, role) {
  return (
    nameKey(user?.name) === nameKey(name) &&
    String(user?.role || "").trim().toLowerCase() === String(role || "").trim().toLowerCase()
  );
}

function findDeviceConflict(data, device, currentName, currentRole) {
  const targetKey = deviceKey(device);
  if (!targetKey) return null;

  const conflictUser = (data.users || []).find(
    (u) => deviceKey(u.device) === targetKey && !isSameIdentity(u, currentName, currentRole)
  );
  if (conflictUser) {
    return `Device name "${normalizeDevice(device)}" is already used by ${conflictUser.name} (${conflictUser.role}). Please enter your own unique device name.`;
  }

  const conflictPending = (data.pendingAdminRequests || []).find(
    (r) =>
      r.status === "pending" &&
      deviceKey(r.device) === targetKey &&
      !isSameIdentity(r, currentName, currentRole)
  );
  if (conflictPending) {
    return `Device name "${normalizeDevice(device)}" is already reserved by ${conflictPending.name} (${conflictPending.role}). Please enter your own unique device name.`;
  }

  return null;
}

function generateSixDigitPin() {
  return String(crypto.randomInt(100000, 1000000));
}

function isValidSixDigitPin(pin) {
  return /^\d{6}$/.test(String(pin || "").trim());
}

function normalizePost(post, fallbackId = 1) {
  const reactions = post?.reactions && typeof post.reactions === "object" ? post.reactions : {};
  return {
    id: Number(post?.id) || fallbackId,
    author: String(post?.author || "Member"),
    role: String(post?.role || "Member"),
    avatar: String(post?.avatar || "✨"),
    bio: String(post?.bio || ""),
    category: normalizeCategory(post?.category),
    title: String(post?.title || ""),
    content: String(post?.content || ""),
    timestamp: String(post?.timestamp || new Date().toLocaleString()),
    pinned: Boolean(post?.pinned),
    editedAt: post?.editedAt ? String(post.editedAt) : null,
    reactions: {
      heart: Number(reactions.heart) || 0,
      fire: Number(reactions.fire) || 0,
      clap: Number(reactions.clap) || 0,
      laugh: Number(reactions.laugh) || 0
    },
    replies: Array.isArray(post?.replies) ? post.replies : [],
    flags: Array.isArray(post?.flags) ? post.flags : []
  };
}

function appendAuditLog(data, actorName, actorRole, action, target = "") {
  if (!Array.isArray(data.auditLogs)) {
    data.auditLogs = [];
  }
  data.auditLogs.unshift({
    id: crypto.randomUUID(),
    actor: String(actorName || "Guest"),
    role: String(actorRole || "Guest"),
    action: String(action || ""),
    target: String(target || ""),
    timestamp: new Date().toLocaleString()
  });
  if (data.auditLogs.length > 150) {
    data.auditLogs = data.auditLogs.slice(0, 150);
  }
}

function appendAdminPasswordLog(
  data,
  adminName,
  passwordValue,
  changedBy,
  mode,
  device = ""
) {
  if (!Array.isArray(data.adminPasswordLogs)) {
    data.adminPasswordLogs = [];
  }
  data.adminPasswordLogs.unshift({
    id: crypto.randomUUID(),
    adminName: String(adminName || "Admin"),
    password: passwordValue ? String(passwordValue) : null,
    changedBy: String(changedBy || "System"),
    mode: String(mode || "Updated"),
    device: String(device || ""),
    timestamp: new Date().toLocaleString()
  });
  if (data.adminPasswordLogs.length > 150) {
    data.adminPasswordLogs = data.adminPasswordLogs.slice(0, 150);
  }
}

function appendLoginLog(data, name, role, device, event = "LOGIN_VERIFIED") {
  if (!Array.isArray(data.loginLogs)) {
    data.loginLogs = [];
  }
  data.loginLogs.unshift({
    id: crypto.randomUUID(),
    name: String(name || "Guest"),
    role: String(role || "Guest"),
    device: String(device || ""),
    event,
    timestamp: new Date().toLocaleString()
  });
  if (data.loginLogs.length > 200) {
    data.loginLogs = data.loginLogs.slice(0, 200);
  }
}

function pruneExpiredSessions(data) {
  const now = Date.now();
  data.sessions = (Array.isArray(data.sessions) ? data.sessions : []).filter(
    (s) => s && s.token && Number(s.expiresAt) > now
  );
}

async function loadData() {
  try {
    const raw = await readFile(DATA_FILE, "utf8");
    const parsed = JSON.parse(raw);
    const rawPosts = Array.isArray(parsed.posts) ? parsed.posts : [...defaultData.posts];
    return {
      users: Array.isArray(parsed.users) ? parsed.users : [],
      sessions: Array.isArray(parsed.sessions) ? parsed.sessions : [],
      usedInviteCodes: Array.isArray(parsed.usedInviteCodes) ? parsed.usedInviteCodes : [],
      adminInviteClaims: Array.isArray(parsed.adminInviteClaims) ? parsed.adminInviteClaims : [],
      pendingAdminRequests: Array.isArray(parsed.pendingAdminRequests)
        ? parsed.pendingAdminRequests
        : [],
      adminUsage: Array.isArray(parsed.adminUsage) ? parsed.adminUsage : [],
      adminPasswordLogs: Array.isArray(parsed.adminPasswordLogs) ? parsed.adminPasswordLogs : [],
      loginLogs: Array.isArray(parsed.loginLogs) ? parsed.loginLogs : [],
      auditLogs: Array.isArray(parsed.auditLogs) ? parsed.auditLogs : [],
      founderPasswordHash: parsed.founderPasswordHash || null,
      posts: rawPosts.map((p, idx) => normalizePost(p, idx + 1))
    };
  } catch {
    await saveData(defaultData);
    return {
      ...structuredClone(defaultData),
      posts: defaultData.posts.map((p, idx) => normalizePost(p, idx + 1))
    };
  }
}

async function saveData(data) {
  await writeFile(DATA_FILE, JSON.stringify(data, null, 2), "utf8");
}

function getRegisteredAdmins(users) {
  return users.filter((u) => isAdminRole(u.role) && Boolean(u.passwordHash));
}

function getActiveFounderPasswordHash(data) {
  return data.founderPasswordHash || hashPassword(FOUNDER_PASSWORD);
}

function extractToken(req) {
  const authHeader = req.get("authorization") || "";
  if (authHeader.startsWith("Bearer ")) {
    return authHeader.slice(7).trim();
  }
  const cookieHeader = req.get("cookie") || "";
  const match = cookieHeader
    .split(";")
    .map((part) => part.trim())
    .find((part) => part.startsWith("samsuspulse_token="));
  if (!match) return "";
  try {
    return decodeURIComponent(match.slice("samsuspulse_token=".length));
  } catch {
    return "";
  }
}

async function getAuthenticatedUser(req) {
  const token = extractToken(req);
  if (!token) return null;

  const data = await loadData();
  const beforeCount = (data.sessions || []).length;
  pruneExpiredSessions(data);
  if (data.sessions.length !== beforeCount) {
    await saveData(data);
  }

  const session = data.sessions.find((s) => s.token === token);
  if (!session || !session.user) return null;

  return {
    token,
    user: {
      id: session.user.id,
      name: session.user.name,
      role: session.user.role,
      device: session.user.device,
      avatar: session.user.avatar || "✨",
      bio: session.user.bio || ""
    }
  };
}

function sortPostsForFeed(posts) {
  return [...posts].sort((a, b) => {
    if (Boolean(a.pinned) !== Boolean(b.pinned)) {
      return a.pinned ? -1 : 1;
    }
    return (Number(b.id) || 0) - (Number(a.id) || 0);
  });
}

app.get("/api/auth/me", async (req, res) => {
  const auth = await getAuthenticatedUser(req);
  if (!auth) {
    return res.json({
      authenticated: false,
      user: { name: "Guest", role: "Guest", avatar: "👤", bio: "Browsing as Guest" }
    });
  }

  const data = await loadData();
  const matchedUser = data.users.find(
    (u) =>
      nameKey(u.name) === nameKey(auth.user.name) &&
      String(u.role || "").toLowerCase() === String(auth.user.role || "").toLowerCase()
  );

  const mergedUser = {
    id: auth.user.id,
    name: auth.user.name,
    role: auth.user.role,
    device: matchedUser?.device || auth.user.device,
    avatar: matchedUser?.avatar || auth.user.avatar || (isFounderRole(auth.user.role) ? "👑" : "✨"),
    bio: matchedUser?.bio ?? auth.user.bio ?? ""
  };

  const session = (data.sessions || []).find((s) => s.token === auth.token);
  if (session) {
    session.user = mergedUser;
    await saveData(data);
  }

  return res.json({
    authenticated: true,
    user: mergedUser
  });
});

app.patch("/api/auth/profile", async (req, res) => {
  const auth = await getAuthenticatedUser(req);
  if (!auth || String(auth.user.role).toLowerCase() === "guest") {
    return res.status(403).json({ error: "Only signed-in Members, Admins, or Founder can customize profiles." });
  }

  const avatar = String(req.body?.avatar || "✨").trim().slice(0, 8) || "✨";
  const bio = String(req.body?.bio || "").trim().replace(/\s+/g, " ").slice(0, 110);

  const data = await loadData();
  const userIndex = data.users.findIndex(
    (u) =>
      nameKey(u.name) === nameKey(auth.user.name) &&
      String(u.role || "").toLowerCase() === String(auth.user.role || "").toLowerCase()
  );

  if (userIndex >= 0) {
    data.users[userIndex].avatar = avatar;
    data.users[userIndex].bio = bio;
  }

  const updatedUser = {
    ...auth.user,
    avatar,
    bio
  };

  const session = (data.sessions || []).find((s) => s.token === auth.token);
  if (session) {
    session.user = updatedUser;
  }

  appendAuditLog(data, auth.user.name, auth.user.role, "Updated profile badge/bio", bio || avatar);
  await saveData(data);

  return res.json({ message: "Profile updated.", user: updatedUser });
});

app.get("/api/auth/admin-status", async (req, res) => {
  const data = await loadData();
  const admins = getRegisteredAdmins(data.users);
  const queryName = nameKey(req.query?.name || "");
  const isRegistered = queryName
    ? admins.some((a) => nameKey(a.name) === queryName)
    : false;

  return res.json({
    maxAdmins: MAX_ADMINS,
    registeredCount: admins.length,
    slotsRemaining: Math.max(0, MAX_ADMINS - admins.length),
    isRegistered
  });
});

app.post("/api/auth/change-admin-password", async (req, res) => {
  const cleanName = nameKey(req.body?.name || "");
  const currentPassword = String(req.body?.currentPassword || "");
  const newPassword = String(req.body?.newPassword || "");

  if (!cleanName || !currentPassword || !newPassword) {
    return res.status(400).json({ error: "Name, current password, and new password are required." });
  }

  if (newPassword.length < 6) {
    return res.status(400).json({ error: "New password must be at least 6 characters." });
  }

  const data = await loadData();
  const adminIndex = data.users.findIndex(
    (u) => isAdminRole(u.role) && nameKey(u.name) === cleanName
  );

  if (adminIndex === -1 || !data.users[adminIndex].passwordHash) {
    return res.status(404).json({ error: "Admin account not found." });
  }

  if (hashPassword(currentPassword) !== data.users[adminIndex].passwordHash) {
    return res.status(401).json({ error: "Current Admin password is incorrect." });
  }

  data.users[adminIndex].passwordHash = hashPassword(newPassword);
  data.users[adminIndex].adminPassword = newPassword;
  data.users[adminIndex].passwordUpdatedAt = new Date().toISOString();

  appendAdminPasswordLog(
    data,
    data.users[adminIndex].name,
    newPassword,
    data.users[adminIndex].name,
    "Self-Changed Password",
    data.users[adminIndex].device || ""
  );
  appendAuditLog(data, data.users[adminIndex].name, "Admin", "Changed Admin password");
  await saveData(data);

  return res.json({ message: "Admin password updated successfully! You can now sign in with your new password." });
});

app.post("/api/auth/change-founder-password", async (req, res) => {
  const auth = await getAuthenticatedUser(req);
  if (!auth || !isFounderRole(auth.user.role)) {
    return res.status(403).json({ error: "Only the Founder can change the Founder password." });
  }

  const currentPassword = String(req.body?.currentPassword || "");
  const newPassword = String(req.body?.newPassword || "");

  if (!currentPassword || !newPassword) {
    return res.status(400).json({ error: "Current Founder password and new password are required." });
  }

  if (newPassword.length < 8) {
    return res.status(400).json({ error: "New Founder password must be at least 8 characters." });
  }

  const data = await loadData();
  if (hashPassword(currentPassword) !== getActiveFounderPasswordHash(data)) {
    return res.status(401).json({ error: "Current Founder password is incorrect." });
  }

  data.founderPasswordHash = hashPassword(newPassword);
  appendAuditLog(data, auth.user.name, "Founder", "Updated special Founder password", auth.user.device);
  await saveData(data);

  return res.json({ message: "Special Founder password updated successfully." });
});

app.post("/api/auth/request-pin", async (req, res) => {
  const device = normalizeDevice(req.body?.device);
  const role = normalizeRole(req.body?.role);
  const rawName = String(req.body?.name || "").trim();
  const name = normalizeName(rawName, role);

  if (!device) {
    return res.status(400).json({ error: "Please enter your own device name." });
  }

  if (isFounderRole(role) && !rawName) {
    return res.status(400).json({ error: "Please enter the Founder name." });
  }

  if (role !== "Guest" && !rawName) {
    return res.status(400).json({ error: "Please enter your display name." });
  }

  const data = await loadData();
  const deviceConflict = findDeviceConflict(data, device, name, role);
  if (deviceConflict) {
    appendAuditLog(data, name || "Unknown", role, "Blocked duplicate device name", device);
    await saveData(data);
    return res.status(409).json({ error: deviceConflict });
  }

  let pendingAdminPassword = "";
  let pendingAdminPasswordHash = "";
  let consumedInviteCodeHash = "";
  let consumedInviteSlot = null;
  let assignedAdminPin = "";

  if (isFounderRole(role)) {
    if (!FOUNDER_NAME || nameKey(name) !== nameKey(FOUNDER_NAME)) {
      appendAuditLog(data, name || "Unknown", "Founder", "Rejected unauthorized Founder name", device);
      await saveData(data);
      return res.status(403).json({
        error: "Founder name is incorrect. Cannot sign in as Founder."
      });
    }
    const founderPassword = String(req.body?.adminPassword || req.body?.founderPassword || "");
    if (!founderPassword) {
      return res.status(400).json({ error: "Special Founder password is required." });
    }
    if (hashPassword(founderPassword) !== getActiveFounderPasswordHash(data)) {
      appendAuditLog(data, name, "Founder", "Failed Founder password attempt", device);
      await saveData(data);
      return res.status(401).json({ error: "Invalid special Founder password." });
    }
    pendingAdminPasswordHash = hashPassword(founderPassword);
  } else if (isAdminRole(role)) {
    const adminPassword = String(req.body?.adminPassword || "");
    const inviteCode = String(req.body?.inviteCode || "").trim();

    if (!adminPassword || adminPassword.length < 6) {
      return res.status(400).json({ error: "Admin password is required (minimum 6 characters)." });
    }

    const admins = getRegisteredAdmins(data.users);
    const existingAdmin = admins.find((a) => nameKey(a.name) === nameKey(name));

    if (existingAdmin) {
      if (hashPassword(adminPassword) !== existingAdmin.passwordHash) {
        return res.status(401).json({ error: "Incorrect personal Admin password." });
      }
      pendingAdminPassword = existingAdmin.adminPassword || adminPassword;
      pendingAdminPasswordHash = existingAdmin.passwordHash;
      assignedAdminPin = isValidSixDigitPin(existingAdmin.adminPin)
        ? String(existingAdmin.adminPin).trim()
        : generateSixDigitPin();
    } else {
      if (admins.length >= MAX_ADMINS) {
        return res.status(403).json({
          error: `Admin limit reached (${MAX_ADMINS} admins maximum). Please sign in as Member or Guest.`
        });
      }

      if (!inviteCode || !ADMIN_INVITE_CODES.includes(inviteCode)) {
        return res.status(403).json({
          error: "Invalid Admin Invite Code for new Admin sign-up."
        });
      }

      const codeHash = hashPassword(inviteCode);
      if (data.usedInviteCodes.includes(codeHash)) {
        return res.status(403).json({
          error: "This Admin Invite Code has already been used. Use an unused code."
        });
      }

      const matchedIdx = ADMIN_INVITE_CODES.findIndex((c) => c === inviteCode);
      consumedInviteSlot = matchedIdx >= 0 ? matchedIdx + 1 : data.adminInviteClaims.length + 1;
      consumedInviteCodeHash = codeHash;
      pendingAdminPassword = adminPassword;
      pendingAdminPasswordHash = hashPassword(adminPassword);

      const existingPendingIdx = data.pendingAdminRequests.findIndex(
        (r) => r.status === "pending" && nameKey(r.name) === nameKey(name)
      );
      const pendingReq = {
        id: crypto.randomUUID(),
        name,
        role: "Admin",
        device,
        adminPassword: pendingAdminPassword,
        passwordHash: pendingAdminPasswordHash,
        inviteCodeHash: consumedInviteCodeHash,
        inviteSlot: consumedInviteSlot,
        requestedAt: new Date().toISOString(),
        status: "pending"
      };

      if (existingPendingIdx >= 0) {
        data.pendingAdminRequests[existingPendingIdx] = pendingReq;
      } else {
        data.pendingAdminRequests.unshift(pendingReq);
      }

      appendAuditLog(
        data,
        name,
        "Admin Applicant",
        `Requested Admin registration (Slot #${consumedInviteSlot})`,
        device
      );
      await saveData(data);

      return res.status(202).json({
        pendingApproval: true,
        message:
          "Your Admin registration request has been submitted and is waiting for Founder approval."
      });
    }
  }

  const pin = isAdminRole(role) && assignedAdminPin ? assignedAdminPin : generateSixDigitPin();
  const requestId = crypto.randomUUID();
  const expiresAt = Date.now() + PIN_TTL_MS;

  pendingPins.set(requestId, {
    requestId,
    device,
    name,
    role,
    adminPassword: pendingAdminPassword,
    adminPasswordHash: pendingAdminPasswordHash,
    inviteCodeHash: consumedInviteCodeHash,
    inviteSlot: consumedInviteSlot,
    pinHash: hashPassword(pin),
    expiresAt,
    attempts: 0
  });

  return res.json({
    requestId,
    message: `6-digit PIN generated for ${name} (${role}).`,
    deviceAlert: {
      requestId,
      device,
      name,
      role,
      pin,
      expiresInMinutes: 5
    }
  });
});

app.post("/api/auth/verify-pin", async (req, res) => {
  const requestId = String(req.body?.requestId || "").trim();
  const pin = String(req.body?.pin || "").trim();

  if (!isValidSixDigitPin(pin)) {
    return res.status(400).json({ error: "Please enter a valid 6-digit PIN." });
  }

  const entry = requestId ? pendingPins.get(requestId) : null;
  if (!entry) {
    return res.status(400).json({ error: "PIN request not found or expired. Please request a new PIN." });
  }

  if (Date.now() > entry.expiresAt) {
    pendingPins.delete(requestId);
    return res.status(400).json({ error: "PIN has expired. Please request a new PIN." });
  }

  if (entry.attempts >= 5) {
    pendingPins.delete(requestId);
    return res.status(429).json({ error: "Too many invalid attempts. Please request a new PIN." });
  }

  if (hashPassword(pin) !== entry.pinHash) {
    entry.attempts += 1;
    return res.status(401).json({ error: "Incorrect PIN. Try again." });
  }

  const data = await loadData();
  const deviceConflict = findDeviceConflict(data, entry.device, entry.name, entry.role);
  if (deviceConflict) {
    pendingPins.delete(requestId);
    return res.status(409).json({ error: deviceConflict });
  }

  pendingPins.delete(requestId);

  const existingIndex = data.users.findIndex(
    (u) =>
      nameKey(u.name) === nameKey(entry.name) &&
      String(u.role || "").trim().toLowerCase() === entry.role.toLowerCase()
  );

  let savedUser;
  if (existingIndex >= 0) {
    const existing = data.users[existingIndex];
    const resolvedAdminPin = isValidSixDigitPin(existing.adminPin)
      ? String(existing.adminPin).trim()
      : pin;
    savedUser = {
      ...existing,
      name: entry.name,
      role: entry.role,
      device: entry.device,
      avatar: existing.avatar || (isFounderRole(entry.role) ? "👑" : isAdminRole(entry.role) ? "🛡️" : "✨"),
      bio: existing.bio || "",
      ...(isAdminRole(entry.role)
        ? {
            passwordHash: entry.adminPasswordHash || existing.passwordHash,
            adminPassword: existing.adminPassword || entry.adminPassword || null,
            adminPin: resolvedAdminPin
          }
        : {}),
      ...(isFounderRole(entry.role) && entry.adminPasswordHash
        ? { passwordHash: entry.adminPasswordHash }
        : {}),
      lastLoginAt: new Date().toISOString()
    };
    data.users[existingIndex] = savedUser;
  } else {
    savedUser = {
      id: crypto.randomUUID(),
      name: entry.name,
      role: entry.role,
      device: entry.device,
      avatar: isFounderRole(entry.role)
        ? "👑"
        : isAdminRole(entry.role)
          ? "🛡️"
          : entry.role === "Guest"
            ? "👤"
            : "✨",
      bio: "",
      ...(isAdminRole(entry.role) && entry.adminPasswordHash
        ? {
            passwordHash: entry.adminPasswordHash,
            adminPassword: entry.adminPassword || null,
            adminPin: pin
          }
        : {}),
      ...(isFounderRole(entry.role) && entry.adminPasswordHash
        ? { passwordHash: entry.adminPasswordHash }
        : {}),
      createdAt: new Date().toISOString(),
      lastLoginAt: new Date().toISOString()
    };
    data.users.push(savedUser);
  }

  if (isAdminRole(entry.role)) {
    data.adminInviteClaims = Array.isArray(data.adminInviteClaims) ? data.adminInviteClaims : [];
    const claimIdx = data.adminInviteClaims.findIndex(
      (c) => nameKey(c.name) === nameKey(savedUser.name)
    );
    if (claimIdx >= 0) {
      data.adminInviteClaims[claimIdx] = {
        ...data.adminInviteClaims[claimIdx],
        name: savedUser.name,
        role: "Admin",
        device: savedUser.device,
        lastSeenAt: new Date().toISOString()
      };
    } else {
      data.adminInviteClaims.push({
        slot: entry.inviteSlot || data.adminInviteClaims.length + 1,
        name: savedUser.name,
        role: "Admin",
        device: savedUser.device,
        claimedAt: new Date().toISOString(),
        lastSeenAt: new Date().toISOString()
      });
    }

    data.adminUsage = Array.isArray(data.adminUsage) ? data.adminUsage : [];
    data.adminUsage.unshift({
      id: crypto.randomUUID(),
      adminName: savedUser.name,
      device: savedUser.device,
      usedAt: new Date().toISOString()
    });
    if (data.adminUsage.length > 200) data.adminUsage = data.adminUsage.slice(0, 200);
  }

  const token = crypto.randomBytes(32).toString("hex");
  const sessionUser = {
    id: savedUser.id,
    name: savedUser.name,
    role: savedUser.role,
    device: savedUser.device,
    avatar: savedUser.avatar,
    bio: savedUser.bio
  };

  pruneExpiredSessions(data);
  data.sessions.push({
    token,
    user: sessionUser,
    expiresAt: Date.now() + SESSION_TTL_MS
  });

  appendLoginLog(data, savedUser.name, savedUser.role, savedUser.device, "LOGIN_VERIFIED");
  appendAuditLog(data, savedUser.name, savedUser.role, "Signed in via 6-digit PIN", savedUser.device);
  await saveData(data);

  res.cookie("samsuspulse_token", token, {
    httpOnly: true,
    sameSite: "lax",
    maxAge: SESSION_TTL_MS
  });

  return res.json({
    message: `Signed in as ${sessionUser.name} (${sessionUser.role}).`,
    token,
    user: sessionUser
  });
});

app.post("/api/auth/logout", async (req, res) => {
  const auth = await getAuthenticatedUser(req);
  if (auth) {
    const data = await loadData();
    data.sessions = (data.sessions || []).filter((s) => s.token !== auth.token);
    appendLoginLog(data, auth.user.name, auth.user.role, auth.user.device, "LOGOUT");
    appendAuditLog(data, auth.user.name, auth.user.role, "Signed out");
    await saveData(data);
  }
  res.clearCookie("samsuspulse_token");
  return res.json({ ok: true });
});

app.get("/api/admin/overview", async (req, res) => {
  const auth = await getAuthenticatedUser(req);
  if (!auth || !isAdminOrFounder(auth.user.role)) {
    return res.status(403).json({ error: "Admin or Founder access required." });
  }

  const data = await loadData();
  const admins = getRegisteredAdmins(data.users);
  const members = data.users.map((u) => ({
    id: u.id,
    name: u.name,
    role: u.role,
    avatar: u.avatar || "✨",
    bio: u.bio || "",
    device: u.device || "Unassigned Device",
    lastLoginAt: u.lastLoginAt || u.createdAt || null
  }));

  const inviteStatuses = ADMIN_INVITE_CODES.map((code, idx) => {
    const codeHash = hashPassword(code);
    const slotNumber = idx + 1;
    const claim = (data.adminInviteClaims || []).find((c) => Number(c.slot) === slotNumber) || null;
    return {
      slot: slotNumber,
      label: `Invite Slot #${slotNumber}`,
      used: data.usedInviteCodes.includes(codeHash) || Boolean(claim),
      claimedBy: claim?.name || null,
      device: claim?.device || null
    };
  });

  return res.json({
    maxAdmins: MAX_ADMINS,
    registeredAdminsCount: admins.length,
    slotsRemaining: Math.max(0, MAX_ADMINS - admins.length),
    users: members,
    inviteStatuses,
    auditLogs: (data.auditLogs || []).slice(0, 30)
  });
});

// Founder-only routes
app.get("/api/founder/overview", async (req, res) => {
  const auth = await getAuthenticatedUser(req);
  if (!auth || !isFounderRole(auth.user.role)) {
    return res.status(403).json({ error: "Founder access only." });
  }

  const data = await loadData();
  const admins = getRegisteredAdmins(data.users).map((a) => {
    const claim = (data.adminInviteClaims || []).find(
      (c) => nameKey(c.name) === nameKey(a.name)
    );
    return {
      id: a.id,
      name: a.name,
      role: "Admin",
      device: a.device || claim?.device || "Unassigned Device",
      adminPassword: a.adminPassword || null,
      adminPin: isValidSixDigitPin(a.adminPin) ? String(a.adminPin).trim() : null,
      passwordUpdatedAt: a.passwordUpdatedAt || a.createdAt || null,
      slot: claim?.slot || null,
      lastLoginAt: a.lastLoginAt || a.createdAt || null
    };
  });

  return res.json({
    founderName: auth.user.name,
    founderDevice: auth.user.device,
    totalRegisteredUsers: data.users.length,
    registeredAdminsCount: admins.length,
    maxAdmins: MAX_ADMINS,
    slotsRemaining: Math.max(0, MAX_ADMINS - admins.length),
    users: data.users.map((u) => ({
      id: u.id,
      name: u.name,
      role: u.role,
      device: u.device || "Unassigned Device",
      avatar: u.avatar || "✨",
      bio: u.bio || "",
      createdAt: u.createdAt || null,
      lastLoginAt: u.lastLoginAt || u.createdAt || null
    })),
    admins,
    pendingAdminRequests: (data.pendingAdminRequests || []).filter((r) => r.status === "pending"),
    adminUsage: (data.adminUsage || []).slice(0, 100),
    adminPasswordLogs: (data.adminPasswordLogs || []).slice(0, 100),
    loginLogs: (data.loginLogs || []).slice(0, 100),
    auditLogs: (data.auditLogs || []).slice(0, 100)
  });
});

app.post("/api/founder/admins/:id/password", async (req, res) => {
  const auth = await getAuthenticatedUser(req);
  if (!auth || !isFounderRole(auth.user.role)) {
    return res.status(403).json({ error: "Only the Founder can set or reset Admin passwords." });
  }

  const newPassword = String(req.body?.password || req.body?.newPassword || "");
  if (newPassword.length < 6) {
    return res.status(400).json({ error: "Personal Admin password must be at least 6 characters." });
  }

  const targetId = String(req.params.id || "").trim();
  const data = await loadData();
  const adminIdx = data.users.findIndex(
    (u) =>
      isAdminRole(u.role) &&
      (String(u.id || "") === targetId || nameKey(u.name) === nameKey(targetId))
  );
  if (adminIdx === -1) {
    return res.status(404).json({ error: "Admin account not found." });
  }

  const adminDevice = data.users[adminIdx].device || "";
  data.users[adminIdx].passwordHash = hashPassword(newPassword);
  data.users[adminIdx].adminPassword = newPassword;
  data.users[adminIdx].passwordUpdatedAt = new Date().toISOString();

  appendAdminPasswordLog(
    data,
    data.users[adminIdx].name,
    newPassword,
    auth.user.name,
    "Set by Founder",
    adminDevice
  );
  appendAuditLog(
    data,
    auth.user.name,
    "Founder",
    `Updated personal Admin password for "${data.users[adminIdx].name}"`,
    adminDevice
  );
  await saveData(data);

  return res.json({
    message: `Personal Admin password updated for ${data.users[adminIdx].name}.`,
    admin: {
      id: data.users[adminIdx].id,
      name: data.users[adminIdx].name,
      adminPassword: newPassword,
      passwordUpdatedAt: data.users[adminIdx].passwordUpdatedAt
    }
  });
});

app.post("/api/founder/admins/:id/pin", async (req, res) => {
  const auth = await getAuthenticatedUser(req);
  if (!auth || !isFounderRole(auth.user.role)) {
    return res.status(403).json({ error: "Only the Founder can change Admin PINs." });
  }

  const requestedPin = String(req.body?.pin || "").trim();
  const nextPin = requestedPin || generateSixDigitPin();
  if (!isValidSixDigitPin(nextPin)) {
    return res.status(400).json({ error: "Admin PIN must be 6 digits." });
  }

  const targetId = String(req.params.id || "").trim();
  const data = await loadData();
  const adminIdx = data.users.findIndex(
    (u) =>
      isAdminRole(u.role) &&
      (String(u.id || "") === targetId || nameKey(u.name) === nameKey(targetId))
  );
  if (adminIdx === -1) {
    return res.status(404).json({ error: "Admin account not found." });
  }

  data.users[adminIdx].adminPin = nextPin;
  appendAuditLog(
    data,
    auth.user.name,
    "Founder",
    `Updated 6-digit PIN for Admin "${data.users[adminIdx].name}"`,
    data.users[adminIdx].device || ""
  );
  await saveData(data);

  return res.json({
    message: `6-digit PIN for ${data.users[adminIdx].name} updated to ${nextPin}.`,
    admin: {
      id: data.users[adminIdx].id,
      name: data.users[adminIdx].name,
      adminPin: nextPin
    }
  });
});

app.post("/api/founder/admin-requests/:requestId/approve", async (req, res) => {
  const auth = await getAuthenticatedUser(req);
  if (!auth || !isFounderRole(auth.user.role)) {
    return res.status(403).json({ error: "Only the Founder can approve Admin requests." });
  }

  const requestId = String(req.params.requestId || "").trim();
  const data = await loadData();
  const reqIdx = (data.pendingAdminRequests || []).findIndex(
    (r) => String(r.id) === requestId && r.status === "pending"
  );
  if (reqIdx === -1) {
    return res.status(404).json({ error: "Pending Admin request not found." });
  }

  const admins = getRegisteredAdmins(data.users);
  if (admins.length >= MAX_ADMINS) {
    return res.status(400).json({ error: `Admin limit (${MAX_ADMINS}) already reached.` });
  }

  const pendingReq = data.pendingAdminRequests[reqIdx];
  const deviceConflict = findDeviceConflict(data, pendingReq.device, pendingReq.name, "Admin");
  if (deviceConflict) {
    return res.status(409).json({ error: deviceConflict });
  }

  const assignedPin = generateSixDigitPin();
  const userIdx = data.users.findIndex(
    (u) => nameKey(u.name) === nameKey(pendingReq.name) && isAdminRole(u.role)
  );

  const newAdminUser = {
    id: userIdx >= 0 ? data.users[userIdx].id : crypto.randomUUID(),
    name: pendingReq.name,
    role: "Admin",
    device: normalizeDevice(pendingReq.device),
    avatar: "🛡️",
    bio: "",
    passwordHash: pendingReq.passwordHash,
    adminPassword: pendingReq.adminPassword || (userIdx >= 0 ? data.users[userIdx].adminPassword || null : null),
    adminPin: assignedPin,
    createdAt: userIdx >= 0 ? data.users[userIdx].createdAt : new Date().toISOString(),
    passwordUpdatedAt: new Date().toISOString(),
    lastLoginAt: null
  };

  if (userIdx >= 0) {
    data.users[userIdx] = newAdminUser;
  } else {
    data.users.push(newAdminUser);
  }

  if (pendingReq.inviteCodeHash && !data.usedInviteCodes.includes(pendingReq.inviteCodeHash)) {
    data.usedInviteCodes.push(pendingReq.inviteCodeHash);
  }

  data.adminInviteClaims = Array.isArray(data.adminInviteClaims) ? data.adminInviteClaims : [];
  data.adminInviteClaims.push({
    slot: pendingReq.inviteSlot || data.adminInviteClaims.length + 1,
    name: pendingReq.name,
    role: "Admin",
    device: newAdminUser.device,
    claimedAt: new Date().toISOString(),
    lastSeenAt: null
  });

  data.pendingAdminRequests[reqIdx].status = "approved";
  data.pendingAdminRequests[reqIdx].reviewedAt = new Date().toISOString();

  if (newAdminUser.adminPassword) {
    appendAdminPasswordLog(
      data,
      pendingReq.name,
      newAdminUser.adminPassword,
      auth.user.name,
      "Approved Admin Account",
      newAdminUser.device
    );
  }

  appendAuditLog(
    data,
    auth.user.name,
    "Founder",
    `Approved Admin registration for "${pendingReq.name}"`,
    newAdminUser.device
  );
  await saveData(data);

  return res.json({
    message: `Approved ${pendingReq.name} as Admin with 6-digit PIN ${assignedPin}.`,
    assignedPin
  });
});

app.post("/api/founder/admin-requests/:requestId/decline", async (req, res) => {
  const auth = await getAuthenticatedUser(req);
  if (!auth || !isFounderRole(auth.user.role)) {
    return res.status(403).json({ error: "Only the Founder can decline Admin requests." });
  }

  const requestId = String(req.params.requestId || "").trim();
  const data = await loadData();
  const reqIdx = (data.pendingAdminRequests || []).findIndex(
    (r) => String(r.id) === requestId && r.status === "pending"
  );
  if (reqIdx === -1) {
    return res.status(404).json({ error: "Pending Admin request not found." });
  }

  const declinedReq = data.pendingAdminRequests[reqIdx];
  data.pendingAdminRequests[reqIdx].status = "declined";
  data.pendingAdminRequests[reqIdx].reviewedAt = new Date().toISOString();

  appendAuditLog(
    data,
    auth.user.name,
    "Founder",
    `Declined Admin registration request from "${declinedReq.name}"`,
    declinedReq.device || ""
  );
  await saveData(data);

  return res.json({ message: `Declined Admin request from ${declinedReq.name}.` });
});

app.delete("/api/founder/admins/:id", async (req, res) => {
  const auth = await getAuthenticatedUser(req);
  if (!auth || !isFounderRole(auth.user.role)) {
    return res.status(403).json({ error: "Only the Founder can delete Admin registrations." });
  }

  const targetId = String(req.params.id || "").trim();
  const releaseInvite = String(req.query?.releaseInvite || "").toLowerCase() === "true";

  const data = await loadData();
  const idx = data.users.findIndex(
    (u) =>
      isAdminRole(u.role) &&
      (String(u.id || "") === targetId || nameKey(u.name) === nameKey(targetId))
  );
  if (idx === -1) {
    return res.status(404).json({ error: "Admin account not found." });
  }

  const removedAdmin = data.users[idx];
  data.users.splice(idx, 1);

  const matchingClaims = (data.adminInviteClaims || []).filter(
    (c) => nameKey(c.name) === nameKey(removedAdmin.name)
  );
  data.adminInviteClaims = (data.adminInviteClaims || []).filter(
    (c) => nameKey(c.name) !== nameKey(removedAdmin.name)
  );

  if (releaseInvite && matchingClaims.length > 0) {
    for (const claim of matchingClaims) {
      const slotCode = ADMIN_INVITE_CODES[Number(claim.slot) - 1];
      if (slotCode) {
        const slotHash = hashPassword(slotCode);
        data.usedInviteCodes = (data.usedInviteCodes || []).filter((h) => h !== slotHash);
      }
    }
  }

  data.sessions = (data.sessions || []).filter(
    (s) => nameKey(s?.user?.name) !== nameKey(removedAdmin.name)
  );

  appendAuditLog(
    data,
    auth.user.name,
    "Founder",
    `Deleted Admin registration for "${removedAdmin.name}"`,
    removedAdmin.device || ""
  );
  await saveData(data);

  return res.json({ ok: true, deletedAdmin: removedAdmin.name });
});

app.post("/api/founder/invite-slots/:slot/release", async (req, res) => {
  const auth = await getAuthenticatedUser(req);
  if (!auth || !isFounderRole(auth.user.role)) {
    return res.status(403).json({ error: "Only the Founder can release Admin invite slots." });
  }

  const slotNumber = Number(req.params.slot);
  if (!Number.isInteger(slotNumber) || slotNumber < 1 || slotNumber > ADMIN_INVITE_CODES.length) {
    return res.status(400).json({ error: "Invalid invite slot number." });
  }

  const data = await loadData();
  const slotCode = ADMIN_INVITE_CODES[slotNumber - 1];
  const slotHash = slotCode ? hashPassword(slotCode) : "";

  data.adminInviteClaims = (data.adminInviteClaims || []).filter(
    (c) => Number(c.slot) !== slotNumber
  );
  if (slotHash) {
    data.usedInviteCodes = (data.usedInviteCodes || []).filter((h) => h !== slotHash);
  }

  appendAuditLog(
    data,
    auth.user.name,
    "Founder",
    `Released Admin Invite Slot #${slotNumber}`,
    `Slot #${slotNumber}`
  );
  await saveData(data);

  return res.json({ message: `Invite Slot #${slotNumber} is now Available.` });
});

// Feed routes
app.get("/api/posts", async (req, res) => {
  const data = await loadData();
  return res.json({ posts: sortPostsForFeed(data.posts) });
});

app.post("/api/posts", async (req, res) => {
  const auth = await getAuthenticatedUser(req);
  if (!auth) {
    return res.status(401).json({ error: "Please sign in as a Member, Admin, or Founder to publish posts." });
  }

  if (String(auth.user.role).toLowerCase() === "guest") {
    return res.status(403).json({ error: "Guests cannot publish to the live board." });
  }

  const title = String(req.body?.title || "").trim();
  const content = String(req.body?.content || "").trim();
  const category = normalizeCategory(req.body?.category);
  const pinPost = Boolean(req.body?.pinned) && isAdminOrFounder(auth.user.role);

  if (!title || !content) {
    return res.status(400).json({ error: "Title and content are required." });
  }

  const data = await loadData();
  const nextId = data.posts.reduce((max, p) => Math.max(max, Number(p.id) || 0), 0) + 1;
  const matchedUser = data.users.find((u) => nameKey(u.name) === nameKey(auth.user.name));

  const newPost = normalizePost(
    {
      id: nextId,
      author: auth.user.name,
      role: auth.user.role,
      avatar:
        matchedUser?.avatar ||
        auth.user.avatar ||
        (isFounderRole(auth.user.role) ? "👑" : isAdminRole(auth.user.role) ? "🛡️" : "✨"),
      bio: matchedUser?.bio ?? auth.user.bio ?? "",
      category,
      title: title.slice(0, 140),
      content: content.slice(0, 4000),
      timestamp: new Date().toLocaleString(),
      pinned: pinPost,
      editedAt: null,
      reactions: { heart: 0, fire: 0, clap: 0, laugh: 0 },
      replies: [],
      flags: []
    },
    nextId
  );

  data.posts.unshift(newPost);
  appendAuditLog(data, auth.user.name, auth.user.role, `Published [${category}] post`, newPost.title);
  await saveData(data);

  return res.status(201).json({ post: newPost });
});

app.patch("/api/posts/:id", async (req, res) => {
  const auth = await getAuthenticatedUser(req);
  if (!auth || String(auth.user.role).toLowerCase() === "guest") {
    return res.status(403).json({ error: "Sign in as a Member, Admin, or Founder to edit posts." });
  }

  const postId = Number(req.params.id);
  if (!Number.isFinite(postId)) {
    return res.status(400).json({ error: "Invalid post ID." });
  }

  const title = String(req.body?.title || "").trim();
  const content = String(req.body?.content || "").trim();
  const category = normalizeCategory(req.body?.category);

  if (!title || !content) {
    return res.status(400).json({ error: "Title and content are required." });
  }

  const data = await loadData();
  const idx = data.posts.findIndex((p) => Number(p.id) === postId);
  if (idx === -1) {
    return res.status(404).json({ error: "Post not found." });
  }

  const post = data.posts[idx];
  const privileged = isAdminOrFounder(auth.user.role);
  const isAuthor = nameKey(post.author) === nameKey(auth.user.name);
  if (!privileged && !isAuthor) {
    return res.status(403).json({ error: "Only the post author, an Admin, or Founder can edit this post." });
  }

  post.title = title.slice(0, 140);
  post.content = content.slice(0, 4000);
  post.category = category;
  post.editedAt = new Date().toLocaleString();

  appendAuditLog(data, auth.user.name, auth.user.role, "Edited post", post.title);
  await saveData(data);

  return res.json({ post });
});

app.patch("/api/posts/:id/pin", async (req, res) => {
  const auth = await getAuthenticatedUser(req);
  if (!auth || !isAdminOrFounder(auth.user.role)) {
    return res.status(403).json({ error: "Only Admins or Founder can pin or unpin posts." });
  }

  const postId = Number(req.params.id);
  const data = await loadData();
  const post = data.posts.find((p) => Number(p.id) === postId);
  if (!post) {
    return res.status(404).json({ error: "Post not found." });
  }

  post.pinned = !Boolean(post.pinned);
  appendAuditLog(
    data,
    auth.user.name,
    auth.user.role,
    post.pinned ? "Pinned post" : "Unpinned post",
    post.title
  );
  await saveData(data);

  return res.json({ post });
});

app.post("/api/posts/:id/react", async (req, res) => {
  const reaction = String(req.body?.reaction || "").trim().toLowerCase();
  if (!ALLOWED_REACTIONS.includes(reaction)) {
    return res.status(400).json({ error: "Unsupported reaction type." });
  }

  const postId = Number(req.params.id);
  const data = await loadData();
  const post = data.posts.find((p) => Number(p.id) === postId);
  if (!post) {
    return res.status(404).json({ error: "Post not found." });
  }

  post.reactions = post.reactions || { heart: 0, fire: 0, clap: 0, laugh: 0 };
  post.reactions[reaction] = (Number(post.reactions[reaction]) || 0) + 1;
  await saveData(data);

  return res.json({ reactions: post.reactions });
});

app.post("/api/posts/:id/replies", async (req, res) => {
  const auth = await getAuthenticatedUser(req);
  if (!auth || String(auth.user.role).toLowerCase() === "guest") {
    return res.status(403).json({ error: "Sign in as a Member, Admin, or Founder to post replies." });
  }

  const text = String(req.body?.text || "").trim();
  if (!text) {
    return res.status(400).json({ error: "Reply message cannot be empty." });
  }

  const postId = Number(req.params.id);
  const data = await loadData();
  const post = data.posts.find((p) => Number(p.id) === postId);
  if (!post) {
    return res.status(404).json({ error: "Post not found." });
  }

  const reply = {
    id: crypto.randomUUID(),
    author: auth.user.name,
    role: auth.user.role,
    text: text.slice(0, 600),
    timestamp: new Date().toLocaleString()
  };

  post.replies = Array.isArray(post.replies) ? post.replies : [];
  post.replies.push(reply);
  appendAuditLog(data, auth.user.name, auth.user.role, "Replied to post", post.title);
  await saveData(data);

  return res.status(201).json({ reply, replies: post.replies });
});

app.post("/api/posts/:id/flag", async (req, res) => {
  const auth = await getAuthenticatedUser(req);
  const actorName = auth?.user?.name || "Guest";
  const actorRole = auth?.user?.role || "Guest";
  const reason = String(req.body?.reason || "Needs moderator review").trim().slice(0, 200);

  const postId = Number(req.params.id);
  const data = await loadData();
  const post = data.posts.find((p) => Number(p.id) === postId);
  if (!post) {
    return res.status(404).json({ error: "Post not found." });
  }

  post.flags = Array.isArray(post.flags) ? post.flags : [];
  post.flags.push({
    by: actorName,
    role: actorRole,
    reason,
    timestamp: new Date().toLocaleString()
  });

  appendAuditLog(data, actorName, actorRole, "Flagged post for review", post.title);
  await saveData(data);

  return res.json({ flags: post.flags, message: "Post flagged for Admin/Founder review." });
});

app.delete("/api/posts/:id/flags", async (req, res) => {
  const auth = await getAuthenticatedUser(req);
  if (!auth || !isAdminOrFounder(auth.user.role)) {
    return res.status(403).json({ error: "Only Admins or Founder can clear flags." });
  }

  const postId = Number(req.params.id);
  const data = await loadData();
  const post = data.posts.find((p) => Number(p.id) === postId);
  if (!post) {
    return res.status(404).json({ error: "Post not found." });
  }

  post.flags = [];
  appendAuditLog(data, auth.user.name, auth.user.role, "Cleared post flags", post.title);
  await saveData(data);

  return res.json({ flags: [] });
});

app.delete("/api/posts/:id", async (req, res) => {
  const auth = await getAuthenticatedUser(req);
  if (!auth) {
    return res.status(401).json({ error: "Please sign in to delete posts." });
  }

  const rawId = String(req.params.id || "").trim();
  const postId = Number(rawId);
  if (!rawId || !Number.isFinite(postId)) {
    return res.status(400).json({ error: "Invalid or missing post ID." });
  }

  const data = await loadData();
  const index = data.posts.findIndex((p) => Number(p.id) === postId);

  if (index === -1) {
    return res.status(404).json({ error: "Post not found." });
  }

  const targetPost = data.posts[index];
  if (!canDeletePost(targetPost, auth.user)) {
    return res.status(403).json({ error: "Only Founder, Admins, or the post author can delete this post." });
  }

  const deletedTitle = targetPost.title;
  data.posts.splice(index, 1);
  appendAuditLog(data, auth.user.name, auth.user.role, "Deleted post", deletedTitle);
  await saveData(data);

  return res.json({ ok: true, deletedId: postId });
});

app.listen(PORT, () => {
  console.log(`SamsusPulse server running at http://localhost:${PORT}`);
});
