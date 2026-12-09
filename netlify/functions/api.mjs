import crypto from "node:crypto";
import { getStore } from "@netlify/blobs";
import { hashPassword, canDeletePost } from "./auth.mjs";

const MAX_ADMINS = 5;
const PIN_TTL_MS = 5 * 60 * 1000;
const SESSION_TTL_MS = 24 * 60 * 60 * 1000;
const MAX_ATTACHMENTS_PER_POST = 4;
const MAX_ATTACHMENT_DATA_URL_CHARS = 5_200_000;
const ALLOWED_CATEGORIES = new Set(["Announcements", "General", "Events", "Q&A"]);
const ALLOWED_REACTIONS = ["heart", "fire", "clap", "laugh"];
const DEFAULT_INVITE_CODES = [
  "SamsusPulseInvite2026",
  "SamsusAdmin2",
  "SamsusAdmin3",
  "SamsusAdmin4",
  "SamsusAdmin5"
];

const DEFAULT_STATE = {
  users: [],
  usedInviteCodes: [],
  adminInviteClaims: [],
  pendingAdminRequests: [],
  passwordChangeRecords: [],
  adminUsage: [],
  loginLogs: [],
  auditLogs: [],
  founderNameOverride: null,
  founderPasswordHash: null,
  posts: [
    {
      id: 1,
      title: "Welcome to SamsusPulse",
      content: "SamsusPulse live community board is online and ready for updates.",
      author: "Admin",
      role: "Admin",
      avatar: "🛡️",
      bio: "Community Lead",
      category: "Announcements",
      timestamp: "11/27/2026, 6:30:00 PM",
      pinned: true,
      editedAt: null,
      attachments: [],
      reactions: { heart: 1, fire: 0, clap: 0, laugh: 0 },
      replies: [],
      flags: []
    }
  ]
};

const pendingPins = new Map();
const sessions = new Map();

function getAllowedInviteCodes() {
  const raw = process.env.ADMIN_INVITE_CODE;
  if (!raw || !raw.trim()) return DEFAULT_INVITE_CODES;
  return raw
    .split(",")
    .map((code) => code.trim())
    .filter(Boolean);
}

function getFounderName(state = null) {
  const override = String(state?.founderNameOverride || "").trim();
  if (override) return override;
  return String(process.env.FOUNDER_NAME || "Samantha Kate Lumbre").trim();
}

function getFounderPasswordEnv() {
  return String(process.env.FOUNDER_PASSWORD || "SamsusFounder2026!").trim();
}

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

function nameKey(name) {
  return String(name || "").trim().replace(/\s+/g, " ").toLowerCase();
}

function getDataStore() {
  return getStore("samsuspulse-data");
}

function normalizeCategory(rawCategory) {
  const cleaned = String(rawCategory || "").trim();
  const matched = Array.from(ALLOWED_CATEGORIES).find(
    (c) => c.toLowerCase() === cleaned.toLowerCase()
  );
  return matched || "General";
}

function formatTimestamp() {
  return new Date().toLocaleString("en-US", {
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

function normalizeAttachments(rawAttachments) {
  if (!Array.isArray(rawAttachments)) return [];
  const normalized = [];

  for (const item of rawAttachments.slice(0, MAX_ATTACHMENTS_PER_POST)) {
    if (!item || typeof item !== "object") continue;
    const dataUrl = String(item.dataUrl || "").trim();
    if (!dataUrl.startsWith("data:") || dataUrl.length > MAX_ATTACHMENT_DATA_URL_CHARS) {
      continue;
    }

    const mimeType = String(item.mimeType || "application/octet-stream")
      .trim()
      .slice(0, 120);
    const rawKind = String(item.kind || "").trim().toLowerCase();
    const kind =
      rawKind === "image" || /^data:image\//i.test(dataUrl)
        ? "image"
        : rawKind === "video" || /^data:video\//i.test(dataUrl)
          ? "video"
          : "file";

    normalized.push({
      name: String(item.name || "Attachment").trim().slice(0, 180) || "Attachment",
      mimeType,
      kind,
      size: Math.max(0, Number(item.size) || Math.round((dataUrl.length * 3) / 4)),
      dataUrl
    });
  }

  return normalized;
}

function normalizePost(post, fallbackId = 1) {
  const reactions = post?.reactions && typeof post.reactions === "object" ? post.reactions : {};
  return {
    id: Number(post?.id) || fallbackId,
    title: String(post?.title || ""),
    content: String(post?.content || ""),
    author: String(post?.author || "Member"),
    role: String(post?.role || "Member"),
    avatar: String(post?.avatar || "✨"),
    bio: String(post?.bio || ""),
    category: normalizeCategory(post?.category),
    timestamp: String(post?.timestamp || formatTimestamp()),
    pinned: Boolean(post?.pinned),
    editedAt: post?.editedAt ? String(post.editedAt) : null,
    attachments: normalizeAttachments(post?.attachments),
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

function appendAuditLog(state, actorName, actorRole, action, target = "") {
  if (!Array.isArray(state.auditLogs)) {
    state.auditLogs = [];
  }
  state.auditLogs.unshift({
    id: crypto.randomUUID(),
    actor: String(actorName || "Guest"),
    role: String(actorRole || "Guest"),
    action: String(action || ""),
    target: String(target || ""),
    timestamp: formatTimestamp()
  });
  if (state.auditLogs.length > 150) {
    state.auditLogs = state.auditLogs.slice(0, 150);
  }
}

function appendLoginLog(state, name, role, device, event = "LOGIN_VERIFIED") {
  if (!Array.isArray(state.loginLogs)) {
    state.loginLogs = [];
  }
  state.loginLogs.unshift({
    id: crypto.randomUUID(),
    name: String(name || "Guest"),
    role: String(role || "Guest"),
    device: String(device || "This Device"),
    event,
    timestamp: formatTimestamp()
  });
  if (state.loginLogs.length > 200) {
    state.loginLogs = state.loginLogs.slice(0, 200);
  }
}

function appendPasswordChangeRecord(state, adminName, device, changedBy = "Founder") {
  if (!Array.isArray(state.passwordChangeRecords)) {
    state.passwordChangeRecords = [];
  }
  state.passwordChangeRecords.unshift({
    id: crypto.randomUUID(),
    adminName: String(adminName || "Admin"),
    device: String(device || "This Device"),
    changedBy: String(changedBy || "Founder"),
    timestamp: formatTimestamp()
  });
  if (state.passwordChangeRecords.length > 150) {
    state.passwordChangeRecords = state.passwordChangeRecords.slice(0, 150);
  }
}

function sortPostsForFeed(posts) {
  return [...posts].sort((a, b) => {
    if (Boolean(a.pinned) !== Boolean(b.pinned)) {
      return a.pinned ? -1 : 1;
    }
    return (Number(b.id) || 0) - (Number(a.id) || 0);
  });
}

async function loadState() {
  const store = getDataStore();
  const saved = await store.get("state", { type: "json" });
  if (!saved || typeof saved !== "object") {
    const initial = structuredClone(DEFAULT_STATE);
    await store.setJSON("state", initial);
    return initial;
  }
  const rawPosts = Array.isArray(saved.posts) ? saved.posts : structuredClone(DEFAULT_STATE.posts);
  return {
    users: Array.isArray(saved.users) ? saved.users : [],
    usedInviteCodes: Array.isArray(saved.usedInviteCodes) ? saved.usedInviteCodes : [],
    adminInviteClaims: Array.isArray(saved.adminInviteClaims) ? saved.adminInviteClaims : [],
    pendingAdminRequests: Array.isArray(saved.pendingAdminRequests)
      ? saved.pendingAdminRequests
      : [],
    passwordChangeRecords: Array.isArray(saved.passwordChangeRecords)
      ? saved.passwordChangeRecords
      : [],
    adminUsage: Array.isArray(saved.adminUsage) ? saved.adminUsage : [],
    loginLogs: Array.isArray(saved.loginLogs) ? saved.loginLogs : [],
    auditLogs: Array.isArray(saved.auditLogs) ? saved.auditLogs : [],
    founderNameOverride: saved.founderNameOverride ? String(saved.founderNameOverride) : null,
    founderPasswordHash: saved.founderPasswordHash || null,
    posts: rawPosts.map((p, idx) => normalizePost(p, idx + 1))
  };
}

async function saveState(state) {
  const store = getDataStore();
  await store.setJSON("state", state);
}

function jsonResponse(payload, status = 200) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });
}

function getBearerToken(req) {
  const authHeader = req.headers.get("authorization") || "";
  if (!authHeader.toLowerCase().startsWith("bearer ")) return "";
  return authHeader.slice(7).trim();
}

function getSessionUser(req) {
  const token = getBearerToken(req);
  if (!token) return null;
  const session = sessions.get(token);
  if (!session) return null;
  if (Date.now() > session.expiresAt) {
    sessions.delete(token);
    return null;
  }
  return { token, ...session.user };
}

function normalizePath(pathname) {
  const idxApi = pathname.indexOf("/api/");
  if (idxApi !== -1) return pathname.slice(idxApi);
  if (pathname.endsWith("/api")) return "/api";
  const fnPrefix = "/.netlify/functions/api";
  const idxFn = pathname.indexOf(fnPrefix);
  if (idxFn !== -1) return "/api" + pathname.slice(idxFn + fnPrefix.length);
  return pathname;
}

async function readJsonBody(req) {
  try {
    return await req.json();
  } catch {
    return {};
  }
}

export default async function handler(req) {
  const url = new URL(req.url);
  const path = normalizePath(url.pathname);
  const method = req.method.toUpperCase();

  try {
    if (method === "GET" && path === "/api/auth/admin-status") {
      const name = String(url.searchParams.get("name") || "").trim().toLowerCase();
      const state = await loadState();
      const admins = state.users.filter((u) => isAdminRole(u.role));
      const isRegistered = Boolean(name && admins.some((u) => u.name.trim().toLowerCase() === name));
      const registeredCount = admins.length;
      const slotsRemaining = Math.max(0, MAX_ADMINS - registeredCount);

      return jsonResponse({
        isRegistered,
        registeredCount,
        maxAdmins: MAX_ADMINS,
        slotsRemaining
      });
    }

    if (method === "POST" && path === "/api/auth/request-pin") {
      const body = await readJsonBody(req);
      const device = String(body.device || "This Device").trim() || "This Device";
      const role = String(body.role || "Member").trim();
      const rawName = String(body.name || "").trim();

      const state = await loadState();
      const name =
        isFounderRole(role) && !rawName
          ? getFounderName(state)
          : role.toLowerCase() === "guest" && !rawName
            ? "Guest"
            : rawName;

      if (!name) {
        return jsonResponse({ error: "Display name is required." }, 400);
      }

      let consumedInviteCodeHash = "";
      let consumedInviteSlot = null;
      let assignedPin = "";

      if (isFounderRole(role)) {
        const founderPassword = String(body.adminPassword || body.founderPassword || "");
        const activeHash = state.founderPasswordHash || hashPassword(getFounderPasswordEnv());
        if (!founderPassword || hashPassword(founderPassword) !== activeHash) {
          appendAuditLog(state, name, "Founder", "Failed Founder password attempt", device);
          await saveState(state);
          return jsonResponse({ error: "Invalid special Founder password." }, 401);
        }
        const expectedFounder = getFounderName(state);
        if (expectedFounder && nameKey(name) !== nameKey(expectedFounder)) {
          return jsonResponse(
            { error: `Founder sign-in is restricted to "${expectedFounder}".` },
            403
          );
        }
      } else if (isAdminRole(role)) {
        const inviteCode = String(body.inviteCode || "").trim();
        const adminPassword = String(body.adminPassword || "");
        const admins = state.users.filter((u) => isAdminRole(u.role));
        const existingAdmin = admins.find((u) => nameKey(u.name) === nameKey(name));

        if (adminPassword.length < 4) {
          return jsonResponse({ error: "Admin password must be at least 4 characters." }, 400);
        }

        const pwHash = hashPassword(adminPassword);

        if (existingAdmin) {
          if (existingAdmin.passwordHash && existingAdmin.passwordHash !== pwHash) {
            return jsonResponse({ error: "Invalid personal password for this Admin account." }, 401);
          }
          if (!existingAdmin.passwordHash) {
            existingAdmin.passwordHash = pwHash;
          }
          assignedPin = existingAdmin.adminPin || String(crypto.randomInt(100000, 1000000));
        } else {
          if (admins.length >= MAX_ADMINS) {
            return jsonResponse({ error: `All ${MAX_ADMINS} Admin slots have been claimed.` }, 403);
          }
          const allowedCodes = getAllowedInviteCodes();
          const codeHash = hashPassword(inviteCode);
          const slotIdx = allowedCodes.findIndex((c) => hashPassword(c) === codeHash);
          const alreadyUsed = state.usedInviteCodes.includes(codeHash);

          if (!inviteCode || slotIdx === -1 || alreadyUsed) {
            return jsonResponse({ error: "Invalid or already-used Admin invite code." }, 403);
          }

          consumedInviteCodeHash = codeHash;
          consumedInviteSlot = slotIdx + 1;

          const pendingReq = {
            id: crypto.randomUUID(),
            name,
            role: "Admin",
            device,
            passwordHash: pwHash,
            inviteCodeHash: consumedInviteCodeHash,
            inviteSlot: consumedInviteSlot,
            requestedAt: new Date().toISOString(),
            timestamp: formatTimestamp(),
            status: "pending"
          };

          const existingPendingIdx = state.pendingAdminRequests.findIndex(
            (r) => r.status === "pending" && nameKey(r.name) === nameKey(name)
          );
          if (existingPendingIdx >= 0) {
            state.pendingAdminRequests[existingPendingIdx] = pendingReq;
          } else {
            state.pendingAdminRequests.unshift(pendingReq);
          }

          appendAuditLog(
            state,
            name,
            "Admin Applicant",
            `Requested Admin registration (Slot #${consumedInviteSlot})`,
            device
          );
          await saveState(state);

          return jsonResponse(
            {
              pendingApproval: true,
              message:
                "Your Admin registration request has been submitted and is waiting for Founder approval."
            },
            202
          );
        }
      }

      const pin = assignedPin || String(crypto.randomInt(100000, 1000000));
      const requestId = crypto.randomUUID();

      pendingPins.set(requestId, {
        pin,
        device,
        name,
        role,
        inviteSlot: consumedInviteSlot,
        expiresAt: Date.now() + PIN_TTL_MS
      });

      return jsonResponse({
        requestId,
        message: "6-digit device alert PIN generated.",
        deviceAlert: {
          device,
          name,
          role,
          pin,
          expiresInMinutes: 5
        }
      });
    }

    if (method === "POST" && path === "/api/auth/verify-pin") {
      const body = await readJsonBody(req);
      const requestId = String(body.requestId || "").trim();
      const pin = String(body.pin || "").trim();
      const record = pendingPins.get(requestId);

      if (!record) {
        return jsonResponse({ error: "PIN request not found or expired. Request a new PIN." }, 400);
      }
      if (Date.now() > record.expiresAt) {
        pendingPins.delete(requestId);
        return jsonResponse({ error: "This 6-digit PIN has expired. Request a new one." }, 400);
      }
      if (record.pin !== pin) {
        return jsonResponse({ error: "Incorrect 6-digit PIN. Please try again." }, 401);
      }

      pendingPins.delete(requestId);

      const state = await loadState();
      const nowIso = new Date().toISOString();
      const nowFormatted = formatTimestamp();
      const existingIdx = state.users.findIndex(
        (u) =>
          nameKey(u.name) === nameKey(record.name) &&
          String(u.role).toLowerCase() === record.role.toLowerCase()
      );

      let savedUser;
      if (existingIdx >= 0) {
        savedUser = {
          ...state.users[existingIdx],
          device: record.device,
          avatar:
            state.users[existingIdx].avatar ||
            (isFounderRole(record.role) ? "👑" : isAdminRole(record.role) ? "🛡️" : "✨"),
          bio: state.users[existingIdx].bio || "",
          ...(isAdminRole(record.role)
            ? { adminPin: state.users[existingIdx].adminPin || pin }
            : {}),
          lastLoginAt: nowIso,
          lastSeen: nowFormatted
        };
        state.users[existingIdx] = savedUser;
      } else {
        savedUser = {
          id: crypto.randomUUID(),
          name: record.name,
          role: record.role,
          device: record.device,
          avatar: isFounderRole(record.role)
            ? "👑"
            : isAdminRole(record.role)
              ? "🛡️"
              : record.role.toLowerCase() === "guest"
                ? "👤"
                : "✨",
          bio: "",
          ...(isAdminRole(record.role) ? { adminPin: pin } : {}),
          createdAt: nowIso,
          lastLoginAt: nowIso,
          lastSeen: nowFormatted
        };
        state.users.push(savedUser);
      }

      if (isAdminRole(record.role)) {
        state.adminInviteClaims = Array.isArray(state.adminInviteClaims) ? state.adminInviteClaims : [];
        const claimIdx = state.adminInviteClaims.findIndex(
          (c) => nameKey(c.name) === nameKey(savedUser.name)
        );
        if (claimIdx >= 0) {
          state.adminInviteClaims[claimIdx] = {
            ...state.adminInviteClaims[claimIdx],
            name: savedUser.name,
            role: "Admin",
            device: savedUser.device,
            lastSeenAt: nowIso
          };
        } else {
          state.adminInviteClaims.push({
            slot: record.inviteSlot || state.adminInviteClaims.length + 1,
            name: savedUser.name,
            role: "Admin",
            device: savedUser.device,
            claimedAt: nowIso,
            lastSeenAt: nowIso
          });
        }

        state.adminUsage = Array.isArray(state.adminUsage) ? state.adminUsage : [];
        state.adminUsage.unshift({
          id: crypto.randomUUID(),
          name: savedUser.name,
          adminName: savedUser.name,
          device: savedUser.device,
          usedAt: nowIso,
          timestamp: nowFormatted
        });
        if (state.adminUsage.length > 200) state.adminUsage = state.adminUsage.slice(0, 200);
      }

      appendLoginLog(state, savedUser.name, savedUser.role, savedUser.device, "LOGIN_VERIFIED");
      appendAuditLog(state, savedUser.name, savedUser.role, "Signed in via 6-digit PIN", savedUser.device);
      await saveState(state);

      const user = {
        name: savedUser.name,
        role: savedUser.role,
        device: savedUser.device,
        avatar: savedUser.avatar,
        bio: savedUser.bio
      };
      const token = crypto.randomBytes(24).toString("hex");
      sessions.set(token, {
        user,
        expiresAt: Date.now() + SESSION_TTL_MS
      });

      return jsonResponse({
        message: `Signed in as ${user.name} (${user.role}).`,
        user,
        token
      });
    }

    if (method === "POST" && path === "/api/auth/change-admin-password") {
      const body = await readJsonBody(req);
      const name = String(body.name || "").trim();
      const currentPassword = String(body.currentPassword || "");
      const newPassword = String(body.newPassword || "");

      if (!name || !currentPassword || newPassword.length < 4) {
        return jsonResponse(
          { error: "Provide Admin name, current password, and a new password (min 4 chars)." },
          400
        );
      }

      const state = await loadState();
      const adminIndex = state.users.findIndex(
        (u) => isAdminRole(u.role) && nameKey(u.name) === nameKey(name)
      );

      if (adminIndex === -1) {
        return jsonResponse({ error: "Registered Admin account not found." }, 404);
      }
      if (state.users[adminIndex].passwordHash !== hashPassword(currentPassword)) {
        return jsonResponse({ error: "Current password is incorrect." }, 401);
      }

      state.users[adminIndex].passwordHash = hashPassword(newPassword);
      state.users[adminIndex].updatedAt = formatTimestamp();
      appendPasswordChangeRecord(
        state,
        state.users[adminIndex].name,
        state.users[adminIndex].device || "This Device",
        state.users[adminIndex].name
      );
      appendAuditLog(state, state.users[adminIndex].name, "Admin", "Changed Admin password");
      await saveState(state);

      return jsonResponse({ message: "Admin password updated successfully." });
    }

    if (method === "POST" && path === "/api/auth/change-founder-password") {
      const sessionUser = getSessionUser(req);
      if (!sessionUser || !isFounderRole(sessionUser.role)) {
        return jsonResponse({ error: "Only the Founder can change the Founder password." }, 403);
      }

      const body = await readJsonBody(req);
      const currentPassword = String(body.currentPassword || "");
      const newPassword = String(body.newPassword || "");

      if (!currentPassword || newPassword.length < 6) {
        return jsonResponse(
          { error: "Provide current Founder password and a new password (min 6 chars)." },
          400
        );
      }

      const state = await loadState();
      const activeHash = state.founderPasswordHash || hashPassword(getFounderPasswordEnv());
      if (hashPassword(currentPassword) !== activeHash) {
        return jsonResponse({ error: "Current Founder password is incorrect." }, 401);
      }

      state.founderPasswordHash = hashPassword(newPassword);
      appendAuditLog(
        state,
        sessionUser.name,
        "Founder",
        "Updated special Founder password",
        sessionUser.device
      );
      await saveState(state);

      return jsonResponse({ message: "Special Founder password updated successfully." });
    }

    if (method === "PATCH" && path === "/api/auth/profile") {
      const sessionUser = getSessionUser(req);
      if (!sessionUser || String(sessionUser.role).toLowerCase() === "guest") {
        return jsonResponse(
          { error: "Only signed-in Members, Admins, or Founder can update profiles." },
          403
        );
      }

      const body = await readJsonBody(req);
      const rawAvatar = String(body.avatar || "✨").trim();
      const isDataImage = /^data:image\/(png|jpeg|jpg|webp|gif);base64,/i.test(rawAvatar);
      const avatar = isDataImage
        ? rawAvatar.slice(0, 450_000)
        : rawAvatar.slice(0, 12) || "✨";
      const bio = String(body.bio || "").trim().replace(/\s+/g, " ").slice(0, 140);

      const state = await loadState();
      const idx = state.users.findIndex(
        (u) =>
          nameKey(u.name) === nameKey(sessionUser.name) &&
          String(u.role).toLowerCase() === String(sessionUser.role).toLowerCase()
      );
      if (idx >= 0) {
        state.users[idx].avatar = avatar;
        state.users[idx].bio = bio;
      }

      appendAuditLog(state, sessionUser.name, sessionUser.role, "Updated profile badge/bio", bio || avatar);
      await saveState(state);

      const updatedUser = {
        name: sessionUser.name,
        role: sessionUser.role,
        device: sessionUser.device,
        avatar,
        bio
      };
      sessions.get(sessionUser.token).user = updatedUser;

      return jsonResponse({ message: "Profile updated.", user: updatedUser });
    }

    if (method === "GET" && path === "/api/auth/me") {
      const sessionUser = getSessionUser(req);
      if (!sessionUser) {
        return jsonResponse({ authenticated: false, user: null });
      }
      return jsonResponse({
        authenticated: true,
        user: {
          name: sessionUser.name,
          role: sessionUser.role,
          device: sessionUser.device,
          avatar: sessionUser.avatar || "✨",
          bio: sessionUser.bio || ""
        }
      });
    }

    if (method === "POST" && path === "/api/auth/logout") {
      const sessionUser = getSessionUser(req);
      if (sessionUser) {
        sessions.delete(sessionUser.token);
        const state = await loadState();
        appendLoginLog(state, sessionUser.name, sessionUser.role, sessionUser.device, "LOGOUT");
        appendAuditLog(state, sessionUser.name, sessionUser.role, "Signed out");
        await saveState(state);
      }
      return jsonResponse({ ok: true });
    }

    if (method === "GET" && path === "/api/admin/overview") {
      const sessionUser = getSessionUser(req);
      if (!sessionUser || !isAdminOrFounder(sessionUser.role)) {
        return jsonResponse({ error: "Admin or Founder access required." }, 403);
      }

      const state = await loadState();
      const admins = state.users.filter((u) => isAdminRole(u.role));
      const allowedCodes = getAllowedInviteCodes();
      const inviteStatuses = allowedCodes.map((code, idx) => {
        const slotNumber = idx + 1;
        const claim = (state.adminInviteClaims || []).find((c) => Number(c.slot) === slotNumber) || null;
        return {
          slot: slotNumber,
          label: `Invite Slot #${slotNumber}`,
          used: state.usedInviteCodes.includes(hashPassword(code)) || Boolean(claim),
          claimedBy: claim?.name || null,
          device: claim?.device || null
        };
      });

      return jsonResponse({
        maxAdmins: MAX_ADMINS,
        registeredAdminsCount: admins.length,
        slotsRemaining: Math.max(0, MAX_ADMINS - admins.length),
        users: state.users.map((u) => ({
          id: u.id,
          name: u.name,
          role: u.role,
          avatar: u.avatar || "✨",
          bio: u.bio || "",
          device: u.device || "This Device",
          lastLoginAt: u.lastLoginAt || u.createdAt || null
        })),
        inviteStatuses,
        auditLogs: (state.auditLogs || []).slice(0, 30)
      });
    }

    if (method === "GET" && path === "/api/founder/overview") {
      const sessionUser = getSessionUser(req);
      if (!sessionUser || !isFounderRole(sessionUser.role)) {
        return jsonResponse({ error: "Founder access only." }, 403);
      }

      const state = await loadState();
      const activeFounderName = getFounderName(state);
      const admins = state.users
        .filter((u) => isAdminRole(u.role))
        .map((a) => {
          const claim = (state.adminInviteClaims || []).find(
            (c) => nameKey(c.name) === nameKey(a.name)
          );
          return {
            id: a.id,
            name: a.name,
            role: "Admin",
            device: a.device || claim?.device || "This Device",
            adminPin: a.adminPin || "Not set yet",
            password: a.passwordHash ? "••••••" : "Not set",
            updatedAt: a.updatedAt || "",
            slot: claim?.slot || null,
            lastLoginAt: a.lastLoginAt || a.createdAt || null
          };
        });

      const pendingAdminRequests = (state.pendingAdminRequests || [])
        .filter((r) => r.status === "pending")
        .map((r) => ({
          ...r,
          timestamp: r.timestamp || r.requestedAt || ""
        }));

      const adminUsageLogs = (state.adminUsage || []).slice(0, 100).map((u) => ({
        ...u,
        name: u.name || u.adminName || "Admin",
        timestamp: u.timestamp || u.usedAt || ""
      }));

      return jsonResponse({
        founderName: activeFounderName,
        founderDevice: sessionUser.device,
        totalRegisteredUsers: state.users.length,
        registeredAdminsCount: admins.length,
        maxAdmins: MAX_ADMINS,
        slotsRemaining: Math.max(0, MAX_ADMINS - admins.length),
        users: state.users.map((u) => ({
          id: u.id,
          name: u.name,
          role: u.role,
          device: u.device || "This Device",
          avatar: u.avatar || "✨",
          bio: u.bio || "",
          createdAt: u.createdAt || null,
          lastLoginAt: u.lastLoginAt || u.createdAt || null,
          lastSeen: u.lastSeen || u.lastLoginAt || u.createdAt || ""
        })),
        admins,
        pendingAdminRequests,
        passwordChangeRecords: (state.passwordChangeRecords || []).slice(0, 100),
        adminUsage: adminUsageLogs,
        adminUsageLogs,
        loginLogs: (state.loginLogs || []).slice(0, 100),
        auditLogs: (state.auditLogs || []).slice(0, 100)
      });
    }

    if (method === "PATCH" && path === "/api/founder/profile") {
      const sessionUser = getSessionUser(req);
      if (!sessionUser || !isFounderRole(sessionUser.role)) {
        return jsonResponse({ error: "Only the Founder can update Founder credentials." }, 403);
      }

      const body = await readJsonBody(req);
      const nextFounderName = String(body.founderName || body.name || "").trim();
      const nextFounderPassword = String(body.founderPassword || body.password || "").trim();

      if (nextFounderName.length < 2) {
        return jsonResponse({ error: "Founder name must be at least 2 characters." }, 400);
      }
      if (nextFounderPassword.length < 6) {
        return jsonResponse({ error: "Founder password must be at least 6 characters." }, 400);
      }

      const state = await loadState();
      state.founderNameOverride = nextFounderName;
      state.founderPasswordHash = hashPassword(nextFounderPassword);

      const founderUserIdx = state.users.findIndex((u) => isFounderRole(u.role));
      if (founderUserIdx >= 0) {
        state.users[founderUserIdx].name = nextFounderName;
        state.users[founderUserIdx].updatedAt = formatTimestamp();
      }

      const updatedUser = {
        ...sessionUser,
        name: nextFounderName
      };
      sessions.set(sessionUser.token, {
        user: updatedUser,
        expiresAt: Date.now() + SESSION_TTL_MS
      });

      appendAuditLog(
        state,
        nextFounderName,
        "Founder",
        "Updated Founder display name and password",
        sessionUser.device
      );
      await saveState(state);

      return jsonResponse({
        message: "Founder credentials updated.",
        user: updatedUser
      });
    }

    if (method === "PATCH" && path.startsWith("/api/founder/admins/") && path.endsWith("/password")) {
      const sessionUser = getSessionUser(req);
      if (!sessionUser || !isFounderRole(sessionUser.role)) {
        return jsonResponse({ error: "Only the Founder can reset Admin passwords." }, 403);
      }

      const targetId = decodeURIComponent(
        path.slice("/api/founder/admins/".length, -"/password".length)
      );
      const body = await readJsonBody(req);
      const nextPassword = String(body.password || "").trim();
      if (nextPassword.length < 4) {
        return jsonResponse({ error: "Personal Admin password must be at least 4 characters." }, 400);
      }

      const state = await loadState();
      const adminIdx = state.users.findIndex((u) => String(u.id) === targetId && isAdminRole(u.role));
      if (adminIdx === -1) {
        return jsonResponse({ error: "Admin account not found." }, 404);
      }

      state.users[adminIdx].passwordHash = hashPassword(nextPassword);
      state.users[adminIdx].updatedAt = formatTimestamp();
      appendPasswordChangeRecord(
        state,
        state.users[adminIdx].name,
        state.users[adminIdx].device || "This Device",
        sessionUser.name
      );
      appendAuditLog(
        state,
        sessionUser.name,
        "Founder",
        `Reset password for Admin "${state.users[adminIdx].name}"`,
        state.users[adminIdx].device || "This Device"
      );
      await saveState(state);

      return jsonResponse({
        message: `Updated password for ${state.users[adminIdx].name}.`
      });
    }

    if (method === "POST" && path.startsWith("/api/founder/admins/") && path.endsWith("/pin")) {
      const sessionUser = getSessionUser(req);
      if (!sessionUser || !isFounderRole(sessionUser.role)) {
        return jsonResponse({ error: "Only the Founder can change Admin PINs." }, 403);
      }

      const targetId = decodeURIComponent(
        path.slice("/api/founder/admins/".length, -"/pin".length)
      );
      const body = await readJsonBody(req);
      const rawPin = String(body.pin || "").trim();
      const nextPin = rawPin || String(crypto.randomInt(100000, 1000000));
      if (!/^\d{6}$/.test(nextPin)) {
        return jsonResponse({ error: "Admin PIN must be 6 digits." }, 400);
      }

      const state = await loadState();
      const adminIdx = state.users.findIndex((u) => String(u.id) === targetId && isAdminRole(u.role));
      if (adminIdx === -1) {
        return jsonResponse({ error: "Admin account not found." }, 404);
      }

      state.users[adminIdx].adminPin = nextPin;
      appendAuditLog(
        state,
        sessionUser.name,
        "Founder",
        `Updated 6-digit PIN for Admin "${state.users[adminIdx].name}"`,
        state.users[adminIdx].device || "This Device"
      );
      await saveState(state);

      return jsonResponse({
        message: `Updated PIN for ${state.users[adminIdx].name}.`,
        admin: { id: state.users[adminIdx].id, name: state.users[adminIdx].name, adminPin: nextPin }
      });
    }

    if (
      method === "POST" &&
      path.startsWith("/api/founder/admin-requests/") &&
      path.endsWith("/approve")
    ) {
      const sessionUser = getSessionUser(req);
      if (!sessionUser || !isFounderRole(sessionUser.role)) {
        return jsonResponse({ error: "Only the Founder can approve Admin requests." }, 403);
      }

      const requestId = decodeURIComponent(
        path.slice("/api/founder/admin-requests/".length, -"/approve".length)
      );
      const state = await loadState();
      const reqIdx = (state.pendingAdminRequests || []).findIndex(
        (r) => String(r.id) === requestId && r.status === "pending"
      );
      if (reqIdx === -1) {
        return jsonResponse({ error: "Pending Admin request not found." }, 404);
      }

      const admins = state.users.filter((u) => isAdminRole(u.role));
      if (admins.length >= MAX_ADMINS) {
        return jsonResponse({ error: `Admin limit (${MAX_ADMINS}) reached.` }, 400);
      }

      const pendingReq = state.pendingAdminRequests[reqIdx];
      const assignedPin = String(crypto.randomInt(100000, 1000000));
      const newAdmin = {
        id: crypto.randomUUID(),
        name: pendingReq.name,
        role: "Admin",
        device: pendingReq.device || "This Device",
        avatar: "🛡️",
        bio: "",
        passwordHash: pendingReq.passwordHash,
        adminPin: assignedPin,
        createdAt: new Date().toISOString(),
        lastLoginAt: null
      };
      state.users.push(newAdmin);

      if (pendingReq.inviteCodeHash && !state.usedInviteCodes.includes(pendingReq.inviteCodeHash)) {
        state.usedInviteCodes.push(pendingReq.inviteCodeHash);
      }

      state.adminInviteClaims = Array.isArray(state.adminInviteClaims) ? state.adminInviteClaims : [];
      state.adminInviteClaims.push({
        slot: pendingReq.inviteSlot || state.adminInviteClaims.length + 1,
        name: pendingReq.name,
        role: "Admin",
        device: pendingReq.device || "This Device",
        claimedAt: new Date().toISOString(),
        lastSeenAt: null
      });

      state.pendingAdminRequests[reqIdx].status = "approved";
      state.pendingAdminRequests[reqIdx].reviewedAt = new Date().toISOString();

      appendAuditLog(
        state,
        sessionUser.name,
        "Founder",
        `Approved Admin registration for "${pendingReq.name}" (PIN ${assignedPin})`,
        pendingReq.device || "This Device"
      );
      await saveState(state);

      return jsonResponse({
        message: `Approved ${pendingReq.name} as Admin with 6-digit PIN ${assignedPin}.`,
        assignedPin
      });
    }

    if (
      method === "POST" &&
      path.startsWith("/api/founder/admin-requests/") &&
      (path.endsWith("/decline") || path.endsWith("/reject"))
    ) {
      const sessionUser = getSessionUser(req);
      if (!sessionUser || !isFounderRole(sessionUser.role)) {
        return jsonResponse({ error: "Only the Founder can decline Admin requests." }, 403);
      }

      const suffix = path.endsWith("/reject") ? "/reject" : "/decline";
      const requestId = decodeURIComponent(
        path.slice("/api/founder/admin-requests/".length, -suffix.length)
      );
      const state = await loadState();
      const reqIdx = (state.pendingAdminRequests || []).findIndex(
        (r) => String(r.id) === requestId && r.status === "pending"
      );
      if (reqIdx === -1) {
        return jsonResponse({ error: "Pending Admin request not found." }, 404);
      }

      const declinedReq = state.pendingAdminRequests[reqIdx];
      state.pendingAdminRequests[reqIdx].status = "declined";
      state.pendingAdminRequests[reqIdx].reviewedAt = new Date().toISOString();

      appendAuditLog(
        state,
        sessionUser.name,
        "Founder",
        `Declined Admin registration request from "${declinedReq.name}"`,
        declinedReq.device || "This Device"
      );
      await saveState(state);

      return jsonResponse({ message: `Declined Admin request from ${declinedReq.name}.` });
    }

    if (method === "DELETE" && path.startsWith("/api/founder/admins/")) {
      const sessionUser = getSessionUser(req);
      if (!sessionUser || !isFounderRole(sessionUser.role)) {
        return jsonResponse({ error: "Only the Founder can delete Admin registrations." }, 403);
      }

      const targetId = decodeURIComponent(path.slice("/api/founder/admins/".length));
      const releaseInvite = String(url.searchParams.get("releaseInvite") || "").toLowerCase() === "true";

      const state = await loadState();
      const idx = state.users.findIndex((u) => String(u.id) === targetId && isAdminRole(u.role));
      if (idx === -1) {
        return jsonResponse({ error: "Admin account not found." }, 404);
      }

      const removedAdmin = state.users[idx];
      state.users.splice(idx, 1);

      const matchingClaims = (state.adminInviteClaims || []).filter(
        (c) => nameKey(c.name) === nameKey(removedAdmin.name)
      );
      state.adminInviteClaims = (state.adminInviteClaims || []).filter(
        (c) => nameKey(c.name) !== nameKey(removedAdmin.name)
      );

      if (releaseInvite && matchingClaims.length > 0) {
        const allowedCodes = getAllowedInviteCodes();
        for (const claim of matchingClaims) {
          const code = allowedCodes[Number(claim.slot) - 1];
          if (code) {
            const h = hashPassword(code);
            state.usedInviteCodes = (state.usedInviteCodes || []).filter((x) => x !== h);
          }
        }
      }

      for (const [token, s] of sessions.entries()) {
        if (nameKey(s?.user?.name) === nameKey(removedAdmin.name)) {
          sessions.delete(token);
        }
      }

      appendAuditLog(
        state,
        sessionUser.name,
        "Founder",
        `Deleted Admin registration for "${removedAdmin.name}"`,
        removedAdmin.device || "This Device"
      );
      await saveState(state);

      return jsonResponse({ ok: true, deletedAdmin: removedAdmin.name });
    }

    // Feed routes
    if (method === "GET" && path === "/api/posts") {
      const state = await loadState();
      return jsonResponse({ posts: sortPostsForFeed(state.posts) });
    }

    if (method === "POST" && path === "/api/posts") {
      const sessionUser = getSessionUser(req);
      if (!sessionUser) {
        return jsonResponse({ error: "Authentication required. Please sign in." }, 401);
      }
      if (String(sessionUser.role).toLowerCase() === "guest") {
        return jsonResponse({ error: "Guests cannot publish posts." }, 403);
      }

      const body = await readJsonBody(req);
      const title = String(body.title || "").trim();
      const content = String(body.content || "").trim();
      const category = normalizeCategory(body.category);
      const pinPost = Boolean(body.pinned) && isAdminOrFounder(sessionUser.role);
      const attachments = normalizeAttachments(body.attachments);

      if (!title || !content) {
        return jsonResponse({ error: "Both title and content are required." }, 400);
      }

      const state = await loadState();
      const nextId = state.posts.reduce((max, p) => Math.max(max, Number(p.id) || 0), 0) + 1;

      const newPost = normalizePost(
        {
          id: nextId,
          title: title.slice(0, 140),
          content: content.slice(0, 4000),
          category,
          author: sessionUser.name,
          role: sessionUser.role,
          avatar:
            sessionUser.avatar ||
            (isFounderRole(sessionUser.role)
              ? "👑"
              : isAdminRole(sessionUser.role)
                ? "🛡️"
                : "✨"),
          bio: sessionUser.bio || "",
          timestamp: formatTimestamp(),
          pinned: pinPost,
          editedAt: null,
          attachments,
          reactions: { heart: 0, fire: 0, clap: 0, laugh: 0 },
          replies: [],
          flags: []
        },
        nextId
      );

      state.posts.unshift(newPost);
      appendAuditLog(state, sessionUser.name, sessionUser.role, `Published [${category}] post`, newPost.title);
      await saveState(state);

      return jsonResponse({ post: newPost }, 201);
    }

    if (method === "PATCH" && path.endsWith("/pin") && path.startsWith("/api/posts/")) {
      const sessionUser = getSessionUser(req);
      if (!sessionUser || !isAdminOrFounder(sessionUser.role)) {
        return jsonResponse({ error: "Only Admins or Founder can pin or unpin posts." }, 403);
      }

      const rawId = decodeURIComponent(path.slice("/api/posts/".length, -"/pin".length));
      const state = await loadState();
      const post = state.posts.find((p) => String(p.id) === String(rawId));
      if (!post) {
        return jsonResponse({ error: "Post not found." }, 404);
      }

      post.pinned = !Boolean(post.pinned);
      appendAuditLog(
        state,
        sessionUser.name,
        sessionUser.role,
        post.pinned ? "Pinned post" : "Unpinned post",
        post.title
      );
      await saveState(state);
      return jsonResponse({ post });
    }

    if (method === "POST" && path.endsWith("/react") && path.startsWith("/api/posts/")) {
      const body = await readJsonBody(req);
      const reaction = String(body.reaction || "").trim().toLowerCase();
      if (!ALLOWED_REACTIONS.includes(reaction)) {
        return jsonResponse({ error: "Unsupported reaction type." }, 400);
      }

      const rawId = decodeURIComponent(path.slice("/api/posts/".length, -"/react".length));
      const state = await loadState();
      const post = state.posts.find((p) => String(p.id) === String(rawId));
      if (!post) {
        return jsonResponse({ error: "Post not found." }, 404);
      }

      post.reactions = post.reactions || { heart: 0, fire: 0, clap: 0, laugh: 0 };
      post.reactions[reaction] = (Number(post.reactions[reaction]) || 0) + 1;
      await saveState(state);

      return jsonResponse({ reactions: post.reactions });
    }

    if (method === "POST" && path.endsWith("/replies") && path.startsWith("/api/posts/")) {
      const sessionUser = getSessionUser(req);
      if (!sessionUser || String(sessionUser.role).toLowerCase() === "guest") {
        return jsonResponse({ error: "Sign in as a Member, Admin, or Founder to reply." }, 403);
      }

      const body = await readJsonBody(req);
      const text = String(body.text || "").trim();
      if (!text) {
        return jsonResponse({ error: "Reply message is required." }, 400);
      }

      const rawId = decodeURIComponent(path.slice("/api/posts/".length, -"/replies".length));
      const state = await loadState();
      const post = state.posts.find((p) => String(p.id) === String(rawId));
      if (!post) {
        return jsonResponse({ error: "Post not found." }, 404);
      }

      const reply = {
        id: crypto.randomUUID(),
        author: sessionUser.name,
        role: sessionUser.role,
        text: text.slice(0, 600),
        timestamp: formatTimestamp()
      };
      post.replies = Array.isArray(post.replies) ? post.replies : [];
      post.replies.push(reply);
      appendAuditLog(state, sessionUser.name, sessionUser.role, "Replied to post", post.title);
      await saveState(state);

      return jsonResponse({ reply, replies: post.replies }, 201);
    }

    if (method === "POST" && path.endsWith("/flag") && path.startsWith("/api/posts/")) {
      const sessionUser = getSessionUser(req);
      const actorName = sessionUser?.name || "Guest";
      const actorRole = sessionUser?.role || "Guest";
      const body = await readJsonBody(req);
      const reason = String(body.reason || "Needs moderator review").trim().slice(0, 200);

      const rawId = decodeURIComponent(path.slice("/api/posts/".length, -"/flag".length));
      const state = await loadState();
      const post = state.posts.find((p) => String(p.id) === String(rawId));
      if (!post) {
        return jsonResponse({ error: "Post not found." }, 404);
      }

      post.flags = Array.isArray(post.flags) ? post.flags : [];
      post.flags.push({
        by: actorName,
        role: actorRole,
        reason,
        timestamp: formatTimestamp()
      });

      appendAuditLog(state, actorName, actorRole, "Flagged post for review", post.title);
      await saveState(state);

      return jsonResponse({ flags: post.flags, message: "Post flagged for review." });
    }

    if (method === "DELETE" && path.endsWith("/flags") && path.startsWith("/api/posts/")) {
      const sessionUser = getSessionUser(req);
      if (!sessionUser || !isAdminOrFounder(sessionUser.role)) {
        return jsonResponse({ error: "Only Admins or Founder can clear flags." }, 403);
      }

      const rawId = decodeURIComponent(path.slice("/api/posts/".length, -"/flags".length));
      const state = await loadState();
      const post = state.posts.find((p) => String(p.id) === String(rawId));
      if (!post) {
        return jsonResponse({ error: "Post not found." }, 404);
      }

      post.flags = [];
      appendAuditLog(state, sessionUser.name, sessionUser.role, "Cleared post flags", post.title);
      await saveState(state);

      return jsonResponse({ flags: [] });
    }

    if (method === "PATCH" && path.startsWith("/api/posts/")) {
      const sessionUser = getSessionUser(req);
      if (!sessionUser || String(sessionUser.role).toLowerCase() === "guest") {
        return jsonResponse({ error: "Sign in as a Member, Admin, or Founder to edit posts." }, 403);
      }

      const body = await readJsonBody(req);
      const title = String(body.title || "").trim();
      const content = String(body.content || "").trim();
      const category = normalizeCategory(body.category);
      if (!title || !content) {
        return jsonResponse({ error: "Title and content are required." }, 400);
      }

      const rawId = decodeURIComponent(path.slice("/api/posts/".length));
      const state = await loadState();
      const post = state.posts.find((p) => String(p.id) === String(rawId));
      if (!post) {
        return jsonResponse({ error: "Post not found." }, 404);
      }

      const privileged = isAdminOrFounder(sessionUser.role);
      const isAuthor = post.author.trim().toLowerCase() === sessionUser.name.trim().toLowerCase();
      if (!privileged && !isAuthor) {
        return jsonResponse(
          { error: "Only the post author, an Admin, or Founder can edit this post." },
          403
        );
      }

      post.title = title.slice(0, 140);
      post.content = content.slice(0, 4000);
      post.category = category;
      post.editedAt = formatTimestamp();

      appendAuditLog(state, sessionUser.name, sessionUser.role, "Edited post", post.title);
      await saveState(state);

      return jsonResponse({ post });
    }

    if (method === "DELETE" && path.startsWith("/api/posts/")) {
      const sessionUser = getSessionUser(req);
      if (!sessionUser) {
        return jsonResponse({ error: "Authentication required. Please sign in." }, 401);
      }

      const rawId = decodeURIComponent(path.slice("/api/posts/".length));
      const state = await loadState();
      const idx = state.posts.findIndex((p) => String(p.id) === String(rawId));

      if (idx === -1) {
        return jsonResponse({ error: "Post not found." }, 404);
      }

      const targetPost = state.posts[idx];
      if (!canDeletePost(targetPost, sessionUser)) {
        return jsonResponse(
          { error: "Only Founder, Admins, or the post author can delete this post." },
          403
        );
      }

      const deletedTitle = targetPost.title;
      state.posts.splice(idx, 1);
      appendAuditLog(state, sessionUser.name, sessionUser.role, "Deleted post", deletedTitle);
      await saveState(state);

      return jsonResponse({ ok: true, deletedId: targetPost.id });
    }

    return jsonResponse({ error: "Not found." }, 404);
  } catch (err) {
    console.error("Netlify API error:", err);
    return jsonResponse(
      { error: err?.message || "Internal server error in Netlify Function." },
      500
    );
  }
}
