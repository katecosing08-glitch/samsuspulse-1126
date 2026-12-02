import crypto from "node:crypto";
import { getStore } from "@netlify/blobs";
import { hashPassword, canDeletePost } from "./auth.mjs";

const MAX_ADMINS = 5;
const PIN_TTL_MS = 5 * 60 * 1000;
const SESSION_TTL_MS = 24 * 60 * 60 * 1000;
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
  posts: [
    {
      id: 1,
      title: "Welcome to SamsusPulse",
      content: "SamsusPulse live community board is online and ready for updates.",
      author: "Admin",
      role: "Admin",
      timestamp: "11/27/2026, 6:30:00 PM"
    }
  ]
};

// In-memory maps for short-lived PINs and session tokens during warm function invocations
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

function getDataStore() {
  return getStore("samsuspulse-data");
}

async function loadState() {
  const store = getDataStore();
  const saved = await store.get("state", { type: "json" });
  if (!saved || typeof saved !== "object") {
    const initial = structuredClone(DEFAULT_STATE);
    await store.setJSON("state", initial);
    return initial;
  }
  return {
    users: Array.isArray(saved.users) ? saved.users : [],
    usedInviteCodes: Array.isArray(saved.usedInviteCodes) ? saved.usedInviteCodes : [],
    posts: Array.isArray(saved.posts) ? saved.posts : structuredClone(DEFAULT_STATE.posts)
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
  // Handle both /api/... (via redirect) and /.netlify/functions/api/...
  const idxApi = pathname.indexOf("/api/");
  if (idxApi !== -1) return pathname.slice(idxApi);
  if (pathname.endsWith("/api")) return "/api";
  const fnPrefix = "/.netlify/functions/api";
  const idxFn = pathname.indexOf(fnPrefix);
  if (idxFn !== -1) return "/api" + pathname.slice(idxFn + fnPrefix.length);
  return pathname;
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
    // 1. GET /api/auth/admin-status
    if (method === "GET" && path === "/api/auth/admin-status") {
      const name = String(url.searchParams.get("name") || "").trim().toLowerCase();
      const state = await loadState();
      const admins = state.users.filter((u) => String(u.role).toLowerCase() === "admin");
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

    // 2. POST /api/auth/request-pin
    if (method === "POST" && path === "/api/auth/request-pin") {
      const body = await readJsonBody(req);
      const device = String(body.device || "This Device").trim() || "This Device";
      const role = String(body.role || "Member").trim();
      const rawName = String(body.name || "").trim();
      const name = role.toLowerCase() === "guest" && !rawName ? "Guest" : rawName;

      if (!name) {
        return jsonResponse({ error: "Display name is required." }, 400);
      }

      const state = await loadState();

      if (role.toLowerCase() === "admin") {
        const inviteCode = String(body.inviteCode || "").trim();
        const adminPassword = String(body.adminPassword || "");
        const admins = state.users.filter((u) => String(u.role).toLowerCase() === "admin");
        const existingAdmin = admins.find((u) => u.name.trim().toLowerCase() === name.toLowerCase());

        if (adminPassword.length < 6) {
          return jsonResponse({ error: "Admin password must be at least 6 characters." }, 400);
        }

        const pwHash = hashPassword(adminPassword);

        if (existingAdmin) {
          if (existingAdmin.passwordHash !== pwHash) {
            return jsonResponse({ error: "Invalid personal password for this Admin account." }, 401);
          }
        } else {
          if (admins.length >= MAX_ADMINS) {
            return jsonResponse({ error: `All ${MAX_ADMINS} Admin slots have been claimed.` }, 403);
          }
          const allowedCodes = getAllowedInviteCodes();
          const codeHash = hashPassword(inviteCode);
          const isValidInvite = allowedCodes.some((c) => hashPassword(c) === codeHash);
          const alreadyUsed = state.usedInviteCodes.includes(codeHash);

          if (!inviteCode || !isValidInvite || alreadyUsed) {
            return jsonResponse(
              { error: "Invalid or already-used Admin invite code." },
              403
            );
          }

          state.users.push({
            id: crypto.randomUUID(),
            name,
            role: "Admin",
            passwordHash: pwHash,
            createdAt: new Date().toISOString()
          });
          state.usedInviteCodes.push(codeHash);
          await saveState(state);
        }
      }

      const pin = String(crypto.randomInt(100000, 1000000));
      const requestId = crypto.randomUUID();

      pendingPins.set(requestId, {
        pin,
        device,
        name,
        role,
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

    // 3. POST /api/auth/verify-pin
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

      const user = {
        name: record.name,
        role: record.role,
        device: record.device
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

    // 4. POST /api/auth/change-admin-password
    if (method === "POST" && path === "/api/auth/change-admin-password") {
      const body = await readJsonBody(req);
      const name = String(body.name || "").trim();
      const currentPassword = String(body.currentPassword || "");
      const newPassword = String(body.newPassword || "");

      if (!name || !currentPassword || newPassword.length < 6) {
        return jsonResponse(
          { error: "Provide Admin name, current password, and a new password (min 6 chars)." },
          400
        );
      }

      const state = await loadState();
      const adminIndex = state.users.findIndex(
        (u) =>
          String(u.role).toLowerCase() === "admin" &&
          u.name.trim().toLowerCase() === name.toLowerCase()
      );

      if (adminIndex === -1) {
        return jsonResponse({ error: "Registered Admin account not found." }, 404);
      }
      if (state.users[adminIndex].passwordHash !== hashPassword(currentPassword)) {
        return jsonResponse({ error: "Current password is incorrect." }, 401);
      }

      state.users[adminIndex].passwordHash = hashPassword(newPassword);
      await saveState(state);

      return jsonResponse({ message: "Admin password updated successfully." });
    }

    // 5. GET /api/auth/me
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
          device: sessionUser.device
        }
      });
    }

    // 6. POST /api/auth/logout
    if (method === "POST" && path === "/api/auth/logout") {
      const token = getBearerToken(req);
      if (token) sessions.delete(token);
      return jsonResponse({ ok: true });
    }

    // 7. GET /api/posts
    if (method === "GET" && path === "/api/posts") {
      const state = await loadState();
      return jsonResponse({ posts: state.posts });
    }

    // 8. POST /api/posts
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

      if (!title || !content) {
        return jsonResponse({ error: "Both title and content are required." }, 400);
      }

      const state = await loadState();
      const nextId =
        state.posts.reduce((max, p) => Math.max(max, Number(p.id) || 0), 0) + 1;

      const newPost = {
        id: nextId,
        title,
        content,
        author: sessionUser.name,
        role: sessionUser.role,
        timestamp: formatTimestamp()
      };

      state.posts.unshift(newPost);
      await saveState(state);

      return jsonResponse({ post: newPost }, 201);
    }

    // 9. DELETE /api/posts/:id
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
          { error: "Only Admins or the post author can delete this post." },
          403
        );
      }
      
      state.posts.splice(idx, 1);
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
