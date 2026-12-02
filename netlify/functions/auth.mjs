import crypto from "node:crypto";

export function hashPassword(password) {
  return crypto.createHash("sha256").update(String(password)).digest("hex");
}

export function canDeletePost(post, requester = {}) {
  const req = requester ?? {};
  const role = String(req.role || "").trim().toLowerCase();
  if (role === "founder" || role === "admin" || role === "moderator") {
    return true;
  }

  const postAuthor = String(post?.author || "").trim().toLowerCase();
  if (!postAuthor) return false;

  const requesterNames = [req.name, req.username]
    .map((name) => String(name || "").trim().toLowerCase())
    .filter(Boolean);

  return requesterNames.includes(postAuthor);
}
