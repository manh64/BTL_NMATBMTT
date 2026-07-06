// session.js — Quản lý phiên đăng nhập của nhà tuyển dụng (Đề tài 8, yêu cầu
// nâng cấp: "Không chỉ dựa vào IP để xác thực — bổ sung token phiên").
//
// Token 256-bit ngẫu nhiên (CSPRNG), gắn với IP lúc đăng nhập, có TTL, mang
// vai trò (role) và danh sách job_id được phép truy cập (allowedJobIds).
// Phiên lưu trong bộ nhớ tiến trình — mất khi restart server (giới hạn đã
// nêu trong README, phù hợp phạm vi demo học tập).
const crypto = require('crypto');
const logger = require('./security-logger');

const SESSION_TTL_MS = (Number(process.env.SESSION_TTL_MINUTES) || 15) * 60 * 1000;

const sessions = new Map(); // token -> { sessionId, username, role, ip, allowedJobIds, expiresAt }

function tokenHint(token) {
  return token ? token.slice(0, 8) + '…' : null;
}

function createSession({ username, role, ip, allowedJobIds }) {
  const token = crypto.randomBytes(32).toString('hex'); // 256-bit, CSPRNG
  const sessionId = crypto.randomUUID();
  const expiresAt = Date.now() + SESSION_TTL_MS;
  sessions.set(token, { sessionId, username, role, ip, allowedJobIds, expiresAt });
  logger.logEvent('SESSION_CREATED', {
    session_id: sessionId, username, role, ip, token_hint: tokenHint(token),
  });
  return { token, sessionId, expiresAt };
}

// Trả về { ok, code, session } — code là lý do từ chối khi ok=false:
// NO_TOKEN | INVALID_TOKEN | SESSION_EXPIRED | IP_MISMATCH
function verifySession(token, requestIp) {
  if (!token) return { ok: false, code: 'NO_TOKEN' };
  const s = sessions.get(token);
  if (!s) return { ok: false, code: 'INVALID_TOKEN' };
  if (Date.now() > s.expiresAt) {
    sessions.delete(token);
    return { ok: false, code: 'SESSION_EXPIRED' };
  }
  if (s.ip !== requestIp) return { ok: false, code: 'IP_MISMATCH', session: s };
  return { ok: true, session: s };
}

function destroySession(token) {
  const s = sessions.get(token);
  sessions.delete(token);
  if (s) logger.logEvent('SESSION_DESTROYED', { session_id: s.sessionId, username: s.username });
}

// Middleware Express: bắt buộc có phiên hợp lệ; tùy chọn ràng buộc role.
// IP dùng để đối chiếu là IP "khai báo" qua header x-demo-ip (mô phỏng IP
// client, cùng quy ước với senderIP phía ứng viên) — nếu không có thì dùng
// req.ip thật. Đây là quy ước riêng cho môi trường demo/học tập.
function requireSession(role) {
  return (req, res, next) => {
    const token = req.header('x-session-token');
    const ip = req.header('x-demo-ip') || req.ip;
    const result = verifySession(token, ip);
    if (!result.ok) {
      logger.logEvent('ACCESS_DENIED', {
        reason: result.code, ip, path: req.originalUrl, token_hint: tokenHint(token),
      });
      return res.status(401).json({ ok: false, error: result.code });
    }
    if (role && result.session.role !== role) {
      logger.logEvent('ROLE_DENIED', {
        reason: 'WRONG_ROLE', username: result.session.username, ip, path: req.originalUrl,
      });
      return res.status(403).json({ ok: false, error: 'ROLE_DENIED' });
    }
    req.session = result.session;
    req.sessionToken = token;
    next();
  };
}

// Chỉ dùng để test tự động (xóa hết phiên giữa các test case).
function _resetAllSessions() {
  sessions.clear();
}

module.exports = {
  createSession, verifySession, destroySession, requireSession, tokenHint, _resetAllSessions,
};
