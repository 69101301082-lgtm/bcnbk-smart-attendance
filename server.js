require("dotenv").config();
const express = require("express");
const session = require("express-session");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const QRCode = require("qrcode");
const crypto = require("crypto");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3000;
const sessions = new Map();
const attendance = [];
const requests = new Map();

app.use(helmet({ contentSecurityPolicy: false })); // For this starter's CDN-based demo UI.
app.use(express.json());
app.use(session({
  secret: process.env.SESSION_SECRET || "development-only-change-me",
  resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: "lax", secure: false, maxAge: 8 * 60 * 60 * 1000 }
}));
app.use(express.static(path.join(__dirname, "public")));

const otpLimiter = rateLimit({ windowMs: 10 * 60 * 1000, limit: 5, standardHeaders: true, legacyHeaders: false });
const adminOnly = (req, res, next) => req.session.isAdmin ? next() : res.status(401).json({ error: "กรุณาเข้าสู่ระบบผู้คุมระบบ" });

function smsConfigured() {
  return !!(process.env.TWILIO_ACCOUNT_SID && process.env.TWILIO_AUTH_TOKEN &&
    process.env.TWILIO_FROM_NUMBER && process.env.ADMIN_PHONE_NUMBER);
}
async function sendAdminSms(message) {
  if (!smsConfigured()) return { demo: true };
  const twilio = require("twilio")(process.env.TWILIO_ACCOUNT_SID, process.env.TWILIO_AUTH_TOKEN);
  await twilio.messages.create({
    body: message, from: process.env.TWILIO_FROM_NUMBER, to: process.env.ADMIN_PHONE_NUMBER
  });
  return { demo: false };
}
function makeCode() { return crypto.randomInt(100000, 1000000).toString(); }
function safeEqual(a, b) {
  const aa = Buffer.from(String(a)); const bb = Buffer.from(String(b));
  return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
}

// Admin login: replace PIN auth with institutional SSO/password + role management before production.
app.post("/api/admin/login", otpLimiter, (req, res) => {
  const expected = process.env.ADMIN_PIN || "123456";
  if (!safeEqual(req.body.pin || "", expected)) return res.status(401).json({ error: "PIN ไม่ถูกต้อง" });
  req.session.isAdmin = true;
  res.json({ ok: true });
});
app.post("/api/admin/logout", (req, res) => {
  req.session.destroy(() => res.json({ ok: true }));
});

app.post("/api/sessions", adminOnly, async (req, res) => {
  const sessionId = crypto.randomUUID();
  const token = crypto.randomBytes(24).toString("hex");
  const expiresAt = Date.now() + 2 * 60 * 60 * 1000;
  const record = { sessionId, token, course: String(req.body.course || "คาบเรียน"), expiresAt, active: true };
  sessions.set(sessionId, record);
  const url = `${process.env.PUBLIC_BASE_URL || `http://localhost:${PORT}`}/?session=${sessionId}&token=${token}`;
  const qr = await QRCode.toDataURL(url, { width: 320, margin: 2 });
  res.json({ sessionId, url, qr, course: record.course, expiresAt });
});

app.get("/api/session/:id", (req, res) => {
  const s = sessions.get(req.params.id);
  if (!s || !s.active || s.expiresAt < Date.now() || !safeEqual(s.token, req.query.token || "")) {
    return res.status(404).json({ error: "QR Code หมดอายุหรือไม่ถูกต้อง" });
  }
  res.json({ sessionId: s.sessionId, course: s.course, expiresAt: s.expiresAt });
});

// Student submits identity + session. OTP is sent to the controller, not to the student.
app.post("/api/attendance/request", otpLimiter, async (req, res) => {
  const { sessionId, token, studentId, studentName } = req.body;
  const s = sessions.get(sessionId);
  if (!s || !s.active || s.expiresAt < Date.now() || !safeEqual(s.token, token || "")) {
    return res.status(400).json({ error: "QR Code ไม่ถูกต้องหรือหมดอายุ" });
  }
  if (!/^[A-Za-z0-9-]{4,20}$/.test(String(studentId || "")) || !String(studentName || "").trim()) {
    return res.status(400).json({ error: "กรุณากรอกรหัสนักศึกษาและชื่อให้ถูกต้อง" });
  }
  const duplicate = attendance.some(a => a.sessionId === sessionId && a.studentId === studentId);
  if (duplicate) return res.status(409).json({ error: "คุณเช็คชื่อคาบนี้แล้ว" });

  const requestId = crypto.randomUUID();
  const otp = makeCode();
  requests.set(requestId, {
    requestId, sessionId, token, studentId, studentName: String(studentName).trim(),
    otpHash: crypto.createHash("sha256").update(otp).digest("hex"),
    demoOtp: smsConfigured() ? null : otp,
    expiresAt: Date.now() + 5 * 60 * 1000, attempts: 0, status: "pending"
  });
  const smsResult = await sendAdminSms(
    `คำขอเช็คชื่อ\n${studentName} (${studentId})\nรหัส OTP: ${otp}\nหมดอายุใน 5 นาที\nRequest: ${requestId.slice(0,8)}`
  );
  res.json({
    ok: true, requestId,
    message: smsResult.demo
      ? "โหมดทดลอง: ระบบสร้างคำขอแล้ว แต่ยังไม่ได้ส่ง SMS จริง กรุณาใช้แผงผู้คุมระบบเพื่อดู OTP ทดลอง"
      : "ส่งคำขอแล้ว กรุณารอผู้คุมระบบแจ้ง OTP"
  });
});

app.get("/api/admin/requests", adminOnly, (req, res) => {
  const rows = [...requests.values()].filter(r => r.status === "pending" && r.expiresAt > Date.now())
    .map(r => ({ requestId: r.requestId, studentId: r.studentId, studentName: r.studentName,
      sessionId: r.sessionId, expiresAt: r.expiresAt }));
  res.json({ requests: rows });
});

// Demo-only helper: exposes OTP to admin dashboard only when SMS is not configured.
app.get("/api/admin/demo-otp/:requestId", adminOnly, (req, res) => {
  if (smsConfigured()) return res.status(404).json({ error: "ปิดโหมดทดลองแล้ว" });
  const r = requests.get(req.params.requestId);
  if (!r || r.expiresAt < Date.now()) return res.status(404).json({ error: "ไม่พบคำขอหรือหมดอายุ" });
  // Demo only: expose the OTP to the authenticated admin dashboard when SMS is not configured.
  res.json({ otp: r.demoOtp });
});

app.post("/api/attendance/verify", otpLimiter, (req, res) => {
  const { requestId, otp } = req.body;
  const r = requests.get(requestId);
  if (!r || r.status !== "pending" || r.expiresAt < Date.now()) return res.status(400).json({ error: "คำขอหมดอายุ" });
  r.attempts += 1;
  if (r.attempts > 5) { r.status = "locked"; return res.status(429).json({ error: "กรอกรหัสผิดเกินกำหนด" }); }
  const hash = crypto.createHash("sha256").update(String(otp || "")).digest("hex");
  if (!safeEqual(hash, r.otpHash)) return res.status(400).json({ error: "OTP ไม่ถูกต้อง" });
  r.status = "verified";
  const entry = { studentId: r.studentId, studentName: r.studentName, sessionId: r.sessionId,
    checkedAt: new Date().toISOString(), status: "มาเรียน" };
  attendance.push(entry);
  res.json({ ok: true, attendance: entry });
});

app.get("/api/admin/attendance", adminOnly, (req, res) => res.json({ attendance }));
app.post("/api/admin/session/:id/close", adminOnly, (req, res) => {
  const s = sessions.get(req.params.id);
  if (s) s.active = false;
  res.json({ ok: true });
});

app.listen(PORT, () => console.log(`Attendance app running at http://localhost:${PORT}`));
