// All /api routes. Auth rule: ONLY bootstrap, otp/*, auth/login-phone,
// auth/refresh and admin/pin/verify are public. Everything else requires a valid JWT, and
// ownership / role checks happen server-side on every request.
const express = require('express');
const bcrypt = require('bcryptjs');
const config = require('./config');
const crypto = require('crypto');
const { store, sha256, saltedSha256, matchesSaltedHash, newId, nowIso, isNight } = require('./store');
const { makeCode, hashOtpCode, verifyOtpCode, getMockCode, pickProvider, normalizePhone } = require('./otp');
const { issueTokens, verifyRefreshToken, detectRefreshReuse, revokeRefreshToken, requireAuth, requireRole, requireAdmin, issueAdminToken } = require('./auth');
const { computePoints, computeCompleteness, isVerificationFresh, isoWeekKey, currentWeekKey, touristCompatible, touristCompatibleFor, hasLanguageBadge, englishBlocked } = require('./points');
const cat = require('./catalog');
const { evaluateProviderDocuments } = require('./evaluate');
const notify = require('./notify');

const router = express.Router();

// v2.1.1 (audit #26): '__proto__' / 'constructor' / 'prototype' are never
// valid ids — reject them at the router level before any store lookup
// (a lookup like store.data.providers['__proto__'] returns
// Object.prototype, which is truthy and would be mutated otherwise).
router.param('id', (req, res, next, id) => {
  if (isReservedId(id)) return res.status(400).json({ error: 'validation_error', message: 'Invalid identifier.' });
  return next();
});
router.param('providerId', (req, res, next, id) => {
  if (isReservedId(id)) return res.status(400).json({ error: 'validation_error', message: 'Invalid identifier.' });
  return next();
});
router.param('reportId', (req, res, next, id) => {
  if (isReservedId(id)) return res.status(400).json({ error: 'validation_error', message: 'Invalid identifier.' });
  return next();
});

const DEMO_OTP = '123456'; // dev only, demo phones only, mock mode only

function bad(res, status, message, extra = {}) {
  return res.status(status).json({ error: 'validation_error', message, ...extra });
}
function shuffle(arr) {
  const a = [...arr];
  for (let i = a.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    [a[i], a[j]] = [a[j], a[i]];
  }
  return a;
}
function nextThursday(from = new Date()) {
  const d = new Date(from);
  const day = d.getDay(); // 4 = Thursday
  let add = (4 - day + 7) % 7;
  if (add === 0) add = 7;
  d.setDate(d.getDate() + add);
  return d.toISOString().slice(0, 10);
}
function loadBooking(req, res) {
  if (isReservedId(req.params.id)) { res.status(400).json({ error: 'validation_error', message: 'Invalid identifier.' }); return null; }
  const b = store.data.bookings[req.params.id];
  if (!b) { res.status(404).json({ error: 'not_found', message: 'Booking not found.' }); return null; }
  return b;
}
function canSeeBooking(req, b) {
  if (req.user.role === 'admin') return true;
  if (req.user.role === 'patient' && b.patientPhone === req.user.phone) return true;
  if (req.user.role === 'provider' && b.providerId && req.user.providerId === b.providerId) return true;
  // v2.1.3 — a package's SUBSTITUTE provider also sees that package
  // (their 4 extra days live on it), but nothing else of it.
  if (req.user.role === 'provider' && b.kind === 'package' && b.substituteProviderId && req.user.providerId === b.substituteProviderId) return true;
  return false;
}
// Viewer-aware booking serializer: pass the request user so the
// serializer can mask PII for unassigned providers (see store.js).
function pubBooking(req, b, opts = {}) {
  const viewer = req.user ? { role: req.user.role, phone: req.user.phone, providerId: req.user.providerId } : null;
  return store.publicBooking(b, { ...opts, viewer });
}
// ---------------------------------------------------------------- v2.0.8 — Terms & Conditions + anti-circumvention
// Terms acceptance is enforced server-side: registration and booking
// creation require acceptedTerms=true with the CURRENT termsVersion.
// The client also gates first use behind the same version (see
// /api/me/terms), but the server check is what actually binds.
function termsAccepted(body) {
  return body && body.acceptedTerms === true && body.termsVersion === config.termsVersion;
}
function termsError(res) {
  return bad(res, 400, `You must read and accept the current Terms & Conditions (version ${config.termsVersion}) before continuing.`, { termsVersion: config.termsVersion });
}
// v2.1.16 (audit A6, step 4) — separate, explicit health-data consent
// (audit's exact wording, shown unchecked in the client): registration
// and package requests carry health data (diagnosis, medications,
// notes), so both require healthDataConsent=true. Stored alongside the
// terms record on the user, and on the package request itself.
function healthDataConsentAccepted(body) {
  return body && body.healthDataConsent === true;
}
function healthDataConsentError(res) {
  return bad(res, 400, 'يجب الموافقة على معالجة البيانات الصحية قبل المتابعة — أوافق على معالجة بياناتي الصحية (التشخيص والأدوية والملاحظات) لغرض تقديم الخدمة فقط، وتخزينها على خوادم خارج مصر، وفق سياسة الخصوصية. (healthDataConsent=true)', { error: 'health_data_consent_required' });
}
function buildHealthDataConsent() {
  return { given: true, at: nowIso(), textVersion: config.termsVersion };
}
function recordTermsAcceptance(phone) {
  const u = store.data.users[phone] || (store.data.users[phone] = { phone, createdAt: nowIso() });
  u.termsAcceptedVersion = config.termsVersion;
  u.termsAcceptedAt = nowIso();
}
// A suspended (or permanently banned) provider cannot take new work:
// radar, accept, vitals, completion and cash collection are all blocked.
// v2.1.13 (M23): a TEMPORARY suspension expires on its own — when
// suspendedUntil has passed, the suspension is cleared (with an audit
// entry) the first time it is checked. A permanent ban
// (suspendedUntil === null) never expires.
function refreshSuspension(p) {
  if (!p || !p.suspended || !p.suspendedUntil) return false;
  if (Date.now() > new Date(p.suspendedUntil).getTime()) {
    p.suspended = false;
    p.suspendedUntil = null;
    p.suspendedReason = null;
    store.audit('admin.suspension_expired', p.id, { providerId: p.id });
    store.save();
    return true;
  }
  return false;
}
function providerBlocked(p) {
  if (!p) return null;
  if (p.permanentBan) return 'This provider account is permanently banned. Contact admin.';
  refreshSuspension(p);
  if (p.suspended) return 'This provider account is suspended. Contact admin.';
  return null;
}
// v2.1.13 (B5/H8/H10): admin alerts — in-app + push to the admin phone.
// Fire-and-forget: a failed notification never blocks the response.
function notifyAdmin(payload) {
  return notify.notifyUser(config.adminPhone, payload)
    .catch((e) => console.error('[notify] admin alert:', e.message));
}
// v2.1.13 (B1): cash-ness derives from the PAYMENT METHOD, not from a
// flag that can be forgotten — a cash-with-receipt booking is cash even
// when an old record was created before the flag existed.
function isCashBooking(b) {
  return !!b && (b.cashCollectedByProvider === true || b.paymentMethod === 'cash_receipt');
}
// --- v2.1.1 helpers --------------------------------------------------
// Reject prototype-pollution / reserved identifiers anywhere they are
// used as ids (audit #26).
const RESERVED_IDS = new Set(['__proto__', 'constructor', 'prototype']);
function isReservedId(id) { return typeof id === 'string' && RESERVED_IDS.has(id); }
function rejectReservedId(req, res) {
  if (isReservedId(req.params.id) || isReservedId(req.params.providerId) || isReservedId(req.params.reportId)) {
    res.status(400).json({ error: 'validation_error', message: 'Invalid identifier.' });
    return true;
  }
  return false;
}
// HTML-escape for the insurance report (audit #13).
function escapeHtml(v) {
  return String(v ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}
// v2.1.1 — EXPLICIT WRITTEN CONSENT for high-risk services (owner
// decision 26 Nov 2026, after legal review): the patient must give
// explicit written consent (consentGiven=true) before booking a
// high-risk service. Returns true when the request must be rejected
// (response already sent). Standard services are unaffected.
// v2.1.16 (audit B1, step 3) — the consent must name the EXACT risk text
// the patient was shown: consentTextVersion must be the current consent
// version ('1.1'), consentTextHash must equal riskTextHash(serviceCode)
// over the binding Arabic text, and consentRisksShown must name the
// service ('package' for high-risk monthly packages). A bare
// consentGiven=true no longer passes. Stored shape (see
// buildHighRiskConsent): { given, at, textVersion, textHash, risksShown }.
function buildHighRiskConsent(serviceCode) {
  return { given: true, at: nowIso(), textVersion: cat.HIGH_RISK_CONSENT_VERSION, textHash: cat.riskTextHash(serviceCode), risksShown: serviceCode };
}
function requireHighRiskConsent(req, res, serviceCode) {
  if (serviceCode !== 'package' && !cat.isHighRiskService(serviceCode)) return false;
  const c = req.body || {};
  if (c.consentGiven !== true) {
    res.status(400).json({ error: 'explicit_consent_required', message: 'هذه الخدمة عالية الخطورة وتتطلب موافقة كتابية صريحة من المريض قبل الحجز. (consentGiven=true)' });
    return true;
  }
  if (c.consentTextVersion !== cat.HIGH_RISK_CONSENT_VERSION) {
    res.status(400).json({ error: 'explicit_consent_required', message: `Consent must name the current risk text (consentTextVersion must be ${cat.HIGH_RISK_CONSENT_VERSION}).` });
    return true;
  }
  if (c.consentTextHash !== cat.riskTextHash(serviceCode) || c.consentRisksShown !== serviceCode) {
    res.status(400).json({ error: 'explicit_consent_required', message: 'Consent must carry the current risk-text hash for this service (consentTextHash / consentRisksShown must match the risk text shown).' });
    return true;
  }
  return false;
}
// v2.1.16 (audit A2, step 3) — a doctor-order document lives on the
// PATIENT's own record (POST /me/documents, kind 'doctor_order').
// A booking may only reference a document that actually exists there;
// a wound photo lives on the PROVIDER's record (kind 'wound_photo').
function findPatientDocument(patientPhone, docId, kind) {
  const u = store.data.users[patientPhone];
  if (!u || !Array.isArray(u.documents)) return null;
  return u.documents.find((d) => d.id === docId && (!kind || d.kind === kind)) || null;
}
function findProviderDocument(providerId, docId, kind) {
  const p = store.data.providers[providerId];
  if (!p || !Array.isArray(p.documents)) return null;
  return p.documents.find((d) => d.id === docId && (!kind || d.kind === kind)) || null;
}
function isValidOrderDate(s) {
  if (typeof s !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(s)) return false;
  const d = new Date(`${s}T00:00:00Z`);
  return Number.isFinite(d.getTime()) && d.toISOString().slice(0, 10) === s;
}
// Validates the uploaded doctor-order document reference + the order date
// + the ordering doctor's licence number. Sends the 400 and returns null
// on failure; returns { documentId, date, license } on success.
function validateDoctorOrder(req, res, patientPhone) {
  const body = req.body || {};
  const documentId = String(body.doctorOrderDocumentId || '').trim();
  if (!documentId) return bad(res, 400, 'This service requires an uploaded written doctor order document (doctorOrderDocumentId). Upload the order first (POST /me/documents, kind doctor_order).');
  if (!findPatientDocument(patientPhone, documentId, 'doctor_order')) return bad(res, 400, 'doctorOrderDocumentId does not match any uploaded doctor-order document for this patient.');
  const date = String(body.doctorOrderDate || '').trim();
  if (!isValidOrderDate(date)) return bad(res, 400, 'doctorOrderDate must be a valid YYYY-MM-DD date.');
  const license = String(body.doctorOrderDoctorLicense || '').trim();
  if (!license) return bad(res, 400, 'doctorOrderDoctorLicense (the ordering doctor\u2019s licence number) is required.');
  return { documentId, date, license: license.slice(0, 80) };
}
// v2.1.16 (audit B2, step 3) — a wound photo is required before
// completing a wound-related visit: NPWT, and any service whose catalog
// entry sets requires_wound_photo (the dressing services).
function needsWoundPhotoAtCompletion(b) {
  if (!b) return false;
  if (b.serviceCode === 'npwt') return true;
  return !!(cat.SERVICES[b.serviceCode] && cat.SERVICES[b.serviceCode].requires_wound_photo === true);
}
// ---------------------------------------------------------------- v2.1.2 — languages, documents, receipts
// Language list (data-driven: admin can add languages; a language is
// testable only when a question bank exists for it in catalog.js).
function languageList() {
  return (store.data.languages || cat.DEFAULT_LANGUAGES).map((l) => ({
    ...l, testAvailable: !!cat.LANGUAGE_TESTS[l.code],
  }));
}
function findLanguage(code) {
  const c = String(code || '').toLowerCase();
  return (store.data.languages || []).find((l) => l.code === c) || null;
}
// Parse a base64 data URL (data:<mime>;base64,<payload>). Returns
// {mime, size, data} or {error}. Size is the DECODED byte count.
function parseDataUrl(raw, { allowedMimes, maxBytes, label }) {
  if (typeof raw !== 'string') return { error: `${label} must be a base64 data URL.` };
  const m = raw.match(/^data:([a-zA-Z0-9/+.-]+);base64,([A-Za-z0-9+/=]+)$/);
  if (!m) return { error: `${label} must be a base64 data URL (data:<type>;base64,...).` };
  const mime = m[1].toLowerCase();
  if (!allowedMimes.includes(mime)) return { error: `${label} must be one of: ${allowedMimes.join(', ')}.` };
  let buf;
  try { buf = Buffer.from(m[2], 'base64'); } catch { return { error: `${label} is not valid base64.` }; }
  if (!buf.length || buf.length > maxBytes) return { error: `${label} is too large (max ${Math.round(maxBytes / 1024 / 1024)} MB).` };
  return { mime, size: buf.length, data: raw };
}
// Receipt upload at booking creation (v2.1.2): online payment only
// (InstaPay / card). Cash bookings use a receipt at the visit, so a
// receipt image with cash is rejected, not silently ignored.
const RECEIPT_MAX_BYTES = 3 * 1024 * 1024; // 3 MB, JPEG/PNG only
const RECEIPT_MIMES = ['image/jpeg', 'image/png'];
function receiptFromBody(body, paymentMethod) {
  const raw = body?.receiptImage || body?.receipt;
  if (!raw) return { receipt: null, image: null };
  if (paymentMethod === 'cash_receipt') {
    return { error: 'Cash payments use a receipt at the visit — no receipt photo is needed at booking.' };
  }
  const parsed = parseDataUrl(raw, { allowedMimes: RECEIPT_MIMES, maxBytes: RECEIPT_MAX_BYTES, label: 'Receipt photo' });
  if (parsed.error) return { error: parsed.error };
  return {
    receipt: { uploadedAt: nowIso(), status: 'pending', reviewedAt: null, note: null },
    image: { mime: parsed.mime, size: parsed.size, data: parsed.data, uploadedAt: nowIso() },
  };
}
function attachReceipt(booking, parsed) {
  booking.receipt = parsed && parsed.receipt ? parsed.receipt : null;
  if (parsed && parsed.image) store.data.receiptImages[booking.id] = parsed.image;
  booking.receiptStatus = receiptStatusOf(booking);
}
function receiptPending(b) { return !!(b.receipt && b.receipt.status === 'pending'); }
// v2.1.6 (C6): an online payment (InstaPay / card) is one that is NOT
// cash-with-receipt. Cash bookings never need a receipt photo.
function isOnlinePayment(b) {
  return !!(b && b.paymentMethod && b.paymentMethod !== 'cash_receipt');
}
// v2.1.6 (C6): a booking is receipt-blocked when its receipt is under
// review OR when an online payment has NO receipt at all (the old code
// only blocked the "pending" case, so a booking created without a
// receipt slipped through the radar/accept gates). Cash is never blocked.
// v2.1.13 (B4): a REJECTED receipt blocks too — acceptance requires an
// APPROVED receipt; a rejected one must never open the accept gate.
function receiptBlocked(b) {
  if (!b) return false;
  if (receiptPending(b)) return true;
  if (isOnlinePayment(b) && !b.receipt) return true;
  if (isOnlinePayment(b) && b.receipt && b.receipt.status === 'rejected') return true;
  return false;
}
// v2.1.6 (C6): receipt status flag, kept in sync with b.receipt so the
// admin UI and the gates can tell "no receipt" from "under review".
// 'not_required' (cash) | 'missing' (online, no receipt) | 'pending' |
// 'approved' | 'rejected'.
function receiptStatusOf(b) {
  if (!isOnlinePayment(b)) return 'not_required';
  if (!b.receipt) return 'missing';
  return b.receipt.status || 'pending';
}
// v2.1.6 (C6): receipt is MANDATORY for online payment at booking
// creation — call after receiptFromBody in every creation path. Returns
// an error string when the receipt is missing (the caller sends 400),
// or null when the payment is cash or the receipt is present.
function receiptRequiredError(paymentMethod, parsed) {
  if (paymentMethod === 'cash_receipt') return null;
  if (!parsed || !parsed.receipt) return 'Online payment (InstaPay / card) requires a receipt photo — upload it at booking.';
  return null;
}
// Re-run the CV/certificate evaluation after anything that changes the
// inputs (document upload, admin credential verify).
function refreshCvEvaluation(p) {
  if (!p) return null;
  p.cvEvaluation = evaluateProviderDocuments(p);
  return p.cvEvaluation;
}
// Length caps (M11): name <=120, notes <=1000, address <=300,
// complaint <=1000, safety text <=1000.
function capStr(v, max) { return v == null ? v : String(v).slice(0, max); }
function validScheduledAt(v) {
  if (v == null || v === '') return true; // optional
  const d = new Date(v);
  if (!Number.isFinite(d.getTime())) return false;
  // v2.1.13 (M3): a scheduled time in the past is not a booking (5-min
  // grace for clock skew / a patient booking "now").
  return d.getTime() >= Date.now() - 5 * 60 * 1000;
}
// Recompute a provider's points + auto-promote (audit #17). Runs on
// interview submit, admin credential verify and booking release.
function recomputeProviderPoints(p, { auditTier = true } = {}) {
  if (!p) return null;
  const pts = computePoints(p, Object.values(store.data.bookings));
  p.points = pts;
  p.ratingAvg = pts.ratingAvg;
  p.casesByWeek = pts.casesByWeek;
  if (pts.tier !== p.tier) {
    const from = p.tier;
    p.tier = pts.tier;
    if (auditTier) store.audit('points.tier_changed', p.id, { from, to: pts.tier, points: pts.total });
  }
  return pts;
}
// v2.1.13 (L19): the stay bonus is ALLOCATED once a settlement record
// carries it — whether or not that settlement was actually marked paid
// yet. The allocation guard stops the next week's generation from
// adding the same 250 EGP again; the paid flag itself is set ONLY by
// POST /api/admin/settlements/:id/mark-paid.
function stayBonusAllocated(p) {
  return (store.data.settlements || []).some((s) => s.providerId === p.id && (s.totals?.stayBonusEgp || 0) > 0);
}
// Stay bonus (v2.1.1): 250 EGP, earned when 90 days since joining AND
// >=10 completed cases. Paid once, via a settlement record.
function stayBonusState(p) {
  const joined = p.joinedAt ? new Date(p.joinedAt).getTime() : Date.now();
  const days = Math.floor((Date.now() - joined) / (24 * 60 * 60 * 1000));
  const cases = (p.points && typeof p.points.totalCases === 'number')
    ? p.points.totalCases
    : Object.values(store.data.bookings).filter((b) => b.providerId === p.id && (b.status === 'released' || b.status === 'auto_released')).length;
  const earned = days >= cat.STAY_BONUS_DAYS && cases >= cat.STAY_BONUS_MIN_CASES;
  return {
    eligibleAt: new Date(joined + cat.STAY_BONUS_DAYS * 24 * 60 * 60 * 1000).toISOString(),
    amountEgp: cat.STAY_BONUS_EGP, earned, paid: !!p.stayBonusPaid, allocated: stayBonusAllocated(p), daysSinceJoin: days,
  };
}
// v2.1.6 (C3): the volume bonus is paid ONCE per month — only the
// INCREASE over what was already paid this month is due. The paid
// amount is tracked on the provider record (volumeBonusPaid {month,
// amountEgp}); older records are recovered by summing this month's
// settlement records (self-heal for data written before v2.1.6).
// v2.1.13 (L19/M29): the per-month ledger volumeBonusPaidByMonth
// {[month]: amountEgp} is the source of truth — it is written ONLY by
// mark-paid (M31). The settlement-sum fallback now counts a month's
// bonus from BOTH its own totals and any carryover totals that settled
// it, so a carried-over bonus is never paid twice.
function volumeBonusPaidThisMonth(p, key) {
  if (p.volumeBonusPaidByMonth && typeof p.volumeBonusPaidByMonth[key] === 'number') return p.volumeBonusPaidByMonth[key];
  if (p.volumeBonusPaid && p.volumeBonusPaid.month === key) return p.volumeBonusPaid.amountEgp || 0;
  let sum = 0;
  for (const s of (store.data.settlements || [])) {
    if (s.providerId !== p.id) continue;
    if (s.totals?.volumeBonusMonth === key) sum += s.totals?.volumeBonusEgp || 0;
    if (s.totals?.volumeBonusCarryoverMonth === key) sum += s.totals?.volumeBonusCarryoverEgp || 0;
  }
  return sum;
}
function volumeBonusDue(p, key) {
  const vb = volumeBonusFor(p.id, key);
  if (vb.paused) return { ...vb, paidEgp: 0, dueEgp: 0 };
  const paid = volumeBonusPaidThisMonth(p, key);
  return { ...vb, paidEgp: paid, dueEgp: Math.max(0, (vb.bonusEgp || 0) - paid) };
}
// v2.1.6 (C4): a standard booking is settleable only once it is
// released, past its 24h complaint window (settleableAt), with no open
// complaint and no circumvention hold.
function isSettleableBooking(b, nowMs) {
  if (!['released', 'auto_released'].includes(b.status)) return false;
  if (b.complaintStatus === 'open' || b.circumventionHold) return false;
  if (b.settleableAt && nowMs < new Date(b.settleableAt).getTime()) return false;
  return true;
}
// v2.1.6 (C4): when a SETTLED booking is later refunded (complaint
// accepted after its settlement, or a confirmed circumvention report),
// the refunded shares become a reversing adjustment deducted from the
// provider's NEXT settlement record — money already "paid" on paper is
// clawed back instead of vanishing.
// v2.1.13 (B2): the adjustment is now created on EVERY refund, settled
// or not (pendingAdj applies at the next settlement), and its direction
// depends on the money:
//   - CASH: the app refunds the patient in full while the provider
//     still holds the cash, so the provider OWES the app the FULL
//     refund (refundEgp = provider share + app share). provOwes +=
//     refundEgp at the next settlement (never a deduction).
//   - NON-CASH, settled: the refund is recorded against the ledger
//     release and claws back only the provider share already released
//     (appOwes -= providerShare).
//   - NON-CASH, not settled: zero financial effect — the share was
//     never paid, so there is nothing to claw back (the adjustment is
//     still recorded, for the audit trail).
// amounts: { providerShareEgp, appShareEgp, refundEgp,
// settledProviderShareEgp } — for packages, settledProviderShareEgp is
// the provider share inside ALREADY-SETTLED day-release entries only.
function createSettlementAdjustment(providerId, booking, reason, amounts) {
  if (!providerId || !booking) return null;
  const shares = amounts || booking.refundedShares || { providerShareEgp: booking.providerShareEgp || 0, appShareEgp: booking.appShareEgp || 0 };
  const providerShareEgp = shares.providerShareEgp || 0;
  const appShareEgp = shares.appShareEgp || 0;
  // v2.1.13 (B2): the refund is what the patient ACTUALLY paid
  // (booking.refundEgp = amountPayableEgp, after any voucher). The
  // provider+app sum only equals that when no voucher applied — with a
  // voucher the sum overstates the cash the provider holds by the
  // voucher amount, so the provider would overpay on settlement.
  const refundEgp = shares.refundEgp != null ? shares.refundEgp : (booking.refundEgp != null ? booking.refundEgp : providerShareEgp + appShareEgp);
  const cash = isCashBooking(booking);
  // For a package, "settled" means some provider share was actually
  // settled — packages never set b.settledWeekKey, so the settled
  // portion comes from the daily release entries only (v2.1.13 B2).
  const settled = booking.kind === 'package'
    ? (shares.settledProviderShareEgp || 0) > 0
    : !!booking.settledWeekKey;
  const adj = {
    id: newId('adj'), providerId, bookingId: booking.id, reason,
    providerShareEgp, appShareEgp, refundEgp,
    settledProviderShareEgp: shares.settledProviderShareEgp != null ? shares.settledProviderShareEgp : (settled && !cash ? providerShareEgp : 0),
    cash, settled,
    createdAt: nowIso(), appliedSettlementId: null,
  };
  store.data.settlementAdjustments = store.data.settlementAdjustments || [];
  store.data.settlementAdjustments.push(adj);
  store.audit('settlement.adjustment_created', providerId, { adjustmentId: adj.id, bookingId: booking.id, reason, providerShareEgp: adj.providerShareEgp, appShareEgp: adj.appShareEgp, refundEgp: adj.refundEgp, cash: adj.cash, settled: adj.settled });
  return adj;
}
// v2.1.13 (M30): a loyalty voucher used on a booking that is later
// cancelled or refunded goes back to the patient — restored to active
// (unless it has already expired) so it can be used on the next booking.
function restoreVoucher(b) {
  if (!b || !b.voucherId) return null;
  const v = (store.data.vouchers || []).find((x) => x.id === b.voucherId);
  if (!v || v.status !== 'used') return null;
  if (new Date(v.expiresAt).getTime() <= Date.now()) return null;
  v.status = 'active';
  v.usedAt = null;
  v.usedBookingId = null;
  store.audit('voucher.restored', b.patientPhone, { voucherId: v.id, bookingId: b.id });
  return v;
}
// v2.1.13 (M33): the COMMISSION BASE of a booking — the service portion
// only. The distance fee and NPWT equipment are PASS-THROUGH: the
// provider keeps them in full, the app never commissions them. Old
// bookings without the stored fields fall back to
// amount − distance fee − NPWT equipment.
function commissionBaseOf(b) {
  if (typeof b.commissionBaseEgp === 'number') return b.commissionBaseEgp;
  const equip = b.npwtEquipmentEgp || 0;
  return Math.max(0, (b.amountEgp || 0) - (b.distanceFeeEgp || 0) - equip);
}
// v2.1.13 (M33/L17): provider/app shares for one booking at a given
// commission %, computed from the commission base — the exact formula
// releaseBooking uses, so the accept-time estimate matches the release.
// Launch-offer branch: the provider is paid on the REFERENCE base
// (700/1,200 + distance fee kept whole); the app share goes negative
// by the top-up + any voucher (that negative share IS the launch cost).
function sharesFor(b, pct) {
  const total = b.amountEgp;
  const feeEgp = b.distanceFeeEgp || 0;
  // v2.1.14 — app-funded discounts (loyalty voucher + first-visit
  // discount) come out of the APP's share only: the provider is always
  // paid on the FULL price.
  const discount = (b.voucherDiscountEgp || 0) + (b.firstVisitDiscountEgp || 0);
  const voucher = discount;
  const offerRef = b.launchOffer && b.launchOffer.referenceEgp != null ? b.launchOffer.referenceEgp : null;
  if (offerRef != null) {
    const refBase = offerRef - feeEgp;
    const grossApp = Math.round(refBase * (pct / 100));
    const providerShareEgp = offerRef - grossApp;
    return { providerShareEgp, appShareEgp: total - providerShareEgp - voucher, grossAppShareEgp: grossApp, topupEgp: offerRef - total };
  }
  const base = commissionBaseOf(b);
  const grossApp = Math.round(base * (pct / 100));
  // The app funds any loyalty-voucher discount in full: the provider's
  // share is computed on the FULL pre-discount price; the discount
  // comes out of the app's share (floored at 0 — any shortfall is the
  // app's cost of the voucher).
  return { providerShareEgp: total - grossApp, appShareEgp: Math.max(0, grossApp - voucher), grossAppShareEgp: grossApp, topupEgp: 0 };
}
// v2.1.6 (C7): a package day is releasable when the patient confirmed
// it, OR when vitals were recorded and 72h passed with no dispute
// (the provider's vitals are evidence the visit happened; the admin
// can also confirm a day on the patient's behalf). A day that is
// neither confirmed nor vitals-backed is NEVER releasable — its value
// stays in the refundable remainder.
function packageDayReleasable(d) {
  if (!d || d.released) return false;
  if (d.patientConfirmed) return true;
  if (d.vitals && d.loggedAt) {
    const loggedMs = new Date(d.loggedAt).getTime();
    if (Number.isFinite(loggedMs) && Date.now() - loggedMs >= config.packageDayAutoReleaseMs) return true;
  }
  return false;
}
// ---------------------------------------------------------------- v2.1.14 — provider bag
// Owner decision 29 Nov 2026; price updated to 4,000 EGP by owner
// decision 2 Dec 2026: the app sells the 10-visit bag to the provider
// for 4,000 EGP, repaid from Thursday settlements: 250/week for
// 16 weeks (16 × 250 = 4,000 exactly). The bag stays APP property until
// fully paid. If the provider leaves before payoff they return the bag
// (status 'returned', installments stop) or the remainder is deducted
// from their final settlement (status 'forfeit' — a one-time debt
// applied at the next settlement that has activity).
function activeBagFor(providerId) {
  return (store.data.bags || []).find((b) => b.providerId === providerId && b.status === 'active') || null;
}
function bagRemaining(bag) {
  return Math.max(0, (bag.priceEgp || cat.BAG_PRICE_EGP) - (bag.paidEgp || 0));
}
function bagNextAmount(bag) {
  const remaining = bagRemaining(bag);
  if (remaining <= 0) return 0;
  // v2.1.16: 16 × 250 = 4,000, so paid >= fullWeeks (4,000) implies
  // remaining 0 and the early return above already fired — the
  // final-week branch below is unreachable on consistent data, and
  // Math.min(remaining, …) caps it at the true remainder in any case.
  // BAG_FINAL_WEEK_EGP stays 250 (one normal week), never more.
  const fullWeeks = cat.BAG_WEEKLY_INSTALLMENT_EGP * cat.BAG_INSTALLMENT_WEEKS; // 4000
  return Math.min(remaining, (bag.paidEgp || 0) >= fullWeeks ? cat.BAG_FINAL_WEEK_EGP : cat.BAG_WEEKLY_INSTALLMENT_EGP);
}
function publicBag(bag) {
  if (!bag) return null;
  return { id: bag.id, providerId: bag.providerId, priceEgp: bag.priceEgp, paidEgp: bag.paidEgp || 0, remainingEgp: bagRemaining(bag), status: bag.status, installments: bag.installments || [], issuedAt: bag.issuedAt, closedAt: bag.closedAt || null, closeReason: bag.closeReason || null };
}

// ---------------------------------------------------------------- v2.1.14 — first-visit discount + referral credit
// Both app-funded; the provider is ALWAYS paid on the FULL price (the
// discount comes out of the app's share, exactly like a loyalty
// voucher — see sharesFor/cashNetEgp). Both default OFF; the admin
// enables them at launch (POST /api/admin/first-visit-offer,
// /api/admin/referral-offer), exactly like the launch-month shift offer.
function activeFirstVisitOffer() {
  const s = store.data.firstVisitOffer;
  if (!s || s.active !== true) return null;
  if (s.until && new Date(s.until).getTime() <= Date.now()) return null;
  return { active: true, until: s.until || null, setAt: s.setAt || null };
}
function activeReferralOffer() {
  const s = store.data.referralOffer;
  if (!s || s.active !== true) return null;
  if (s.until && new Date(s.until).getTime() <= Date.now()) return null;
  return { active: true, until: s.until || null, setAt: s.setAt || null };
}
// 20% off the first local booking of a new patient (no prior bookings
// at all, discount not used before), capped at 50 EGP. Returns 0 when
// the offer is off or the patient is not new.
function firstVisitDiscountFor(patientPhone, totalEgp) {
  if (!activeFirstVisitOffer()) return 0;
  const userRec = store.data.users[patientPhone];
  if (userRec && userRec.firstVisitDiscountUsed) return 0;
  const prior = Object.values(store.data.bookings).some((b) => b.patientPhone === patientPhone);
  if (prior) return 0;
  return Math.min(Math.round((totalEgp || 0) * cat.FIRST_VISIT_DISCOUNT_PCT / 100), cat.FIRST_VISIT_DISCOUNT_CAP_EGP);
}
// One voucher of any kind (loyalty / referral). Referral vouchers are
// EXCLUDED from the loyalty count in maybeIssueVouchers (kind filter).
function issueVoucher(patientPhone, kind, sourceBookingId) {
  const now = new Date();
  const v = {
    id: newId('vou'), patientPhone, kind: kind || 'loyalty',
    amountEgp: kind === 'referral' ? cat.REFERRAL_CREDIT_EGP : cat.VOUCHER_AMOUNT_EGP,
    issuedAt: now.toISOString(),
    expiresAt: new Date(now.getTime() + cat.VOUCHER_VALID_DAYS * 24 * 60 * 60 * 1000).toISOString(),
    minBookingEgp: cat.VOUCHER_MIN_BOOKING_EGP, status: 'active',
    sourceBookingId: sourceBookingId || null, usedBookingId: null, usedAt: null,
  };
  store.data.vouchers = store.data.vouchers || [];
  store.data.vouchers.push(v);
  return v;
}
// Referral reward: when the referred patient's FIRST booking is
// released, BOTH sides get a 50 EGP credit (once per referral). The
// referrer must still exist; self-referrals never reach here (blocked
// at registration).
function maybeIssueReferralVouchers(patientPhone, releasedBookingId) {
  if (!activeReferralOffer()) return [];
  const userRec = store.data.users[patientPhone];
  if (!userRec || !userRec.referredBy || userRec.referralRewarded) return [];
  if (completedPaidVisits(patientPhone) !== 1) return []; // first released booking only
  const referrer = store.data.users[userRec.referredBy];
  if (!referrer) return [];
  const made = [issueVoucher(userRec.referredBy, 'referral', releasedBookingId), issueVoucher(patientPhone, 'referral', releasedBookingId)];
  userRec.referralRewarded = true;
  store.audit('referral.rewarded', patientPhone, { referredBy: userRec.referredBy, voucherIds: made.map((v) => v.id), bookingId: releasedBookingId });
  return made;
}
// Referral code: 6 uppercase hex chars, unique across users.
function makeReferralCode() {
  for (let i = 0; i < 10; i++) {
    const code = crypto.randomBytes(4).toString('hex').slice(0, 6).toUpperCase();
    const clash = Object.values(store.data.users || {}).some((u) => u.referralCode === code);
    if (!clash) return code;
  }
  return 'REF' + String(Date.now() % 1000).padStart(3, '0');
}

// ---------------------------------------------------------------- v2.1.14 — ATS CV + re-evaluation
// Hard gates (owner-approved 29 Nov 2026): a provider application is
// auto-rejected when ANY gate fails — nursing qualification, a licence
// on file, a structurally valid national ID, at least one certificate.
// The gates are checked at registration (400, error ats_gate_failed)
// and again at admin approval (409); a VERIFIED provider who later
// loses a gate is flagged + the admin is notified, never auto-banned.
function atsGateCheck(p) {
  const failed = [];
  if (!((p.cv && p.cv.qualification) || p.qualification)) failed.push({ gate: 'qualification', message: 'Nursing qualification is required.' });
  if (!p.licenseHash && !p.licenseLast4) failed.push({ gate: 'licence', message: 'A licence on file is required.' });
  if (!p.nationalIdLast4 || !/^\d{4}$/.test(String(p.nationalIdLast4))) failed.push({ gate: 'nationalId', message: 'A structurally valid Egyptian national ID (14 digits) is required.' });
  if (!Array.isArray(p.certificates) || p.certificates.length < 1) failed.push({ gate: 'certificate', message: 'At least one certificate is required.' });
  return { passed: failed.length === 0, failed };
}
// Re-evaluate ONE provider: stamp grandfathered verifications, recompute
// points + tier (freshness-aware), recompute ATS gates, record the run.
// A tier DROP notifies the admin + the provider; the change applies to
// NEW bookings only (commission is locked at accept time) and NEVER
// suspends or bans anyone.
function reevaluateProvider(p, { source = 'manual' } = {}) {
  if (!p) return null;
  const nowMs = Date.now();
  const now = nowIso();
  // Grandfathered verifications (no verifiedAt) are stamped now, so the
  // 6-month clock starts at this release for everyone.
  let stamped = 0;
  for (const arr of [p.certificates, p.courses]) {
    for (const e of (arr || [])) {
      if (e && e.verified === true && !e.verifiedAt) { e.verifiedAt = now; stamped++; }
    }
  }
  const prevTier = p.tier;
  const pts = recomputeProviderPoints(p, { auditTier: false });
  const gates = atsGateCheck(p);
  p.atsGates = gates;
  p.lastReevaluatedAt = now;
  const stale = [];
  for (const [kind, arr] of [['certificate', p.certificates], ['course', p.courses]]) {
    for (const e of (arr || [])) {
      if (e && e.verified === true && !isVerificationFresh(e, nowMs)) stale.push({ kind, name: e.name || '', verifiedAt: e.verifiedAt || null, expiresAt: e.expiresAt || null });
    }
  }
  const rank = { Starter: 0, Pro: 1, Elite: 2 };
  const dropped = (rank[prevTier] ?? 0) > (rank[pts.tier] ?? 0);
  if (dropped) {
    store.audit('provider.tier_dropped', p.id, { from: prevTier, to: pts.tier, points: pts.total, source, staleDocuments: stale.length });
    notifyAdmin({ type: 'tier_dropped', titleAr: 'انخفاض فئة مقدم خدمة', titleEn: 'Provider tier dropped', bodyAr: `${p.name} — من ${prevTier} إلى ${pts.tier} (${pts.total} نقطة)`, bodyEn: `${p.name} — ${prevTier} → ${pts.tier} (${pts.total} pts)`, data: { providerId: p.id } });
    notify.notifyUser(p.phone, { type: 'tier_changed', titleAr: 'تغيّرت فئتك في شفاء كير', titleEn: 'Your Shifa Care tier changed', bodyAr: `فئتك الآن ${pts.tier} (${pts.total} نقطة). راجع شهاداتك أو تقييمك لاستعادة فئتك — التغيير يطبق على الحجوزات الجديدة فقط.`, bodyEn: `Your tier is now ${pts.tier} (${pts.total} pts). Review your certificates or rating to restore it — the change applies to new bookings only.`, data: { providerId: p.id } }).catch((e) => console.error('[notify] tier drop:', e.message));
  }
  store.audit('provider.reevaluated', p.id, { source, tier: pts.tier, previousTier: prevTier, points: pts.total, gatesPassed: gates.passed, staleDocuments: stale.length, stamped });
  return { providerId: p.id, points: pts, tier: pts.tier, previousTier: prevTier, tierDropped: dropped, atsGates: gates, staleDocuments: stale };
}
// v2.1.14 — periodic re-evaluation: each provider is re-evaluated at
// most once per cycle (default 6 months). The sweep runs every 5
// minutes, so this per-provider timestamp is what makes the cycle
// 6-monthly. Returns the providers re-evaluated in this pass.
function runPeriodicReevaluation() {
  const nowMs = Date.now();
  const evaluated = [];
  for (const p of Object.values(store.data.providers || {})) {
    if (p.demo) continue;
    const last = p.lastReevaluatedAt ? new Date(p.lastReevaluatedAt).getTime() : 0;
    if (last && nowMs - last < config.reevaluationIntervalMs) continue;
    evaluated.push(reevaluateProvider(p, { source: 'periodic' }));
  }
  if (evaluated.length) store.data.lastReevaluationSweepAt = nowIso();
  return evaluated;
}

// Weekly settlement records (audit #5): one per provider per ISO week.
// RECORDS ONLY — no money moves (that needs a bank account).
// v2.1.6 (C2/C3/C4): the record is a SNAPSHOT generated at the first
// sweep that finds activity in the week. A booking/bonus that becomes
// settleable AFTER the week's record was generated is settled in the
// FOLLOWING week's record (up to ~1 week lag) — it is never lost. The
// old code had a worse bug: it filtered by release week AND skipped
// when a record existed, so mid-week releases were NEVER recorded.
// Cash is split out (C2): a cash booking contributes ONLY its app share
// to providerOwesAppEgp — the provider already holds the cash, so the
// app never "owes" the provider's share. Non-cash contributes the
// provider share to appOwesProviderEgp. Amounts inside the 24h
// complaint window (or under an open complaint) sit in the
// complaint_hold bucket and are NOT payable from this record.
function generateSettlements() {
  const weekKey = currentWeekKey();
  const nowMs = Date.now();
  const made = [];
  for (const p of Object.values(store.data.providers)) {
    if (p.demo) continue;
    const key = monthKey();
    // Standard bookings: payable (settleable, never settled) vs held
    // (released but inside the complaint window / open complaint).
    // Payable has NO release-week filter — a booking released last week
    // that only just became settleable is paid now, not lost.
    const payable = [];
    const held = [];
    for (const b of Object.values(store.data.bookings)) {
      if (b.kind === 'package' || b.providerId !== p.id) continue;
      if (!['released', 'auto_released'].includes(b.status)) continue;
      if (b.settledWeekKey) continue; // settled in an earlier week
      if (isSettleableBooking(b, nowMs)) payable.push(b);
      else held.push(b);
    }
    // Package day releases: payable vs held, per release entry. A
    // weekly release is settleable at once (terms §12); a FINAL release
    // waits out the booking's 24h complaint window (rel.settleableAt).
    // v2.1.13 (B2): a REFUNDED package settles nothing — its released
    // days were already clawed back by a reversing adjustment.
    let packageDays = 0, packageProviderShare = 0, packageAppShare = 0, packageCashAppShare = 0;
    let packageHoldDays = 0, packageHoldEgp = 0;
    const payableRels = [];
    for (const b of Object.values(store.data.bookings)) {
      if (b.kind !== 'package') continue;
      if (b.status === 'refunded') continue;
      for (const rel of (b.packageDayReleases || [])) {
        if (rel.providerId !== p.id || rel.settledWeekKey) continue;
        const relSettleable = (!rel.settleableAt || nowMs >= new Date(rel.settleableAt).getTime())
          && b.complaintStatus !== 'open' && !b.circumventionHold;
        if (relSettleable) payableRels.push({ booking: b, rel });
        else {
          packageHoldDays += rel.days;
          packageHoldEgp += isCashBooking(b) ? (rel.appShareEgp || 0) : (rel.providerShareEgp || 0);
        }
      }
    }
    for (const { booking: b, rel } of payableRels) {
      packageDays += rel.days;
      if (isCashBooking(b)) packageCashAppShare += rel.appShareEgp || 0;
      else { packageProviderShare += rel.providerShareEgp || 0; packageAppShare += rel.appShareEgp || 0; }
    }
    // Bonuses (C3: volume bonus pays only the monthly increase).
    const stay = stayBonusState(p);
    const stayDue = stay.earned && !stay.paid && !stay.allocated ? cat.STAY_BONUS_EGP : 0;
    const vbDue = volumeBonusDue(p, key);
    const bonusDue = p.permanentBan ? 0 : vbDue.dueEgp;
    // v2.1.13 (M29): month-boundary carryover — a bonus earned last
    // month but never settled (the settlement was generated only this
    // month) is settled now, most recent unpaid month first; the older
    // month follows in the next settlement (the ledger then shows it
    // paid, so it is never double-paid).
    let carryoverDue = 0, carryoverMonth = null;
    if (!p.permanentBan) {
      for (let back = 1; back <= 2 && !carryoverMonth; back++) {
        const d = new Date();
        d.setMonth(d.getMonth() - back);
        const mk = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`;
        const due = volumeBonusDue(p, mk);
        if (due.dueEgp > 0) { carryoverDue = due.dueEgp; carryoverMonth = mk; }
      }
    }
    // Reversing adjustments (C4) for refunds of already-settled bookings.
    const pendingAdj = (store.data.settlementAdjustments || []).filter((a) => a.providerId === p.id && !a.appliedSettlementId);
    // Totals (C2): cash contributes ONLY the app share, as a debt the
    // provider owes the app; the provider's cash share is never owed
    // by the app because the provider already holds the cash.
    let appOwes = 0, provOwes = 0;
    for (const b of payable) {
      if (isCashBooking(b)) {
        const net = cashNetEgp(b);
        if (net >= 0) provOwes += net; else appOwes += -net;
      } else appOwes += b.providerShareEgp || 0;
    }
    appOwes += packageProviderShare + bonusDue + carryoverDue + stayDue;
    provOwes += packageCashAppShare;
    // Hold bucket (C4): amounts not yet settleable, shown separately
    // and never paid from this record.
    let holdEgp = packageHoldEgp;
    const holdBookingIds = [];
    for (const b of held) {
      holdEgp += isCashBooking(b) ? Math.abs(cashNetEgp(b)) : (b.providerShareEgp || 0);
      holdBookingIds.push(b.id);
    }
    // Apply reversing adjustments (v2.1.13 B2): a CASH refund ADDS the
    // full refund to what the provider owes (the app refunds the
    // patient while the provider still holds the cash); a NON-CASH
    // refund of a SETTLED booking deducts the already-paid provider
    // share from what the app owes; a non-cash refund of an UNSETTLED
    // booking has no financial effect (nothing was paid). An excess
    // nets to the other side (a debt).
    let adjProviderShare = 0, adjCashRefund = 0;
    for (const a of pendingAdj) {
      if (a.cash) adjCashRefund += a.refundEgp || 0;
      else if (a.settled) adjProviderShare += a.settledProviderShareEgp ?? a.providerShareEgp ?? 0;
    }
    let appOwes2 = appOwes - adjProviderShare;
    let provOwes2 = provOwes + adjCashRefund;
    if (appOwes2 < 0) { provOwes2 += -appOwes2; appOwes2 = 0; }
    if (provOwes2 < 0) { appOwes2 += -provOwes2; provOwes2 = 0; }
    // v2.1.14 — provider bag: deduct this week's installment from what
    // the app owes (never below zero; a short week deducts only what is
    // payable and the rest stays on the bag). A forfeited bag (provider
    // left without returning it) adds the whole remaining balance as a
    // one-time debt, once, at the next settlement with activity.
    const bag = activeBagFor(p.id);
    let bagInstallmentEgp = 0, bagForfeitEgp = 0;
    if (bag && appOwes2 > 0) {
      bagInstallmentEgp = Math.min(bagNextAmount(bag), appOwes2);
      appOwes2 -= bagInstallmentEgp;
    }
    const forfeitBag = (store.data.bags || []).find((x) => x.providerId === p.id && x.status === 'forfeit' && !x.forfeitApplied);
    if (forfeitBag) {
      bagForfeitEgp = bagRemaining(forfeitBag);
      provOwes2 += bagForfeitEgp;
    }
    const adjustmentsEgp = adjProviderShare + adjCashRefund;
    const hasActivity = payable.length || held.length || packageDays || packageHoldDays || stayDue || bonusDue > 0 || carryoverDue > 0 || pendingAdj.length || bagForfeitEgp > 0;
    if (!hasActivity) continue;
    const exists = (store.data.settlements || []).some((x) => x.providerId === p.id && x.weekKey === weekKey);
    if (exists) continue;
    const totals = {
      appOwesProviderEgp: appOwes2, providerOwesAppEgp: provOwes2,
      bagInstallmentEgp, bagForfeitEgp,
      bagRemainingEgp: bag ? Math.max(0, bagRemaining(bag) - bagInstallmentEgp) : 0,
      bagId: bag ? bag.id : (forfeitBag ? forfeitBag.id : null),
      volumeBonusEgp: bonusDue, volumeBonusMonth: key, volumeBonusPaidCumulative: (vbDue.paidEgp || 0) + bonusDue,
      volumeBonusCarryoverEgp: carryoverDue, volumeBonusCarryoverMonth: carryoverMonth,
      stayBonusEgp: stayDue,
      releasedCases: payable.length,
      packageDays, packageProviderShareEgp: packageProviderShare, packageAppShareEgp: packageAppShare,
      packageCashAppShareEgp: packageCashAppShare,
      cashAppShareEgp: payable.filter((b) => isCashBooking(b)).reduce((s, b) => s + (b.appShareEgp || 0), 0),
      complaintHoldEgp: holdEgp, complaintHoldBookingIds: holdBookingIds, packageHoldDays,
      adjustmentsEgp, adjustmentsApplied: pendingAdj.map((a) => a.id),
      payable: holdEgp === 0,
      settledBookingIds: payable.map((b) => b.id),
    };
    // v2.1.13 (M31): payment tracking — null until an admin marks the
    // settlement paid (POST /api/admin/settlements/:id/mark-paid).
    const rec = { id: newId('stl'), providerId: p.id, weekKey, generatedAt: nowIso(), totals, paidAt: null, paidBy: null, paidRef: null };
    store.data.settlements.push(rec);
    // v2.1.14 — record the bag installment / forfeit on the bag itself
    // (paidEgp, installments ledger, paid-off transition).
    if (bag && bagInstallmentEgp > 0) {
      bag.paidEgp = (bag.paidEgp || 0) + bagInstallmentEgp;
      bag.installments = bag.installments || [];
      bag.installments.push({ weekKey, amountEgp: bagInstallmentEgp, settlementId: rec.id, at: nowIso() });
      if (bagRemaining(bag) <= 0) { bag.status = 'paid'; bag.paidAt = nowIso(); }
    }
    if (forfeitBag && bagForfeitEgp > 0) {
      forfeitBag.forfeitApplied = true;
      forfeitBag.forfeitSettlementId = rec.id;
    }
    // Mark what this record settled so a later week never pays it again.
    for (const b of payable) { b.settledWeekKey = weekKey; b.settledAt = nowIso(); }
    for (const { rel } of payableRels) { rel.settledWeekKey = weekKey; rel.settledAt = nowIso(); }
    for (const a of pendingAdj) a.appliedSettlementId = rec.id;
    // v2.1.13 (L19): bonuses are only ALLOCATED here — the paid flags
    // (volumeBonusPaid / stayBonusPaid) are set ONLY when the settlement
    // is actually marked paid (mark-paid), never at generation.
    if (bonusDue > 0 || carryoverDue > 0) {
      store.audit('bonus.allocated', p.id, { settlementId: rec.id, month: key, amountEgp: bonusDue, carryoverMonth, carryoverEgp: carryoverDue, cumulativeEgp: (vbDue.paidEgp || 0) + bonusDue });
    }
    if (stayDue > 0) {
      store.audit('stay_bonus.allocated', p.id, { settlementId: rec.id, amountEgp: stayDue });
    }
    made.push(rec);
  }
  return made;
}

// Phone numbers are forbidden inside in-app messages: the masked channel
// must never become a way to exchange personal numbers.
// v2.1.13 (M28): normalise BEFORE the phone filter — Arabic-Indic
// digits (٠–٩) and Eastern Arabic-Indic digits (۰–۹) become ASCII,
// then ALL non-digits are stripped, so "٠١٠٠٨٦٢٩٠٦٠", "0100 862 9060"
// and "0100-862-9060" all test as the same digit string. An Egyptian
// mobile (optionally country-prefixed) or any 10+ digit run is a phone.
const ARABIC_DIGITS = { '٠': '0', '١': '1', '٢': '2', '٣': '3', '٤': '4', '٥': '5', '٦': '6', '٧': '7', '٨': '8', '٩': '9', '۰': '0', '۱': '1', '۲': '2', '۳': '3', '۴': '4', '۵': '5', '۶': '6', '۷': '7', '۸': '8', '۹': '9' };
function normalizeDigits(text) {
  return String(text || '').replace(/[٠-٩۰-۹]/g, (d) => ARABIC_DIGITS[d]).replace(/\D/g, '');
}
function containsPhoneNumber(text) {
  const digits = normalizeDigits(text);
  return /(?:20)?1[0-9]{9}/.test(digits) || /\d{10,}/.test(digits);
}
// In-app messaging is open from acceptance until 24h after completion
// (patient confirmation / release). Before acceptance, or after the
// window, or on cancelled/refunded bookings, the thread is closed.
function messageWindowOpen(b) {
  if (!b) return false;
  if (['held', 'cancelled', 'refunded'].includes(b.status)) return false;
  if (b.status === 'accepted' || b.status === 'provider_confirmed') return true;
  const doneAt = b.patientConfirmedAt || b.releasedAt || b.providerConfirmedAt;
  if (!doneAt) return true; // accepted-family statuses without a timestamp yet
  return Date.now() - new Date(doneAt).getTime() <= 24 * 60 * 60 * 1000;
}
// Graduated-pattern heuristics for the admin circumvention report.
// (a) one-time clients: a patient who booked once with this provider and
// never booked again — a classic off-platform signal when it repeats.
// (b) cancellations after acceptance by the same provider.
// (c) circumvention reports filed against the provider.
// These are signals for a human admin, not automatic guilt.
function circumventionFlags() {
  const bookings = Object.values(store.data.bookings);
  const byProvider = {};
  for (const p of Object.values(store.data.providers)) {
    byProvider[p.id] = { providerId: p.id, name: p.name, phone: p.phone, tier: p.tier, suspended: !!p.suspended, permanentBan: !!p.permanentBan, warningCount: (p.warnings || []).length, oneTimeClients: 0, cancelledAfterAccept: 0, circumventionReports: 0, reasons: [] };
  }
  const patientBookings = {};
  for (const b of bookings) {
    if (!b.patientPhone) continue;
    (patientBookings[b.patientPhone] = patientBookings[b.patientPhone] || []).push(b);
  }
  for (const b of bookings) {
    const f = b.providerId && byProvider[b.providerId];
    if (!f) continue;
    if (b.status === 'cancelled' && b.acceptedAt) f.cancelledAfterAccept += 1;
  }
  for (const [phone, list] of Object.entries(patientBookings)) {
    if (list.length === 1 && list[0].providerId && byProvider[list[0].providerId]) {
      byProvider[list[0].providerId].oneTimeClients += 1;
    }
  }
  for (const r of store.data.circumventionReports || []) {
    const f = r.providerId && byProvider[r.providerId];
    if (f) f.circumventionReports += 1;
  }
  return Object.values(byProvider)
    .map((f) => {
      if (f.circumventionReports > 0) f.reasons.push(`${f.circumventionReports} circumvention report(s)`);
      if (f.oneTimeClients >= 3) f.reasons.push(`${f.oneTimeClients} one-time clients (booked once, never returned)`);
      if (f.cancelledAfterAccept >= 2) f.reasons.push(`${f.cancelledAfterAccept} cancellations after acceptance`);
      if (f.warningCount > 0) f.reasons.push(`${f.warningCount} warning(s) on file`);
      return f;
    })
    .filter((f) => f.reasons.length > 0 || f.suspended || f.permanentBan)
    .sort((a, b) => (b.circumventionReports - a.circumventionReports) || (b.oneTimeClients - a.oneTimeClients));
}
// v2.1.6 (C8): cheap anomaly flags for fake-visit farming — NO full
// anomaly engine in this build, just the high-value signals, computed
// live for the admin dashboard (like circumventionFlags). A flag is a
// REVIEW prompt, never an automatic ban.
//   - instantVisits: >=2 visits completed <20 min after acceptance
//     in the last 30 days (the 10-min hard floor at complete-provider
//     blocks the fastest ones; 10–20 min stays suspicious).
//   - newPatientBurst: >=5 DISTINCT patient phones whose FIRST booking
//     with this provider was in the last 7 days (a farm spins up new
//     patient numbers; a real provider's new patients trickle in).
//   - tooFastAttempts: >=2 rejected too-fast completion attempts
//     (audit 'booking.complete_too_fast') in the last 30 days.
function anomalyFlags() {
  const nowMs = Date.now();
  const out = [];
  const fastAttempts = {};
  for (const a of (store.data.audit || [])) {
    if (a.action === 'booking.complete_too_fast' && a.ts && nowMs - new Date(a.ts).getTime() <= 30 * 24 * 60 * 60 * 1000) {
      const pid = a.details?.providerId || a.actor;
      fastAttempts[pid] = (fastAttempts[pid] || 0) + 1;
    }
  }
  // First booking per (provider, patient phone) — a "new patient" is a
  // phone whose FIRST booking with this provider was in the last 7 days.
  const firstSeen = {};
  for (const b of Object.values(store.data.bookings)) {
    if (!b.providerId || !b.patientPhone || !b.createdAt) continue;
    const k = `${b.providerId}:${b.patientPhone}`;
    const t = new Date(b.createdAt).getTime();
    if (Number.isFinite(t) && (!firstSeen[k] || t < firstSeen[k])) firstSeen[k] = t;
  }
  for (const p of Object.values(store.data.providers)) {
    if (p.demo) continue;
    const reasons = [];
    let instantVisits = 0;
    const newPatients = new Set();
    for (const b of Object.values(store.data.bookings)) {
      if (b.providerId !== p.id || !b.acceptedAt) continue;
      const accMs = new Date(b.acceptedAt).getTime();
      if (b.providerConfirmedAt) {
        const durMs = new Date(b.providerConfirmedAt).getTime() - accMs;
        if (durMs >= 0 && durMs < 20 * 60 * 1000 && nowMs - accMs <= 30 * 24 * 60 * 60 * 1000) instantVisits += 1;
      }
    }
    for (const [k, t] of Object.entries(firstSeen)) {
      if (k.startsWith(`${p.id}:`) && nowMs - t <= 7 * 24 * 60 * 60 * 1000) newPatients.add(k.slice(p.id.length + 1));
    }
    if (instantVisits >= 2) reasons.push(`${instantVisits} visits completed <20 min after acceptance in 30 days`);
    if (newPatients.size >= 5) reasons.push(`${newPatients.size} new patient phones in 7 days`);
    const tooFast = fastAttempts[p.id] || fastAttempts[p.phone] || 0;
    if (tooFast >= 2) reasons.push(`${tooFast} too-fast completion attempts rejected in 30 days`);
    if (reasons.length) out.push({ providerId: p.id, name: p.name, phone: p.phone, tier: p.tier, instantVisits, newPatients7d: newPatients.size, tooFastAttempts: tooFast, reasons });
  }
  return out.sort((a, b) => (b.instantVisits + b.newPatients7d) - (a.instantVisits + a.newPatients7d));
}
// ---------------------------------------------------------------- v2.0.9 — reversed commissions + volume bonus + promo months + loyalty vouchers
// Owner decision 26 Nov 2026 ("da awwal iqtirah ba'akkidlak 'aleih"):
//   TIERS reversed: Starter 15% / Pro 12% / Elite 8% — the more a provider
//   develops, the LOWER their commission. The fixed Elite 1,200 EGP/month
//   bonus is ABOLISHED, replaced by the monthly volume bonus.
//   Volume bonus (cash, from the app, paid with the Thursday settlement):
//   30 completed cases/month -> 500 EGP, 60 -> 1,000, 100 -> 1,500
//   (highest tier reached ONLY, never cumulative). Titles continue even
//   when the cash bonus is paused.
//   Promo months (max 2 per calendar year, announced in advance): admin
//   may lower the commission or set it to 0% for a month. In a
//   0%-commission month the cash volume bonus PAUSES (titles continue).
//   Patient loyalty vouchers: after every 4 completed PAID visits the
//   patient auto-receives a 50 EGP voucher (60 days, min booking 300 EGP,
//   one per booking), fully funded by the app — the provider's share is
//   always computed on the FULL pre-discount price.
function monthKey(d = new Date()) { return d.toISOString().slice(0, 7); } // 'YYYY-MM'

// The live promo override: admin-set (store.data.promo) wins; otherwise
// the PROMO_COMMISSION_PCT env var; otherwise no promo (tier rates).
// An expired admin promo is inactive (the sweep clears it).
function activePromo() {
  const stored = store.data.promo;
  if (stored && stored.commissionPct != null) {
    if (!stored.until || new Date(stored.until).getTime() > Date.now()) {
      return { commissionPct: stored.commissionPct, until: stored.until || null, source: 'admin' };
    }
    return null; // expired — the sweep clears it
  }
  if (config.promoCommissionPct != null) {
    // v2.1.13 (M32): an env promo has no end date of its own — it is
    // capped in code at promoEnvMaxDays from FIRST SIGHT (stored in
    // the data file so a restart does not reset the clock). After the
    // cap the env promo stops applying and tier rates resume; the
    // dashboard/bootstrap expose `until` so the admin UI can warn.
    if (!store.data.envPromoStartedAt) {
      store.data.envPromoStartedAt = nowIso();
      store.save();
    }
    const startedMs = new Date(store.data.envPromoStartedAt).getTime();
    const untilMs = startedMs + config.promoEnvMaxDays * 24 * 60 * 60 * 1000;
    if (Date.now() > untilMs) return null;
    return { commissionPct: config.promoCommissionPct, until: new Date(untilMs).toISOString(), source: 'env' };
  }
  return null;
}
function effectiveCommissionPct(tier) {
  const promo = activePromo();
  if (promo) return promo.commissionPct;
  // v2.1.14 — volume-stepped schedule at the CURRENT band (launch
  // 30/25/20 until the band steps down). Packages never use this —
  // they always pay the fixed steady rate (packageCommissionPct).
  const band = cat.COMMISSION_SCHEDULE[currentCommissionBand()];
  if (typeof tier !== 'string' || !Object.hasOwn(cat.TIERS, tier)) return band.rates.Starter;
  return band.rates[tier];
}

// v2.1.14 — volume-stepped commission (owner decision 29 Nov 2026).
// The current band lives in data.commissionBand.index (default 0 =
// launch). The band also selects the phase price list for new bookings.
function currentCommissionBand() {
  const i = store.data.commissionBand && store.data.commissionBand.index;
  return Number.isInteger(i) && i >= 0 && i < cat.COMMISSION_SCHEDULE.length ? i : 0;
}
function commissionBandState() {
  const idx = currentCommissionBand();
  const band = cat.COMMISSION_SCHEDULE[idx];
  return {
    index: idx, name: band.name, nameAr: band.nameAr, nameEn: band.nameEn,
    rates: { ...band.rates }, minVolume: band.minVolume,
    schedule: cat.COMMISSION_SCHEDULE.map((b) => ({ name: b.name, nameAr: b.nameAr, nameEn: b.nameEn, minVolume: b.minVolume, rates: { ...b.rates } })),
    lastReviewMonth: (store.data.commissionBand && store.data.commissionBand.lastReviewMonth) || null,
    history: (store.data.commissionBand && store.data.commissionBand.history) || [],
  };
}
// v2.1.14 — monthly packages ALWAYS pay the fixed steady rate
// (TIERS 15/12/8) from day one, whatever the current band is (§9).
function packageCommissionPct(tier) {
  if (typeof tier !== 'string' || !Object.hasOwn(cat.TIERS, tier)) return cat.TIERS.Starter.commission_pct;
  return cat.TIERS[tier].commission_pct;
}

// ---------------------------------------------------------------- v2.1.4 — launch-month shift offer
// (owner-approved 26 Nov 2026). SUPERSEDED v2.1.14 by the launch price
// list: single shifts are now 850 / 1,150, so the old 500 / 850 patient
// price and the 700 / 1,200 provider reference no longer exist. The
// reference (cat.LAUNCH_OFFER_REFERENCE) now EQUALS the launch prices,
// so the offer is a harmless no-op (topup = 0) even if an admin enables
// it by mistake. Default OFF (POST /api/admin/launch-offer). An expired
// setting is inactive (the sweep clears it), exactly like the promo-month
// override above.
function activeLaunchOffer() {
  const stored = store.data.launchOffer;
  if (!stored || stored.active !== true) return null;
  if (stored.until && new Date(stored.until).getTime() <= Date.now()) return null; // expired — the sweep clears it
  return { active: true, until: stored.until || null, setAt: stored.setAt || null };
}
// Reference total for a launch-offer shift booking: the amount actually
// paid, with the single-day base price replaced by its reference. The
// distance fee (if any) is unchanged. Uses the booking's OWN locked
// baseEgp (phase price at booking time), not the live catalog price.
// Returns null for services the offer never covers (everything except
// shift12/shift24). v2.1.14: reference == launch price, so topup = 0.
function launchOfferReferenceFor(booking) {
  const refBase = cat.LAUNCH_OFFER_REFERENCE[booking.serviceCode];
  if (refBase == null) return null;
  const base = typeof booking.baseEgp === 'number' ? booking.baseEgp : cat.SERVICES[booking.serviceCode]?.price_egp;
  if (base == null) return null;
  return booking.amountEgp + (refBase - base);
}

// Completed cases in a calendar month for one provider: bookings that
// reached the released state (the same completion signal the Thursday
// settlement uses). Refunded bookings drop out (status becomes 'refunded').
function monthlyCases(providerId, key) {
  return Object.values(store.data.bookings).filter((b) =>
    b.providerId === providerId
    && (b.status === 'released' || b.status === 'auto_released')
    && b.releasedAt && b.releasedAt.slice(0, 7) === key
  ).length;
}
function volumeBonusFor(providerId, key) {
  const cases = monthlyCases(providerId, key);
  const promo = activePromo();
  const paused = !!promo && promo.commissionPct === 0;
  const reached = cat.VOLUME_BONUS_TIERS.filter((t) => cases >= t.minCases).sort((a, b) => b.minCases - a.minCases)[0] || null;
  const next = cat.VOLUME_BONUS_TIERS.filter((t) => cases < t.minCases).sort((a, b) => a.minCases - b.minCases)[0] || null;
  return {
    month: key, cases,
    bonusEgp: paused ? 0 : (reached ? reached.bonusEgp : 0),
    title: reached ? reached.title : null,
    titleEn: reached ? reached.titleEn : null,
    nextBonusAt: next ? next.minCases : null,
    nextBonusEgp: next ? next.bonusEgp : null,
    casesToNextBonus: next ? next.minCases - cases : null,
    paused,
    note: paused ? 'Cash volume bonus is paused during a 0%-commission promo month — titles still apply.' : null,
  };
}

// v2.1.14 — monthly volume for the commission band: released visits in
// a calendar month. Individual bookings count 1 each (kind 'npwt' counts
// 1 — one booking); a monthly package counts its RELEASED DAYS (each
// released day is one visit — the package booking itself is not a visit).
// Refunded bookings drop out by status, exactly like monthlyCases.
function monthlyVolume(key) {
  let n = 0;
  for (const b of Object.values(store.data.bookings)) {
    if (b.kind === 'package') {
      for (const rel of (b.packageDayReleases || [])) {
        if (rel.releasedAt && rel.releasedAt.slice(0, 7) === key) n += rel.days || 0;
      }
      continue;
    }
    if ((b.status === 'released' || b.status === 'auto_released') && b.releasedAt && b.releasedAt.slice(0, 7) === key) n += 1;
  }
  return n;
}
function prevMonthKey(key) {
  const [y, m] = key.split('-').map(Number);
  const d = new Date(Date.UTC(y, m - 2, 1));
  return d.toISOString().slice(0, 7);
}
// v2.1.14 — monthly commission-band review (owner rule §6): look at the
// TWO completed months before the current month; the highest band whose
// threshold BOTH months reached is the qualified band. Step DOWN (index
// up) to it if higher than current; NEVER step back up. The step also
// switches the phase price list for NEW bookings (priceBooking reads the
// live band). Audited + admin notified on every step.
function reviewCommissionBand(source) {
  const cur = monthKey();
  const m1 = prevMonthKey(cur);
  const m2 = prevMonthKey(m1);
  const v1 = monthlyVolume(m1);
  const v2 = monthlyVolume(m2);
  const both = Math.min(v1, v2);
  let qualified = 0;
  cat.COMMISSION_SCHEDULE.forEach((b, i) => { if (both >= b.minVolume) qualified = i; });
  const current = currentCommissionBand();
  const result = { month: cur, months: [{ month: m1, volume: v1 }, { month: m2, volume: v2 }], qualifiedBand: qualified, fromBand: current, stepped: false, source: source || 'sweep' };
  if (qualified > current) {
    store.data.commissionBand.index = qualified;
    store.data.commissionBand.history = store.data.commissionBand.history || [];
    store.data.commissionBand.history.push({ month: cur, from: current, to: qualified, months: result.months, source: result.source, at: nowIso() });
    result.stepped = true;
    result.toBand = qualified;
    store.audit('commission.band_stepped', 'admin', { month: cur, from: current, to: qualified, months: result.months, source: result.source });
    notifyAdmin({
      type: 'commission_band_changed',
      titleAr: 'انخفضت العمولة — مرحلة جديدة', titleEn: 'Commission stepped down — new phase',
      bodyAr: `وصل حجم التطبيق ${both} زيارة/شهر في شهرين متتاليين، فانخفضت العمولة إلى ${cat.COMMISSION_SCHEDULE[qualified].rates.Starter}/${cat.COMMISSION_SCHEDULE[qualified].rates.Pro}/${cat.COMMISSION_SCHEDULE[qualified].rates.Elite} وطُبّقت قائمة أسعار المرحلة الجديدة على الحجوزات الجديدة.`,
      bodyEn: `Volume reached ${both} visits/month for two consecutive months — commission stepped down to ${cat.COMMISSION_SCHEDULE[qualified].rates.Starter}/${cat.COMMISSION_SCHEDULE[qualified].rates.Pro}/${cat.COMMISSION_SCHEDULE[qualified].rates.Elite} and the new phase price list applies to new bookings.`,
      data: { band: qualified },
    });
  }
  store.data.commissionBand.lastReviewMonth = cur;
  return result;
}

// Loyalty vouchers -------------------------------------------------------
// Expire vouchers past their date (called by the sweep and on read).
function expireVouchers() {
  const now = Date.now();
  let changed = false;
  for (const v of store.data.vouchers || []) {
    if (v.status === 'active' && new Date(v.expiresAt).getTime() <= now) {
      v.status = 'expired'; changed = true;
    }
  }
  if (changed) store.save();
  return changed;
}
// Completed PAID visits for a patient = released bookings (refunded ones
// drop out by status).
function completedPaidVisits(patientPhone) {
  return Object.values(store.data.bookings).filter((b) =>
    b.patientPhone === patientPhone && (b.status === 'released' || b.status === 'auto_released')
  ).length;
}
// Every 4th completed paid visit issues one 50 EGP voucher.
// v2.1.14 — the count covers LOYALTY vouchers only (kind 'loyalty' or
// legacy vouchers without a kind); referral credits (kind 'referral')
// must never suppress a loyalty voucher the patient earned.
function maybeIssueVouchers(patientPhone) {
  const completed = completedPaidVisits(patientPhone);
  const earned = Math.floor(completed / cat.VOUCHER_EVERY_N_VISITS);
  const issued = (store.data.vouchers || []).filter((v) => v.patientPhone === patientPhone && (!v.kind || v.kind === 'loyalty')).length;
  const toIssue = earned - issued;
  if (toIssue <= 0) return [];
  const made = [];
  for (let i = 0; i < toIssue; i++) made.push(issueVoucher(patientPhone, 'loyalty', null));
  store.audit('voucher.issued', patientPhone, { count: made.length, completedPaidVisits: completed, voucherIds: made.map((v) => v.id) });
  return made;
}

// ------------------------------------------------------------------ v2.1.3
// Monthly packages (see src/catalog.js MONTHLY_PACKAGES). Money rule
// (RECORDS ONLY — no money is held by the app): the full month is paid
// upfront (cash at the first visit, or InstaPay to the announced payment
// number); the nurse is paid WEEKLY at Thursday settlement for
// COMPLETED days only. A completed day's share is
// released by settlePackageDays() (called from the sweep, before
// generateSettlements so the week's settlement records include it).
// The final release (releasePackageBooking) only releases the days that
// are still unreleased; earlier weekly releases are never re-counted.
// Commission is LOCKED at quote-accept time from the main provider's tier
// (promo override included) — the same lock applies to substitute days.
// Weekly-released days are NOT refundable after settlement (terms §12);
// only the UNRELEASED remainder is refunded on complaint/cancel.
function packageTypeOf(code) { return cat.MONTHLY_PACKAGES[code] || cat.TOURIST_PACKAGES[code] || null; }
function packageFamily(pkg) { return pkg && pkg.kind === 'tourist' ? 'tourist' : 'local'; }
// v2.1.16 (audit A3, 10 Dec 2026) — a monthly package is HIGH-RISK when
// its care needs include a urinary catheter or IV fluids/medication,
// or when its care level is specialist: the patient must supply a
// doctor-order document reference (doctorOrderDocumentId) AND a recorded
// explicit consent BEFORE any quote is issued, and every logged package
// day needs the high-risk safety checklist. Checked at request creation
// AND at quote time (the admin may raise the level in the quote, so the
// final package — not just the requested one — must pass the gates).
function packageNeedsHighRiskGates(needs, level) {
  const n = Array.isArray(needs) ? needs : [];
  return n.includes('catheter') || n.includes('iv') || level === 'specialist';
}
// EGP per 1 unit of the booking currency (tourist packages settle in EGP;
// the ledger, wallet and refunds are all EGP — the foreign amount is
// carried alongside for display, exactly like tourist bookings).
function packageFxRate(currency) {
  if (currency === 'USD') return config.usdEgp;
  if (currency === 'EUR') return config.eurEgp;
  return 1;
}
// Level gate (owner rule 26 Nov 2026 — v2.1.3): nobody works above their
// qualification. Assistant packages: assistant / nurse / doctor (basic
// care — anyone qualified may do it). Technician: nurse / doctor only
// (an assistant NEVER takes medical work). Specialist: nurse at Pro+
// (the points system proves the experience) or any doctor. Physio
// specialists never take nursing packages (and vice versa).
function providerMeetsPackageLevel(p, level) {
  const type = p.providerType || p.role;
  if (type === 'physio') return false;
  if (level === 'assistant') return ['assistant', 'nurse', 'doctor'].includes(type);
  if (level === 'technician') return ['nurse', 'doctor'].includes(type);
  if (level === 'specialist') {
    if (type === 'doctor') return true;
    if (type !== 'nurse') return false;
    return ['Pro', 'Elite'].includes(p.tier);
  }
  return false;
}
function packageLevelName(level) {
  return { assistant: 'nursing assistant', technician: 'nursing technician', specialist: 'nursing specialist' }[level] || level;
}
// The +25% overtime premium is waived while the launch offer is on:
// admin setting (POST /api/admin/package-offer, unexpired) wins; env
// PACKAGE_OVERTIME_WAIVED is the fallback.
function packageOvertimePremiumWaived() {
  const off = store.data.packageOffer;
  if (off && off.overtimePremiumWaived === true) {
    if (!off.until || new Date(off.until).getTime() > Date.now()) return true;
  }
  return config.packageOvertimePremiumWaived === true;
}
// Package daily rate: final quoted BASE price ÷ 26 days (terms §12).
// The base price (not the total incl. extra days) prices the 26 regular
// days; extra days have their own daily rate on the booking.
function packageDailyRate(booking) {
  return Math.max(1, Math.round(((booking.basePackageEgp || booking.amountEgp || 0)) / cat.PACKAGE_DAYS));
}
function packageDayTotals(booking) {
  const rel = booking.packageDayReleases || [];
  return {
    providerShareEgp: rel.reduce((s, x) => s + (x.providerShareEgp || 0), 0),
    appShareEgp: rel.reduce((s, x) => s + (x.appShareEgp || 0), 0),
    days: rel.reduce((s, x) => s + (x.days || 0), 0),
  };
}
function packageUnreleasedDays(booking) {
  return (booking.daysLog || []).filter((d) => !d.released);
}
// Release ONE list of completed days for a provider at the booking's locked
// commission. Appends one packageDayReleases entry and marks the days
// released. Returns the entry or null.
function releasePackageDays(booking, days, providerId) {
  if (!days.length) return null;
  const pct = booking.commissionPct ?? cat.TIERS[store.data.providers[booking.providerId]?.tier || 'Starter'].commission_pct;
  let providerShareEgp = 0, appShareEgp = 0;
  for (const d of days) {
    const gross = d.rateEgp;
    const app = Math.round(gross * (pct / 100));
    providerShareEgp += gross - app;
    appShareEgp += app;
    d.released = true; d.releasedAt = nowIso(); d.weekKey = currentWeekKey();
  }
  const entry = { weekKey: currentWeekKey(), providerId, days: days.length, providerShareEgp, appShareEgp, releasedAt: nowIso(), final: false,
    // v2.1.6 (C4/C7): a WEEKLY release is settleable at once (terms
    // §12); a FINAL release waits out the booking's 24h complaint
    // window — releasePackageBooking sets settleableAt below.
    settleableAt: null, settledWeekKey: null, settledAt: null };
  booking.packageDayReleases = booking.packageDayReleases || [];
  booking.packageDayReleases.push(entry);
  booking.daysReleased = (booking.daysReleased || 0) + days.length;
  store.audit('package.days_released', providerId, { bookingId: booking.id, weekKey: entry.weekKey, days: days.length, providerShareEgp, appShareEgp });
  return entry;
}
// Weekly pass (called from the sweep before generateSettlements): for every
// running package booking, release any completed-but-unreleased days.
// Suspended / permanently-banned providers hold their own days (the
// substitute's days still release).
function settlePackageDays() {
  const released = [];
  for (const b of Object.values(store.data.bookings)) {
    if (b.kind !== 'package' || b.status !== 'accepted') continue;
    // v2.1.6 (C7): a package flagged for bulk-registration review
    // releases NOTHING until the admin clears it.
    if (b.packageReviewRequired) continue;
    const byProvider = {};
    // v2.1.6 (C7): only EVIDENCED days release — patient-confirmed,
    // or vitals-backed and 72h old (see packageDayReleasable). A
    // self-recorded day with no confirmation and no vitals stays
    // unreleased; its value stays in the refundable remainder.
    for (const d of packageUnreleasedDays(b)) {
      if (!packageDayReleasable(d)) continue;
      byProvider[d.providerId] = byProvider[d.providerId] || [];
      byProvider[d.providerId].push(d);
    }
    for (const [providerId, days] of Object.entries(byProvider)) {
      if (providerBlocked(store.data.providers[providerId])) continue;
      const entry = releasePackageDays(b, days, providerId);
      if (entry) released.push({ bookingId: b.id, providerId, days: entry.days, providerShareEgp: entry.providerShareEgp });
    }
  }
  if (released.length) store.save();
  return released;
}
// Final release of a package booking (after patient confirmation + review,
// or auto after 1h, or on complaint rejection). Releases any remaining
// unreleased days, then totals the booking's shares from the day releases.
// A package counts as ONE completed case for the main provider (points +
// volume bonus) — the same as a standard visit.
function releasePackageBooking(b, mode) {
  // v2.1.6 (C7): a package under bulk-registration review does NOT
  // final-release until the admin clears it; and only EVIDENCED days
  // release (confirmed, or vitals + 72h). Unconfirmed days stay
  // unreleased and their value stays refundable to the patient.
  if (b.packageReviewRequired) return;
  const byProvider = {};
  for (const d of packageUnreleasedDays(b)) {
    if (!packageDayReleasable(d)) continue;
    if (providerBlocked(store.data.providers[d.providerId])) continue; // hold: banned provider's days stay unreleased
    byProvider[d.providerId] = byProvider[d.providerId] || [];
    byProvider[d.providerId].push(d);
  }
  for (const [providerId, days] of Object.entries(byProvider)) {
    const entry = releasePackageDays(b, days, providerId);
    if (entry) {
      entry.final = true;
      // The final release waits out the booking's 24h complaint window.
      entry.settleableAt = b.settleableAt || b.complaintDeadline || null;
    }
  }
  const totals = packageDayTotals(b);
  b.providerShareEgp = totals.providerShareEgp;
  b.appShareEgp = totals.appShareEgp;
  const key = monthKey();
  const p = b.providerId ? store.data.providers[b.providerId] : null;
  const prevCases = p ? monthlyCases(p.id, key) : 0;
  b.status = mode === 'auto' ? 'auto_released' : 'released';
  b.releasedAt = nowIso();
  b.releaseMode = mode;
  b.settleableAt = b.complaintDeadline || null;
  if (p) {
    p.completedVisits = (p.completedVisits || 0) + 1;
    const wk = isoWeekKey(new Date(b.releasedAt || nowIso()));
    p.casesByWeek = p.casesByWeek || {};
    p.casesByWeek[wk] = (p.casesByWeek[wk] || 0) + 1;
    recomputeProviderPoints(p);
    const vb = volumeBonusFor(p.id, key);
    p.volumeBonus = { month: key, cases: vb.cases, bonusEgp: vb.bonusEgp, title: vb.title, paused: vb.paused };
    const prevTier = cat.VOLUME_BONUS_TIERS.filter((t) => prevCases >= t.minCases).sort((a, b) => b.minCases - a.minCases)[0] || null;
    const newTier = cat.VOLUME_BONUS_TIERS.filter((t) => vb.cases >= t.minCases).sort((a, b) => b.minCases - a.minCases)[0] || null;
    if (newTier && (!prevTier || newTier.minCases !== prevTier.minCases)) {
      store.audit('bonus.earned', p.id, { bookingId: b.id, month: key, cases: vb.cases, bonusEgp: vb.bonusEgp, title: vb.title, paused: vb.paused });
    }
  }
  store.audit('ledger.released', b.providerId || 'system', { bookingId: b.id, kind: 'package', mode, providerShareEgp: b.providerShareEgp, appShareEgp: b.appShareEgp });
  if (b.patientPhone) maybeIssueVouchers(b.patientPhone);
  store.save();
}
// Refundable remainder of a package (terms §12): what the patient actually
// paid minus the value of ALL days already released (weekly + final).
// Unworked extra days are included (they are never released).
// v2.1.13 (B3): a day under bulk-registration review is NEVER deducted —
// while the package is flagged packageReviewRequired, its worked-days
// claim is unproven (the admin has not cleared the review), so the
// refundable remainder is the full amount. Once the admin clears the
// review the released days count as worked again.
function packageRefundRemaining(b) {
  if (b.packageReviewRequired) return Math.max(0, refundAmount(b));
  const releasedGross = (b.packageDayReleases || []).reduce((s, x) => s + x.providerShareEgp + x.appShareEgp, 0);
  return Math.max(0, refundAmount(b) - releasedGross);
}
// Find one usable voucher for this patient/amount (does NOT mark it used —
// the caller marks it used only after the booking is created).
function findVoucher(patientPhone, amountEgp) {
  expireVouchers();
  if (amountEgp < cat.VOUCHER_MIN_BOOKING_EGP) return null;
  return (store.data.vouchers || []).find((x) =>
    x.patientPhone === patientPhone && x.status === 'active'
    && new Date(x.expiresAt).getTime() > Date.now()
    && amountEgp >= (x.minBookingEgp || cat.VOUCHER_MIN_BOOKING_EGP)) || null;
}
// What the patient actually paid (after any voucher discount) — this is
// the amount a refund returns, never more than the patient paid.
function refundAmount(b) {
  return b.amountPayableEgp != null ? b.amountPayableEgp : b.amountEgp;
}
// ---------------------------------------------------------------- settlement ledger
// v2.0.1 — TWO-STAGE SETTLEMENT LEDGER (settled decision, 24 Nov 2026).
// RECORDS ONLY — no money moves here and no money is held by the app:
// cash is paid by the patient to the provider at the visit, and InstaPay
// goes to the announced payment number. The ledger only records who is
// owed what, and when it becomes settleable:
//   Stage 1 (provisional release): the visit's shares are recorded as
//     released to the provider's wallet as soon as the client confirms
//     completion AND reviews, OR 1 hour after patient confirmation with
//     no review and no complaint (auto-release sweep). Status becomes
//     released/auto_released.
//   Stage 2 (final settlement): the released amount is NOT payable in
//     the Thursday settlement until the 24-hour complaint window ends
//     (complaintDeadline = patientConfirmedAt + 24h) with no open
//     complaint, or until an open complaint is resolved by admin as
//     REJECTED. While inside the window the wallet shows direction
//     'complaint_hold'.
//     If admin accepts the complaint (accepted_refund) the booking
//     becomes 'refunded' and the full amount returns to the patient in
//     the ledger; the provider share is removed from the wallet.
//   Why two stages: the 1-hour auto-release rule (client confirmed, no
//   review) and the 24-hour complaint rule (client may still complain)
//   would otherwise contradict each other — the ledger entry "moves" at
//   1 hour but only becomes spendable/settleable after 24 hours. Cash
//   collected by hand follows the same hold: the app share the provider
//   owes is only due at Thursday settlement once the window has closed
//   or the complaint was rejected.
//   Complaint FILING is only allowed inside the 24h window; an open
//   complaint pauses final settlement indefinitely until admin resolves it
//   (the window limits filing, not resolution time).
// v2.1.1 (L4): rating average over ALL reviews on the provider's
// bookings (including the current visit) — the old incremental formula
// never counted the current visit.
function recomputeRatingAvg(p) {
  if (!p) return null;
  const rated = Object.values(store.data.bookings).filter((b) =>
    b.providerId === p.id && b.review && Number.isFinite(Number(b.review.rating))
    && !['cancelled', 'refunded'].includes(b.status));
  p.ratingAvg = rated.length
    ? Math.round((rated.reduce((sum, b) => sum + Number(b.review.rating), 0) / rated.length) * 10) / 10
    : null;
  return p.ratingAvg;
}

// v2.1.13 (M33-adjacent): the NET a cash booking contributes to the
// settlement. The provider collected amountPayableEgp (total − voucher)
// in cash; their earned share is providerShareEgp. The difference —
// (total − providerShare) − voucher — is what the provider owes the
// app when positive, and what the app owes the provider when negative
// (a loyalty voucher bigger than the gross app share: the app funds
// the voucher, so it tops the provider up). Without a voucher the net
// is exactly the app share, as before. Packages have no vouchers, so
// their net is always the release app share.
function cashNetEgp(b) {
  // v2.1.14 — the provider collected amountPayableEgp (total − voucher
  // − first-visit discount) in cash; the app-funded discounts are NOT
  // the provider's money, so they are subtracted here too.
  return ((b.amountEgp || 0) - (b.providerShareEgp || 0)) - (b.voucherDiscountEgp || 0) - (b.firstVisitDiscountEgp || 0);
}
function releaseBooking(b, mode) {
  const total = b.amountEgp;
  const pct = b.commissionPct ?? 0;
  // v2.1.13 (M33/L17): shares come from sharesFor() — commission on the
  // SERVICE base only (distance fee + NPWT equipment are pass-through,
  // kept in full by the provider). The launch-offer branch pays the
  // provider on the 700/1,200 reference base; the app share goes
  // NEGATIVE by the top-up + any voucher (that negative share IS the
  // launch cost the app funds, so it is NOT floored at 0 here — unlike
  // the normal path, where the voucher discount is floored at 0).
  const s = sharesFor(b, pct);
  b.providerShareEgp = s.providerShareEgp;
  b.appShareEgp = s.appShareEgp;
  const offerRef = b.launchOffer && b.launchOffer.referenceEgp != null ? b.launchOffer.referenceEgp : null;
  if (offerRef != null) {
    b.launchOfferTopupEgp = s.topupEgp;
    store.audit('launch_offer.topup', b.providerId || 'system', { bookingId: b.id, serviceCode: b.serviceCode, referenceEgp: offerRef, amountEgp: total, commissionPct: pct, providerShareEgp: b.providerShareEgp, appShareEgp: b.appShareEgp, topupEgp: b.launchOfferTopupEgp, voucherDiscountEgp: b.voucherDiscountEgp || 0 });
  }
  // v2.1.1 (audit #18): language bonus — if the tourist booking's
  // language matches a VERIFIED language certificate the provider holds,
  // add $15/€15 at the booking FX rate to the provider's share (the app
  // funds it) and record it for the wallet ledger line.
  b.languageBonusEgp = 0;
  const p0 = b.providerId ? store.data.providers[b.providerId] : null;
  if (b.kind === 'tourist' && b.language && b.language !== 'en' && p0 && b.fxRate) {
    const hasCert = Array.isArray(p0.languageCertificates)
      && p0.languageCertificates.some((l) => l && l.verified === true && String(l.language).toLowerCase() === String(b.language).toLowerCase());
    if (hasCert) {
      b.languageBonusEgp = Math.round(cat.EXTRA_LANGUAGE_BONUS[b.currency.toLowerCase()] * b.fxRate);
      b.providerShareEgp += b.languageBonusEgp;
    }
  }
  const p = p0;
  // Volume-bonus threshold detection: count BEFORE this release, so the
  // crossing is detected (and audited) exactly once.
  const key = monthKey();
  const prevCases = p ? monthlyCases(p.id, key) : 0;
  b.status = mode === 'auto' ? 'auto_released' : 'released';
  b.releasedAt = nowIso();
  b.releaseMode = mode;
  // Final settlement only after the 24h complaint window (set at patient
  // confirmation) — see the two-stage settlement-ledger comment above.
  b.settleableAt = b.complaintDeadline || null;
  if (p) {
    p.completedVisits = (p.completedVisits || 0) + 1;
    // v2.1.1 (points system): track cases by ISO week on the record.
    const wk = isoWeekKey(new Date(b.releasedAt || nowIso()));
    p.casesByWeek = p.casesByWeek || {};
    p.casesByWeek[wk] = (p.casesByWeek[wk] || 0) + 1;
    // Points recompute + auto-promotion (interview/credential/release).
    recomputeProviderPoints(p);
    // Volume bonus snapshot on the provider record (the wallet recomputes
    // live from bookings; this is the audit trail / admin view).
    const vb = volumeBonusFor(p.id, key);
    p.volumeBonus = { month: key, cases: vb.cases, bonusEgp: vb.bonusEgp, title: vb.title, paused: vb.paused };
    const prevTier = cat.VOLUME_BONUS_TIERS.filter((t) => prevCases >= t.minCases).sort((a, b) => b.minCases - a.minCases)[0] || null;
    const newTier = cat.VOLUME_BONUS_TIERS.filter((t) => vb.cases >= t.minCases).sort((a, b) => b.minCases - a.minCases)[0] || null;
    if (newTier && (!prevTier || newTier.minCases !== prevTier.minCases)) {
      store.audit('bonus.earned', p.id, { bookingId: b.id, month: key, cases: vb.cases, bonusEgp: vb.bonusEgp, title: vb.title, paused: vb.paused });
    }
  }
  store.audit('ledger.released', b.providerId || 'system', { bookingId: b.id, mode, totalEgp: total, appShareEgp: b.appShareEgp, providerShareEgp: b.providerShareEgp, voucherDiscountEgp: b.voucherDiscountEgp || 0, firstVisitDiscountEgp: b.firstVisitDiscountEgp || 0, launchOffer: offerRef != null, launchOfferTopupEgp: b.launchOfferTopupEgp || 0 });
  // Loyalty voucher: every 4th completed paid visit issues one.
  if (b.patientPhone) maybeIssueVouchers(b.patientPhone);
  // v2.1.14 — referral reward: the referred patient's FIRST released
  // booking pays 50 EGP credit to both sides (once per referral).
  if (b.patientPhone) maybeIssueReferralVouchers(b.patientPhone, b.id);
  store.save();
}
// v2.1.0 — notification helpers for the sweep (Africa/Cairo calendar:
// the business runs on Egyptian time, not UTC).
function cairoDateStr(d = new Date()) { return d.toLocaleDateString('en-CA', { timeZone: 'Africa/Cairo' }); } // 'YYYY-MM-DD'
function cairoWeekdayShort(d = new Date()) { return d.toLocaleDateString('en-US', { timeZone: 'Africa/Cairo', weekday: 'short' }); } // 'Thu'

// v2.1.16 (audit B6, step 7) — admin complaint-decision deadline: 72
// hours. An open complaint older than 72h without a decision is
// ESCALATED automatically (escalated=true + escalatedAt + audit event
// 'complaint.escalated'); settlement stays frozen until the admin
// decides it (the resolve endpoint is unchanged). Runs in the sweep AND
// on the admin complaints read, so the dashboard can never show an
// overdue complaint as merely open. Idempotent: an escalated report is
// never re-escalated.
const COMPLAINT_DECISION_MS = 72 * 60 * 60 * 1000;
function escalateOverdueComplaints() {
  const now = Date.now();
  const escalated = [];
  for (const r of (store.data.safetyReports || [])) {
    if (r.type !== 'complaint' || r.status !== 'open' || r.escalated) continue;
    const atMs = new Date(r.at || 0).getTime();
    if (!Number.isFinite(atMs) || now - atMs < COMPLAINT_DECISION_MS) continue;
    r.escalated = true;
    r.escalatedAt = nowIso();
    store.audit('complaint.escalated', 'system', { reportId: r.id, bookingId: r.bookingId || null, openForMs: now - atMs, decisionDeadlineMs: COMPLAINT_DECISION_MS });
    escalated.push(r.id);
  }
  if (escalated.length) store.save();
  return escalated;
}

async function sweepAutoRelease() {
  // v2.1.12 — self-heal first: re-apply the store defaults so a partial
  // document (a collection missing after a corrupt write or a document
  // from before a collection existed) can never reject this sweep every
  // 5 minutes forever. applyDefaults is idempotent and preserves every
  // existing key; the sweep then reads only collections that exist.
  store.applyDefaults();
  const now = Date.now();
  const released = [];
  const overdue = [];
  let notificationsSent = 0;
  let changed = false;
  // v2.1.16 (audit B6, step 7) — escalate complaints open > 72h.
  const complaintsEscalated = escalateOverdueComplaints();
  if (complaintsEscalated.length) changed = true;
  // v2.0.9 — expire loyalty vouchers past their date; clear an expired
  // admin promo so tier rates resume.
  expireVouchers();
  if (store.data.promo && store.data.promo.until && new Date(store.data.promo.until).getTime() <= now) {
    store.data.promo = null;
    store.audit('promo.expired', 'system', {});
    changed = true;
  }
  // v2.1.4 — an expired launch-month shift offer stops applying on its
  // own (already-accepted bookings keep the lock they took at accept).
  if (store.data.launchOffer && store.data.launchOffer.until && new Date(store.data.launchOffer.until).getTime() <= now) {
    store.data.launchOffer = null;
    store.audit('launch_offer.expired', 'system', {});
    changed = true;
  }
  // v2.1.0 — unread-critical SMS fallback pass: a critical notification
  // still unread 10 minutes after creation gets one SMS attempt.
  // v2.1.13 (M9): this runs in its own try/catch BEFORE the release
  // loop below (it used to run after the Thursday block, so a failure
  // in the notifications could delay the releases).
  let fb = { attempted: 0, sent: 0 };
  try {
    fb = await notify.processSmsFallbacks();
  } catch (e) {
    console.error('[sweep] sms fallback pass failed:', e.message);
  }
  for (const b of Object.values(store.data.bookings)) {
    // v2.1.13 (B4): a pending booking whose receipt was REJECTED more
    // than 24h ago is auto-cancelled — it can never be accepted, and
    // the patient may also cancel it at any time (see cancel endpoint).
    if (b.status === 'held' && b.receipt && b.receipt.status === 'rejected') {
      const rejectedMs = new Date(b.receipt.reviewedAt || b.receipt.uploadedAt || b.createdAt).getTime();
      if (Number.isFinite(rejectedMs) && now - rejectedMs >= 24 * 60 * 60 * 1000) {
        b.status = 'cancelled';
        b.cancelledAt = nowIso();
        b.refundEgp = refundAmount(b);
        b.refundedAt = nowIso();
        restoreVoucher(b);
        store.audit('booking.auto_cancelled_rejected_receipt', 'system', { bookingId: b.id, refundEgp: b.refundEgp });
        changed = true;
        continue;
      }
    }
    if (b.status === 'patient_confirmed' && b.patientConfirmedAt && !b.review && !b.complaint) {
      // v2.0.8: a circumvention hold pauses auto-release just like a complaint.
      if (b.circumventionHold) continue;
      if (now - new Date(b.patientConfirmedAt).getTime() >= config.autoReleaseAfterMs) {
        // v2.1.13 (M9): one bad release must never kill the sweep —
        // log it and keep going with the next booking.
        try {
          if (b.kind === 'package') releasePackageBooking(b, 'auto'); else releaseBooking(b, 'auto');
          released.push(b.id);
        } catch (e) { console.error('[sweep] auto-release failed:', b.id, e.message); }
      }
    }
    // 'reviewed' only persists when a complaint paused the release; once
    // the complaint is resolved as rejected, release it now.
    if (b.status === 'reviewed' && !b.complaint && !b.circumventionHold) {
      try {
        if (b.kind === 'package') releasePackageBooking(b, 'reviewed'); else releaseBooking(b, 'reviewed');
        released.push(b.id);
      } catch (e) { console.error('[sweep] reviewed-release failed:', b.id, e.message); }
    }
    // v2.1.1 (audit #28): the 120-minute late-visit clock starts at the
    // FIRST on-site event (vitals / en-route / acceptance), not at
    // acceptance only.
    const onSiteAt = b.vitalsAt || b.enRouteAt || b.acceptedAt;
    if ((b.status === 'accepted' || b.status === 'provider_confirmed') && onSiteAt) {
      if (!b.overdue && now - new Date(onSiteAt).getTime() >= 120 * 60 * 1000) {
        b.overdue = true;
        overdue.push(b.id);
        store.audit('visit.overdue', 'system', { bookingId: b.id, minutes: 120 });
        changed = true;
      }
    }
    // v2.1.0 — 1-hour review reminder (SPEC §4: reminders within exactly
    // one hour, then auto-release): at ~50 minutes after patient
    // confirmation (10 minutes before auto-release), notify the patient
    // ONCE (critical) to review. Only while still unreviewed, with no
    // complaint and no circumvention hold. The SMS fallback (unread after
    // 10 more minutes) is handled by processSmsFallbacks below.
    if (b.status === 'patient_confirmed' && b.patientConfirmedAt && !b.review && !b.complaint && !b.circumventionHold && !b.reviewReminderSentAt) {
      const remindAfterMs = Math.max(0, config.autoReleaseAfterMs - 10 * 60 * 1000);
      if (now - new Date(b.patientConfirmedAt).getTime() >= remindAfterMs) {
        b.reviewReminderSentAt = nowIso();
        changed = true;
        try {
          await notify.notifyUser(b.patientPhone, {
            type: 'review_reminder', critical: true,
            titleAr: 'قيّم زيارتك', titleEn: 'Review your visit',
            bodyAr: 'قيّم زيارتك خلال الساعة ليُسجَّل إتمامها في دفتر التسوية — افتح التطبيق للتقييم.',
            bodyEn: 'Please review your visit within the hour so the visit is recorded as complete in the settlement ledger.',
            data: { bookingId: b.id },
            validUntilMs: new Date(b.patientConfirmedAt).getTime() + config.autoReleaseAfterMs,
          });
          notificationsSent += 1;
        } catch (e) {
          console.error('[sweep] review reminder failed:', e.message);
        }
      }
    }
  }
  // v2.1.0 — Thursday settlement notifications (Africa/Cairo calendar).
  // Once per Thursday: notify every provider with released money or a
  // volume bonus to check their wallet. Demo providers are skipped —
  // they are not real people (and must never receive a real SMS).
  const todayCairo = cairoDateStr();
  if (cairoWeekdayShort() === 'Thu' && store.data.settlementNotifiedOn !== todayCairo) {
    store.data.settlementNotifiedOn = todayCairo;
    changed = true;
    for (const p of Object.values(store.data.providers)) {
      if (p.demo) continue;
      const hasReleased = Object.values(store.data.bookings).some((bk) => bk.providerId === p.id && ['released', 'auto_released'].includes(bk.status));
      const vb = volumeBonusFor(p.id, monthKey());
      if (!hasReleased && !(vb.bonusEgp > 0)) continue;
      try {
        await notify.notifyUser(p.phone, {
          type: 'settlement', critical: true,
          titleAr: 'تسوية الخميس', titleEn: 'Thursday settlement',
          bodyAr: 'تسوية يوم الخميس جاهزة — راجع محفظتك في التطبيق لمعرفة مستحقاتك.',
          bodyEn: 'Thursday settlement is ready — check your wallet in the app for your balance.',
          data: { settlementDate: todayCairo },
          validUntilMs: now + 12 * 60 * 60 * 1000,
        });
        notificationsSent += 1;
      } catch (e) {
        console.error('[sweep] settlement notify failed:', e.message);
      }
    }
  }
  // v2.1.1 (audit #5): weekly settlement records (records only).
  // v2.1.3 — release completed package days FIRST, so the week's
  // settlement records include them (settlePackageDays is idempotent:
  // released days are marked and never re-released).
  const packageDaysReleased = settlePackageDays();
  if (packageDaysReleased.length) changed = true;
  const settlementsMade = generateSettlements();
  if (settlementsMade.length) changed = true;
  // v2.1.14 — monthly commission-band review (once per calendar month,
  // gated on lastReviewMonth): evaluate the two completed months and step
  // the band down if both cleared the next threshold. Never steps up.
  // Lives here (not in the HTTP handler) so the in-process interval
  // sweep runs it too.
  let commissionReview = null;
  if ((store.data.commissionBand && store.data.commissionBand.lastReviewMonth) !== monthKey()) {
    commissionReview = reviewCommissionBand('sweep');
    changed = true;
  }
  if (released.length || overdue.length || changed) store.save();
  return { released, overdue, notificationsSent, smsSent: fb.sent, smsFallbackAttempted: fb.attempted, settlementsGenerated: settlementsMade.length, packageDaysReleased: packageDaysReleased.length, commissionReview, complaintsEscalated };
}

// ---------------------------------------------------------------- bootstrap
router.get('/bootstrap', (req, res) => {
  // PUBLIC, minimal: services + prices only. NO payment number, NO settings.
  // Shape matches the web frontend's FALLBACK contract:
  // services: [{id, price, name_en, name_ar}], tourist: [{id, usd, eur}],
  // distanceTiers: [{maxKm, fee}], mockMode, fx.
  const services = Object.values(cat.SERVICES)
    .filter((s) => s.price_egp != null)
    .map((s) => ({
      id: s.code, code: s.code, name_en: s.name_en, name_ar: s.name_ar,
      // v2.1.14 — prices are PHASE-aware: the live commission band
      // selects the phase price list (§8). The assistant has no flat
      // price (bands below); its phase price overrides all bands.
      price: cat.servicePriceEgp(s.code, { phaseIndex: currentCommissionBand() }),
      price_egp: cat.servicePriceEgp(s.code, { phaseIndex: currentCommissionBand() }),
      // v2.1.0 — risk tier (owner refinement 26 Nov 2026): 'high' services
      // need a doctor's order to book and a verified nurse to accept.
      riskLevel: s.riskLevel || 'standard',
      category: s.category || 'nursing',
      requiresDoctorOrder: s.requiresDoctorOrder === true,
      // v2.1.16 (audit B2, step 3): wound-photo services need a photo
      // before completion (the client shows the upload in the visit UI).
      requires_wound_photo: s.requires_wound_photo === true,
      // v2.1.13: nurse-only services (cannula + IV fluids) — assistants
      // never see or accept them (enforced in radar + accept).
      nurseOnly: s.nurseOnly === true,
      experience_bands: s.experience_bands || undefined,
      // v2.1.11 — physio_session carries its includes note (both
      // languages); the web app renders it under the service name.
      includes_ar: s.includes_ar || undefined,
      includes_en: s.includes_en || undefined,
    }));
  // v2.1.14 — the assistant has no flat price (priced by experience
  // band): expose its PHASE-aware band prices here so the web never
  // hard-codes them. Same band order as the web FALLBACK.
  const assistantTiers = cat.SERVICES.assistant.experience_bands.map((b) => ({
    min_years: b.min_years, max_years: b.max_years, label: b.label,
    price: cat.servicePriceEgp('assistant', { experienceYears: b.min_years, phaseIndex: currentCommissionBand() }),
  }));
  const touristMap = { tourist_doctor: 'doctor', tourist_iv: 'iv', tourist_dressing: 'dressing', tourist_nurse: 'nurse' };
  const tourist = Object.values(cat.TOURIST_SERVICES).map((s) => ({
    id: touristMap[s.code] || s.code, code: s.code, name_en: s.name_en, name_ar: s.name_ar, usd: s.usd, eur: s.eur,
    // v2.1.16 (audit A12/B1, step 3): the client needs the risk tier to
    // show the order-upload + risk-text consent for tourist_iv.
    riskLevel: s.riskLevel || 'standard',
  }));
  tourist.push({ id: 'urgent', code: 'tourist_urgent', name_en: 'Urgent surcharge', name_ar: 'طلب مستعجل (إضافة)', usd: cat.TOURIST_URGENT_EXTRA.usd, eur: cat.TOURIST_URGENT_EXTRA.eur, extra: true });
  res.json({
    app: 'Shifa Care', city: 'El Quseir', currency: 'EGP',
    services,
    assistantTiers,
    // v2.1.14 — volume-stepped commission (owner decision 29 Nov 2026):
    // the full schedule is published to providers from day one; the
    // current band also selects the phase price list above.
    commission: commissionBandState(),
    tourist_services: Object.values(cat.TOURIST_SERVICES),
    tourist,
    tourist_urgent_extra: cat.TOURIST_URGENT_EXTRA,
    // v2.1.1 (M1): tiers match the catalog exactly — 20–35 km is 350,
    // AT 35 km the fee is 500 (not 350).
    distanceTiers: [
      { maxKm: 6, fee: 0 }, { maxKm: 10, fee: 100 }, { maxKm: 20, fee: 200 },
      { maxKm: 34.99, fee: 350 }, { maxKm: 35, fee: 500 },
    ],
    volumeBonusTiers: cat.VOLUME_BONUS_TIERS,
    pointsTiers: cat.POINTS.tiers,
    fx: { usd: config.usdEgp, eur: config.eurEgp },
    mockMode: config.mockOtp,
    ambulance: '123',
    termsVersion: config.termsVersion,
    // v2.1.0 — capability flags (no secrets): the app uses these to pick
    // the login flow (SMS OTP when configured, phone-only fallback when
    // not) and to know whether push registration is meaningful.
    otp: { smsConfigured: config.smsConfigured(), whatsappConfigured: config.whatsapp.provider === 'meta' },
    push: { fcmConfigured: config.fcmConfigured() },
    persistence: store.persistence,
    // v2.1.0 — high-risk tier (owner refinement 26 Nov 2026).
    highRiskServices: cat.HIGH_RISK_SERVICES,
    highRiskChecklist: cat.HIGH_RISK_CHECKLIST,
    // v2.1.16 (audit B1, step 3) — the service-specific risk texts the
    // patient must be shown BEFORE the consent checkbox, with the hash
    // the client echoes back (the server rejects any other hash). The
    // Arabic text is binding; the English is a translation.
    highRiskConsent: {
      textVersion: cat.HIGH_RISK_CONSENT_VERSION,
      risks: Object.fromEntries(Object.keys(cat.HIGH_RISK_RISKS).map((code) => [code, { ...cat.riskTextFor(code), hash: cat.riskTextHash(code) }])),
    },
    // v2.1.2 — languages + in-app language tests (owner decision 26 Nov
    // 2026): 7 seeded languages, testable only with a question bank.
    languages: languageList(),
    languageTest: { questionsPerTest: cat.LANGUAGE_TEST_QUESTIONS, passMin: cat.LANGUAGE_TEST_PASS_MIN, minutes: cat.LANGUAGE_TEST_MINUTES, retakeDays: cat.LANGUAGE_TEST_RETAKE_DAYS },
    // v2.1.3 — monthly packages (owner-approved 26 Nov 2026). Prices are
    // INDICATIVE ("starting from") — the final price is a written admin
    // quote after a case assessment (see /api/package-requests). Local
    // ladder: assistant / technician / specialist (elderly unchanged).
    // Tourist residence packages carry USD/EUR prices.
    packages: Object.values(cat.MONTHLY_PACKAGES).map((p) => ({
      code: p.code, level: p.level, shiftType: p.shiftType, shiftHours: p.shiftHours, dailyRateEgp: p.dailyRateEgp, days: p.days,
      name_en: p.name_en, name_ar: p.name_ar,
      priceEgp: p.priceEgp, originalEgp: p.originalEgp,
      price: p.priceEgp, original: p.originalEgp,
    })),
    touristPackages: Object.values(cat.TOURIST_PACKAGES).map((p) => ({
      code: p.code, level: p.level, shiftType: p.shiftType, shiftHours: p.shiftHours,
      dailyRateUsd: p.dailyRateUsd, dailyRateEur: p.dailyRateEur, days: p.days,
      name_en: p.name_en, name_ar: p.name_ar,
      priceUsd: p.priceUsd, originalUsd: p.originalUsd,
      priceEur: p.priceEur, originalEur: p.originalEur,
    })),
    packageConfig: {
      days: cat.PACKAGE_DAYS, offDays: cat.PACKAGE_OFF_DAYS,
      overtimePremiumPct: cat.PACKAGE_OVERTIME_PREMIUM_PCT,
      overtimePremiumWaived: packageOvertimePremiumWaived(),
      levels: cat.PACKAGE_LEVELS,
      conditions: cat.PACKAGE_CONDITIONS,
      needs: cat.PACKAGE_NEEDS,
    },
    // v2.0.9 — active promo-month override (commission %, no secrets).
    promo: (() => { const pr = activePromo(); return pr ? { active: true, commissionPct: pr.commissionPct, until: pr.until || null } : { active: false, commissionPct: null, until: null }; })(),
    // v2.1.4 — launch-month shift offer. SUPERSEDED v2.1.14 by the
    // launch price list (shifts are 850/1,150 now): the reference equals
    // the launch prices, so the offer is a no-op (topup 0) even if
    // enabled. Default OFF until the admin enables it at launch.
    launchOffer: (() => { const lo = activeLaunchOffer(); return lo ? { active: true, until: lo.until || null } : { active: false, until: null }; })(),
    // v2.1.14 — first-visit discount + referral credit (owner-approved
    // 29 Nov 2026). Default OFF until the admin enables them at
    // launch; the client shows them ONLY when active.
    offers: {
      firstVisit: (() => { const o = activeFirstVisitOffer(); return o ? { active: true, until: o.until || null, discountPct: cat.FIRST_VISIT_DISCOUNT_PCT, capEgp: cat.FIRST_VISIT_DISCOUNT_CAP_EGP } : { active: false, until: null, discountPct: cat.FIRST_VISIT_DISCOUNT_PCT, capEgp: cat.FIRST_VISIT_DISCOUNT_CAP_EGP }; })(),
      referral: (() => { const o = activeReferralOffer(); return o ? { active: true, until: o.until || null, creditEgp: cat.REFERRAL_CREDIT_EGP, minBookingEgp: cat.VOUCHER_MIN_BOOKING_EGP } : { active: false, until: null, creditEgp: cat.REFERRAL_CREDIT_EGP, minBookingEgp: cat.VOUCHER_MIN_BOOKING_EGP }; })(),
    },
    // v2.1.14 (item 11) — city switcher: id, names, available /
    // comingSoon, ambulance numbers per city (123 is primary in both).
    cities: cat.CITIES,
    // v2.1.7 — latest published APK for the in-app update checker.
    // Empty (code 0, no URL) until a release is published — the app
    // treats that as "no update available".
    latestApp: { ...config.latestApp },
    note: 'Prices are fixed and announced in advance. No bargaining inside the app.',
  });
});

// ---------------------------------------------------------------- Terms & Conditions (v2.0.8)
// Public: the current version + full text (Arabic binding, English
// summary). The app shows this screen with a scroll-to-bottom gate and
// a checkbox before registration or first booking.
router.get('/terms', (req, res) => {
  res.json({
    version: cat.TERMS_VERSION,
    updatedAt: cat.TERMS_UPDATED_AT,
    textAr: cat.TERMS_AR,
    textEn: cat.TERMS_EN,
    note: 'The Arabic text is the binding version.',
  });
});

// Per-user acceptance state. On login the app checks this: if the stored
// version is older than the current one, the app shows the Terms screen
// and blocks use until the user accepts.
router.get('/me/terms', requireAuth, (req, res) => {
  const u = store.data.users[req.user.phone] || {};
  const acceptedVersion = u.termsAcceptedVersion || null;
  res.json({
    currentVersion: config.termsVersion,
    acceptedVersion,
    acceptedAt: u.termsAcceptedAt || null,
    mustAccept: acceptedVersion !== config.termsVersion,
  });
});

router.post('/me/terms', requireAuth, (req, res) => {
  if (!termsAccepted(req.body)) return termsError(res);
  recordTermsAcceptance(req.user.phone);
  store.audit('terms.accepted', req.user.phone, { version: config.termsVersion, role: req.user.role });
  store.save();
  res.json({ ok: true, version: config.termsVersion, acceptedAt: nowIso() });
});

// ---------------------------------------------------------------- v2.0.9 — patient loyalty vouchers
// After every 4 completed paid visits the patient auto-receives a 50 EGP
// voucher (valid 60 days, min booking 300 EGP, one per booking), fully
// funded by the app. This endpoint exposes the patient's active vouchers
// and progress toward the next one.
router.get('/me/vouchers', requireAuth, (req, res) => {
  expireVouchers();
  const phone = req.user.phone;
  const list = (store.data.vouchers || []).filter((v) => v.patientPhone === phone);
  const completed = completedPaidVisits(phone);
  const pub = (v) => ({ id: v.id, kind: v.kind || 'loyalty', amountEgp: v.amountEgp, issuedAt: v.issuedAt, expiresAt: v.expiresAt, minBookingEgp: v.minBookingEgp, status: v.status, usedBookingId: v.usedBookingId || null, usedAt: v.usedAt || null });
  res.json({
    vouchers: list.filter((v) => v.status === 'active').map(pub),
    used: list.filter((v) => v.status === 'used').map(pub),
    expiredCount: list.filter((v) => v.status === 'expired').length,
    completedPaidVisits: completed,
    visitsToNextVoucher: cat.VOUCHER_EVERY_N_VISITS - (completed % cat.VOUCHER_EVERY_N_VISITS),
    vouchersEarned: Math.floor(completed / cat.VOUCHER_EVERY_N_VISITS),
    voucherAmountEgp: cat.VOUCHER_AMOUNT_EGP,
    voucherValidDays: cat.VOUCHER_VALID_DAYS,
    voucherMinBookingEgp: cat.VOUCHER_MIN_BOOKING_EGP,
  });
});

// v2.1.14 — the patient's own referral code (+ whether they were
// referred and whether the reward was paid). A code is generated
// lazily for accounts created before v2.1.14.
router.get('/me/referral', requireAuth, (req, res) => {
  const u = store.data.users[req.user.phone];
  if (!u) return res.status(404).json({ error: 'not_found', message: 'Account not found.' });
  if (!u.referralCode) { u.referralCode = makeReferralCode(); store.save(); }
  res.json({
    referralCode: u.referralCode, referredBy: u.referredBy || null, referralRewarded: !!u.referralRewarded,
    firstVisitDiscountUsed: !!u.firstVisitDiscountUsed,
    referralOffer: (() => { const o = activeReferralOffer(); return o ? { active: true, until: o.until || null, creditEgp: cat.REFERRAL_CREDIT_EGP, minBookingEgp: cat.VOUCHER_MIN_BOOKING_EGP } : { active: false, until: null, creditEgp: cat.REFERRAL_CREDIT_EGP, minBookingEgp: cat.VOUCHER_MIN_BOOKING_EGP }; })(),
    firstVisitOffer: (() => { const o = activeFirstVisitOffer(); return o ? { active: true, until: o.until || null, discountPct: cat.FIRST_VISIT_DISCOUNT_PCT, capEgp: cat.FIRST_VISIT_DISCOUNT_CAP_EGP } : { active: false, until: null, discountPct: cat.FIRST_VISIT_DISCOUNT_PCT, capEgp: cat.FIRST_VISIT_DISCOUNT_CAP_EGP }; })(),
  });
});

// ---------------------------------------------------------------- v2.1.0 — notifications (in-app center + FCM push + SMS fallback)
// Delivery order (owner decision 26 Nov 2026 — keep the cost down):
// in-app notification (always, free) -> FCM push (free, when Firebase is
// configured and the user registered a device) -> SMS fallback (0.27
// EGP/message, Together SMS) for CRITICAL events only, when push could
// not reach the user (no device / FCM not configured / all sends failed,
// or still unread 10 minutes later — see the sweep). FCM registration
// tokens are stored server-side only and NEVER returned by any API.
// v2.1.12 — the client asks "does the server hold a device for ME?"
// (count only — tokens never leave the server). The notifications
// screen shows an honest per-device indicator from this count: the
// local "registered" flag alone can outlive the server record, because
// a deploy wipes data.json (devices included) while localStorage on
// the phone survives — that stale-flag gap is how the broadcast tab
// sat at 0 devices with nobody able to see why.
router.get('/me/devices', requireAuth, (req, res) => {
  // v2.1.13 (L1): the count is ACTIVE devices only (a device with no
  // successful send in 60 days is pruned from the count).
  res.json({ ok: true, devices: notify.activeDeviceCount(req.user.phone) });
});

router.post('/me/devices', requireAuth, (req, res) => {
  const token = String(req.body?.fcmToken || '');
  const platform = String(req.body?.platform || '').slice(0, 20) || null;
  try {
    const n = notify.registerDevice(req.user.phone, token, platform);
    res.json({ ok: true, devices: n });
  } catch (e) {
    return bad(res, 400, e.message);
  }
});

router.delete('/me/devices', requireAuth, (req, res) => {
  const removed = notify.unregisterDevice(req.user.phone, req.body?.fcmToken || '');
  res.json({ ok: true, removed });
});

router.get('/me/notifications', requireAuth, (req, res) => {
  const list = notify.notificationsFor(req.user.phone).slice().reverse().map(notify.publicNotification);
  res.json({ notifications: list, unreadCount: list.filter((n) => !n.readAt).length });
});

router.post('/me/notifications/read-all', requireAuth, (req, res) => {
  res.json({ ok: true, readCount: notify.markAllRead(req.user.phone) });
});

router.post('/me/notifications/:id/read', requireAuth, (req, res) => {
  const rec = notify.markRead(req.user.phone, req.params.id);
  if (!rec) return res.status(404).json({ error: 'not_found', message: 'Notification not found.' });
  res.json({ ok: true, notification: rec });
});

// ---------------------------------------------------------------- favorites (v2.1.1)
// Patients keep favourite providers; a booking can name a preferred
// provider (validated at creation) who sees preferredForYou on the radar.
router.post('/me/favorites', requireAuth, requireRole('patient'), (req, res) => {
  const providerId = String(req.body?.providerId || '');
  if (isReservedId(providerId)) return bad(res, 400, 'Invalid providerId.');
  const prov = store.data.providers[providerId];
  if (!prov || prov.status !== 'verified') return res.status(400).json({ error: 'validation_error', message: 'Favourite provider must exist and be verified.' });
  const favs = store.data.favorites[req.user.phone] || (store.data.favorites[req.user.phone] = []);
  if (!favs.includes(providerId)) favs.push(providerId);
  store.save();
  res.status(201).json({ ok: true, favorites: favs });
});
router.delete('/me/favorites/:providerId', requireAuth, requireRole('patient'), (req, res) => {
  const favs = store.data.favorites[req.user.phone] || [];
  store.data.favorites[req.user.phone] = favs.filter((x) => x !== req.params.providerId);
  store.save();
  res.json({ ok: true, favorites: store.data.favorites[req.user.phone] });
});
router.get('/me/favorites', requireAuth, requireRole('patient'), (req, res) => {
  const favs = store.data.favorites[req.user.phone] || [];
  const out = favs.map((id) => store.data.providers[id]).filter(Boolean).map((prov) => ({
    providerId: prov.id, name: prov.name, role: prov.role, tier: prov.tier,
    touristCompatible: touristCompatible(prov),
  }));
  res.json({ favorites: out });
});

// ---------------------------------------------------------------- medical-file interest (v2.1.1 — PLACEHOLDER ONLY)
// Revised item 10: a public, rate-limited interest counter for a future
// full medical file. NO file, NO Pro subscription, NO price, Postgres
// stays DISABLED. Stores only a count + deduped phones.
router.post('/medical-file-interest', (req, res) => {
  const phone = req.body?.phone ? normalizePhone(req.body.phone) : null;
  const rec = store.data.medicalFileInterest || (store.data.medicalFileInterest = { count: 0, phones: [], lastAt: null });
  let recorded = true;
  if (phone) {
    if (rec.phones.includes(phone)) recorded = false;
    else { rec.phones.push(phone); rec.count += 1; rec.lastAt = nowIso(); }
  } else {
    rec.count += 1; rec.lastAt = nowIso();
  }
  store.save();
  res.json({ ok: true, recorded });
});

// ---------------------------------------------------------------- v2.1.2 — languages + in-app language tests
// One separate MCQ test per language a provider claims. The general
// tourist badge needs interview passed + English test passed; a
// tourist booking in language X needs X's test passed. A certificate
// NEVER exempts anyone from a test (it still counts toward points and
// the $15/€15 bonus still needs a verified certificate — unchanged).
// Server-side question bank only (catalog.js LANGUAGE_TESTS); options
// are shuffled at start, like the interview bank. Pass >= 6/8, 15
// minutes, retake after 7 days.
router.get('/languages', (req, res) => {
  res.json({
    languages: languageList(),
    test: { questionsPerTest: cat.LANGUAGE_TEST_QUESTIONS, passMin: cat.LANGUAGE_TEST_PASS_MIN, minutes: cat.LANGUAGE_TEST_MINUTES, retakeDays: cat.LANGUAGE_TEST_RETAKE_DAYS },
  });
});

router.post('/admin/languages', requireAdmin, (req, res) => {
  const code = String(req.body?.code || '').trim().toLowerCase();
  if (!/^[a-z]{2,5}$/.test(code)) return bad(res, 400, 'code must be a 2–5 letter language code (e.g. de, ru).');
  if (findLanguage(code)) return res.status(409).json({ error: 'conflict', message: 'Language already exists.' });
  const nameAr = String(req.body?.nameAr || '').trim().slice(0, 60);
  const nameEn = String(req.body?.nameEn || '').trim().slice(0, 60);
  const nativeName = String(req.body?.nativeName || nameEn).trim().slice(0, 60);
  if (!nameAr || !nameEn) return bad(res, 400, 'nameAr and nameEn are required.');
  const lang = { code, nameAr, nameEn, nativeName };
  store.data.languages.push(lang);
  store.audit('admin.language_added', 'admin', { code, nameEn, testAvailable: !!cat.LANGUAGE_TESTS[code] });
  store.save();
  res.status(201).json({ ...lang, testAvailable: !!cat.LANGUAGE_TESTS[code], note: cat.LANGUAGE_TESTS[code] ? undefined : 'No question bank for this language yet — tests stay unavailable until a bank is added.' });
});

function languageTestState(p, lang) {
  const rec = (p.languageTests && p.languageTests[lang]) || { attempts: [] };
  const last = rec.attempts[rec.attempts.length - 1] || null;
  const badge = (p.languageBadges && p.languageBadges[lang]) || null;
  return { badge: badge || null, attempts: rec.attempts.length, lastAttemptAt: last ? last.submittedAt : null, lastScore: last ? last.score : null, canRetakeAt: rec.canRetakeAt || null };
}

router.get('/me/language-badges', requireAuth, requireRole('provider'), (req, res) => {
  const p = store.data.providers[req.user.providerId];
  if (!p) return res.status(404).json({ error: 'not_found', message: 'Provider record not found.' });
  const langs = languageList();
  const tests = {};
  for (const l of langs) tests[l.code] = languageTestState(p, l.code);
  res.json({
    providerId: p.id,
    interviewStatus: p.interviewStatus,
    claimedLanguages: p.claimedLanguages || [],
    touristCompatible: touristCompatible(p),
    englishBlocked: englishBlocked(p),
    badges: p.languageBadges || {},
    tests,
    languages: langs,
    passMin: cat.LANGUAGE_TEST_PASS_MIN, questionsPerTest: cat.LANGUAGE_TEST_QUESTIONS,
  });
});

router.post('/me/language-tests/:lang/start', requireAuth, requireRole('provider'), (req, res) => {
  const lang = String(req.params.lang || '').toLowerCase();
  const p = store.data.providers[req.user.providerId];
  if (!p) return res.status(404).json({ error: 'not_found', message: 'Provider record not found.' });
  if (!findLanguage(lang)) return res.status(404).json({ error: 'not_found', message: 'Unknown language code.' });
  const bank = cat.LANGUAGE_TESTS[lang];
  if (!bank) return res.status(409).json({ error: 'test_unavailable', message: 'No question bank for this language yet — the test cannot be taken.' });
  if (hasLanguageBadge(p, lang)) {
    return res.status(409).json({ error: 'already_passed', message: 'You already passed this language test — the badge is on your profile.' });
  }
  const rec = (p.languageTests && p.languageTests[lang]) || { attempts: [] };
  if (rec.canRetakeAt && new Date(rec.canRetakeAt).getTime() > Date.now()) {
    return res.status(409).json({ error: 'retake_blocked', message: 'Retake cooldown is still active.', canRetakeAt: rec.canRetakeAt });
  }
  const sessions = store.data.languageTestSessions || (store.data.languageTestSessions = {});
  const key = `${p.id}:${lang}`;
  const existing = sessions[key];
  if (existing && new Date(existing.deadlineAt).getTime() > Date.now()) {
    return res.status(409).json({ error: 'conflict', message: 'A language test attempt is already in progress.', deadlineAt: existing.deadlineAt });
  }
  // v2.1.6 (C5): the bank is 12 questions per language and each attempt
  // SAMPLES 8 of them at random — the old code published the whole bank,
  // so the compromised bank (all answers "a", in the public repo) made
  // the test trivially passable. The published options carry NO keys:
  // the client answers by POSITION (0-3) and the server scores the
  // position against the position it stored at start. A raw key letter
  // ("a"–"d") is rejected at submit — it can only come from someone
  // reading the bank, not from the app UI.
  const questions = shuffle([...bank]).slice(0, cat.LANGUAGE_TEST_QUESTIONS);
  const answerKey = {};
  const pub = questions.map((q) => {
    const opts = shuffle([...q.options]);
    answerKey[q.id] = opts.findIndex((o) => o.key === q.correct);
    return { id: q.id, topic: q.topic, text: q.text, options: opts.map((o) => ({ text: o.text })) };
  });
  const attemptId = newId('lt');
  const deadlineAt = new Date(Date.now() + cat.LANGUAGE_TEST_MINUTES * 60 * 1000).toISOString();
  sessions[key] = { attemptId, providerId: p.id, lang, startedAt: nowIso(), deadlineAt, answerKey, pub };
  store.audit('provider.language_test_started', req.user.phone, { providerId: p.id, lang, attemptId });
  store.save();
  res.json({ attemptId, lang, deadlineAt, minutes: cat.LANGUAGE_TEST_MINUTES, totalQuestions: cat.LANGUAGE_TEST_QUESTIONS, passMin: cat.LANGUAGE_TEST_PASS_MIN, questions: pub });
});

router.post('/me/language-tests/:lang/submit', requireAuth, requireRole('provider'), (req, res) => {
  const lang = String(req.params.lang || '').toLowerCase();
  const p = store.data.providers[req.user.providerId];
  if (!p) return res.status(404).json({ error: 'not_found', message: 'Provider record not found.' });
  const sessions = store.data.languageTestSessions || {};
  const key = `${p.id}:${lang}`;
  const active = sessions[key];
  if (!active || (req.body?.attemptId && req.body.attemptId !== active.attemptId)) {
    return bad(res, 409, 'No active language test attempt. Start one first.');
  }
  if (new Date(active.deadlineAt).getTime() < Date.now()) {
    delete sessions[key];
    store.save();
    return res.status(410).json({ error: 'expired', message: 'The language test deadline passed (server time). Start a new attempt.' });
  }
  // v2.1.6 (C5): answers are POSITIONS (0-3) into the options the start
  // call published — scored against the position stored at start. A raw
  // key letter ("a"–"d"), a non-integer, an out-of-range index, or an
  // answer for a question that was not in this attempt is rejected with
  // 400 (it can only come from someone reading the bank, not the app).
  // A missing answer simply scores 0 for that question.
  const rawAnswers = req.body?.answers || {};
  const sampledIds = new Set((active.pub || []).map((q) => q.id));
  const answers = {};
  for (const [qid, v] of Object.entries(rawAnswers)) {
    if (!sampledIds.has(qid)) {
      return bad(res, 400, `Answer for question ${qid} is not part of this attempt.`, { questionId: qid });
    }
    const idx = Number(v);
    if (!Number.isInteger(idx) || idx < 0 || idx > 3) {
      return bad(res, 400, 'Answers must be option positions (0-3) — key letters are not accepted.', { questionId: qid });
    }
    answers[qid] = idx;
  }
  let score = 0;
  for (const q of (active.pub || [])) {
    if (answers[q.id] != null && answers[q.id] === active.answerKey[q.id]) score += 1;
  }
  const total = cat.LANGUAGE_TEST_QUESTIONS;
  const passed = score >= cat.LANGUAGE_TEST_PASS_MIN;
  p.languageTests = p.languageTests || {};
  const rec = p.languageTests[lang] || (p.languageTests[lang] = { attempts: [] });
  const attempt = { attemptId: active.attemptId, startedAt: active.startedAt, submittedAt: nowIso(), score, total, passed, passMin: cat.LANGUAGE_TEST_PASS_MIN };
  rec.attempts.push(attempt);
  rec.canRetakeAt = passed ? null : new Date(Date.now() + cat.LANGUAGE_TEST_RETAKE_DAYS * 24 * 60 * 60 * 1000).toISOString();
  if (passed) {
    p.languageBadges = p.languageBadges || {};
    p.languageBadges[lang] = { passed: true, score, total, passedAt: nowIso() };
  }
  delete sessions[key];
  store.audit('provider.language_test_submitted', req.user.phone, { providerId: p.id, lang, score, total, passed });
  store.save();
  res.json({
    ...attempt, lang, canRetakeAt: rec.canRetakeAt,
    touristCompatible: touristCompatible(p),
    badge: (p.languageBadges && p.languageBadges[lang]) || null,
    message: passed
      ? `Passed the ${lang.toUpperCase()} test (${score}/${total}) — the badge is on your profile.`
      : `Did not pass (${score}/${total}, need ${cat.LANGUAGE_TEST_PASS_MIN}/${total}). You may retake after 7 days.`,
  });
});

// ---------------------------------------------------------------- v2.1.2 — CV / certificate uploads + algorithmic evaluation
// Real file contents reach the server now (v2.1.1 was metadata-only):
// max 5 MB per file, max 10 files per provider, JPEG/PNG/PDF only,
// base64 data URLs in JSON (fits the existing file-store architecture).
// Files live in the same file store, so they reset on redeploy like all
// data — documented in BUILD-STATUS.md. Never collect card data here.
const DOC_MAX_BYTES = 5 * 1024 * 1024; // 5 MB per file
const DOC_MAX_FILES = 10;
const DOC_MIMES = ['image/jpeg', 'image/png', 'application/pdf'];
const DOC_KINDS = ['certificate', 'course', 'cv', 'licence', 'id', 'doctor_order', 'wound_photo', 'other']; // v2.1.16 (audit A2/A3/A4): 'doctor_order' is the uploaded written doctor's order (or surgeon discharge/transfer order) a high-risk booking or package request references via doctorOrderDocumentId. v2.1.16 (audit B2, step 3): 'wound_photo' is a wound photo the provider uploads at the visit and references at completion via woundPhotoDocumentId.

router.post('/me/documents', requireAuth, (req, res) => {
  const kind = String(req.body?.kind || '').toLowerCase();
  if (!DOC_KINDS.includes(kind)) return bad(res, 400, `kind must be one of: ${DOC_KINDS.join(', ')}.`);
  // v2.1.16 (audit A2, step 3) — PATIENT upload path: a patient may
  // upload ONLY a doctor-order document (for their own high-risk
  // booking) or a pre-registration certificate (kind 'certificate').
  // Both live on the patient's own user record, never on a provider
  // record: a doctor order is referenced by a booking via its
  // document id, and a pre-registration certificate is moved onto
  // the new provider record by handleProviderRegister at registration
  // (see the ATS gate there: a certificate counts ONLY as a genuinely
  // uploaded document — a metadata filename alone never passes).
  // Every other kind, including wound photos (taken by the provider
  // at the visit), is provider-only.
  if (req.user.role === 'patient') {
    if (kind !== 'doctor_order' && kind !== 'certificate') return res.status(403).json({ error: 'forbidden', message: 'Patients may only upload a doctor order document (kind doctor_order) or a pre-registration certificate (kind certificate).' });
    const u = store.data.users[req.user.phone] || (store.data.users[req.user.phone] = { phone: req.user.phone, createdAt: nowIso() });
    const name = String(req.body?.name || '').trim().slice(0, 200);
    if (!name) return bad(res, 400, 'name required (file name).');
    if ((u.documents || []).length >= DOC_MAX_FILES) return res.status(409).json({ error: 'too_many_documents', message: `Maximum ${DOC_MAX_FILES} documents per patient.` });
    const parsed = parseDataUrl(req.body?.data, { allowedMimes: DOC_MIMES, maxBytes: DOC_MAX_BYTES, label: 'Document' });
    if (parsed.error) return bad(res, 400, parsed.error);
    const doc = { id: newId('doc'), kind, name, size: parsed.size, mime: parsed.mime, data: parsed.data, uploadedAt: nowIso() };
    u.documents = u.documents || [];
    u.documents.push(doc);
    store.audit('patient.document_uploaded', req.user.phone, { docId: doc.id, kind, name, size: doc.size });
    store.save();
    return res.status(201).json({
      document: { id: doc.id, kind: doc.kind, name: doc.name, size: doc.size, mime: doc.mime, uploadedAt: doc.uploadedAt },
      note: kind === 'certificate'
        ? 'The certificate is stored with your account. Registration references it by this document id.'
        : 'The doctor order is stored with your account. The booking references it by this document id.',
    });
  }
  if (req.user.role !== 'provider') return res.status(403).json({ error: 'forbidden', message: 'Only patients (doctor order) and providers may upload documents.' });
  const p = store.data.providers[req.user.providerId];
  if (!p) return res.status(404).json({ error: 'not_found', message: 'Provider record not found.' });
  const name = String(req.body?.name || '').trim().slice(0, 200);
  if (!name) return bad(res, 400, 'name required (file name).');
  if ((p.documents || []).length >= DOC_MAX_FILES) return res.status(409).json({ error: 'too_many_documents', message: `Maximum ${DOC_MAX_FILES} documents per provider.` });
  const parsed = parseDataUrl(req.body?.data, { allowedMimes: DOC_MIMES, maxBytes: DOC_MAX_BYTES, label: 'Document' });
  if (parsed.error) return bad(res, 400, parsed.error);
  const doc = { id: newId('doc'), kind, name, size: parsed.size, mime: parsed.mime, data: parsed.data, uploadedAt: nowIso() };
  p.documents = p.documents || [];
  p.documents.push(doc);
  // Also mirror certificate/course uploads into the metadata lists the
  // admin verifies (no double-count: points only count VERIFIED entries).
  if (kind === 'certificate' && !(p.certificates || []).some((c) => c.name === name)) {
    p.certificates = p.certificates || [];
    p.certificates.push({ name, verified: false });
  }
  if (kind === 'course' && !(p.courses || []).some((c) => c.name === name)) {
    p.courses = p.courses || [];
    p.courses.push({ name, verified: false });
  }
  refreshCvEvaluation(p);
  store.audit('provider.document_uploaded', req.user.phone, { providerId: p.id, docId: doc.id, kind, name, size: doc.size, cvScore: p.cvEvaluation ? p.cvEvaluation.total : null });
  store.save();
  res.status(201).json({
    document: { id: doc.id, kind: doc.kind, name: doc.name, size: doc.size, mime: doc.mime, uploadedAt: doc.uploadedAt },
    evaluation: p.cvEvaluation,
    note: 'The file is stored with your application for admin review. Points only change when the admin verifies a certificate or course.',
  });
});

router.get('/me/documents', requireAuth, (req, res) => {
  // v2.1.16 (audit A2, step 3) — patients list their own doctor-order
  // documents (metadata only, never file content in the list).
  if (req.user.role === 'patient') {
    const u = store.data.users[req.user.phone] || {};
    return res.json({
      documents: (u.documents || []).map((d) => ({ id: d.id, kind: d.kind, name: d.name, size: d.size, mime: d.mime, uploadedAt: d.uploadedAt, verified: d.verified === true })),
      evaluation: null,
      limits: { maxBytesPerFile: DOC_MAX_BYTES, maxFiles: DOC_MAX_FILES, allowedMimes: DOC_MIMES },
    });
  }
  if (req.user.role !== 'provider') return res.status(403).json({ error: 'forbidden', message: 'Only patients and providers have documents.' });
  const p = store.data.providers[req.user.providerId];
  if (!p) return res.status(404).json({ error: 'not_found', message: 'Provider record not found.' });
  res.json({
    documents: (p.documents || []).map((d) => ({ id: d.id, kind: d.kind, name: d.name, size: d.size, mime: d.mime, uploadedAt: d.uploadedAt, verified: d.verified === true })),
    evaluation: p.cvEvaluation || null,
    limits: { maxBytesPerFile: DOC_MAX_BYTES, maxFiles: DOC_MAX_FILES, allowedMimes: DOC_MIMES },
  });
});

// v2.1.13 (M21): delete a document (owner only, before verification).
// A document whose name matches a VERIFIED certificate/course entry
// cannot be deleted — the verified entry is the proof of the credential.
// Deleting also removes the mirrored UNVERIFIED cert/course entry with
// the same name, refreshes the CV evaluation and recomputes points.
// Replace = delete then re-upload (keeps the 10-file cap working).
router.delete('/me/documents/:id', requireAuth, (req, res) => {
  // v2.1.16 (audit A2, step 3) — a patient may delete their own
  // doctor-order document. (A booking that already references a deleted
  // document fails its completion-time existence check, so deleting an
  // order after booking blocks completion until a new order is uploaded
  // and the booking is re-issued — by design, no silent substitution.)
  if (req.user.role === 'patient') {
    const u = store.data.users[req.user.phone] || {};
    const doc = (u.documents || []).find((d) => d.id === req.params.id);
    if (!doc) return res.status(404).json({ error: 'not_found', message: 'Document not found.' });
    u.documents = (u.documents || []).filter((d) => d.id !== doc.id);
    store.audit('patient.document_deleted', req.user.phone, { docId: doc.id, kind: doc.kind, name: doc.name });
    store.save();
    return res.json({ ok: true, documentId: doc.id, evaluation: null });
  }
  if (req.user.role !== 'provider') return res.status(403).json({ error: 'forbidden', message: 'Only patients and providers have documents.' });
  const p = store.data.providers[req.user.providerId];
  if (!p) return res.status(404).json({ error: 'not_found', message: 'Provider record not found.' });
  const doc = (p.documents || []).find((d) => d.id === req.params.id);
  if (!doc) return res.status(404).json({ error: 'not_found', message: 'Document not found.' });
  const isVerifiedName = (list) => (list || []).some((c) => c.name === doc.name && c.verified === true);
  // v2.1.16 (audit A10, step 6): an admin-verified licence / identity
  // document is the proof behind activation — it cannot be deleted.
  // Ask the admin to unverify it first.
  if (doc.verified === true) {
    return res.status(409).json({ error: 'verified_document', message: 'This document is verified and cannot be deleted. Ask the admin to unverify it first.' });
  }
  if (isVerifiedName(p.certificates) || isVerifiedName(p.courses)) {
    return res.status(409).json({ error: 'verified_document', message: 'This document is verified and cannot be deleted. Ask the admin to unverify it first.' });
  }
  p.documents = (p.documents || []).filter((d) => d.id !== doc.id);
  if (doc.kind === 'certificate') p.certificates = (p.certificates || []).filter((c) => !(c.name === doc.name && !c.verified));
  if (doc.kind === 'course') p.courses = (p.courses || []).filter((c) => !(c.name === doc.name && !c.verified));
  refreshCvEvaluation(p);
  recomputeProviderPoints(p);
  store.audit('provider.document_deleted', req.user.phone, { providerId: p.id, docId: doc.id, kind: doc.kind, name: doc.name });
  store.save();
  res.json({ ok: true, documentId: doc.id, evaluation: p.cvEvaluation });
});

// Admin reads one uploaded document WITH content (admin only).
router.get('/admin/providers/:id/documents/:docId', requireAdmin, (req, res) => {
  const p = store.data.providers[req.params.id];
  if (!p) return res.status(404).json({ error: 'not_found', message: 'Provider not found.' });
  const doc = (p.documents || []).find((d) => d.id === req.params.docId);
  if (!doc) return res.status(404).json({ error: 'not_found', message: 'Document not found.' });
  store.audit('admin.document_read', 'admin', { providerId: p.id, docId: doc.id, kind: doc.kind });
  res.json({ id: doc.id, providerId: p.id, kind: doc.kind, name: doc.name, size: doc.size, mime: doc.mime, uploadedAt: doc.uploadedAt, verified: doc.verified === true, verifiedAt: doc.verifiedAt || null, verifiedBy: doc.verifiedBy || null, verifiedProfession: doc.verifiedProfession || null, data: doc.data });
});

// v2.1.16 (audit A10/B13/B15, step 6) — admin verifies (or
// un-verifies) ONE uploaded provider document, kind 'licence' or 'id'
// only (certificates/courses use the credentials endpoint). The admin
// must have READ the file first (GET .../documents/:docId above) —
// this endpoint records that human review, it does not perform it.
// Verification method is always 'admin-document-review': a human
// admin reading the document. There is NO registry lookup.
//   licence: stamps the provider record (licenseDocumentId,
//     licenseVerifiedBy/At, licenseDocumentVerified, and the
//     profession the document is for — licenseVerifiedProfession,
//     default the provider's current type). Activation requires this
//     stamp; a doctor/physio role change requires it for THAT
//     profession (B13).
//   id: stamps identityVerified (+By/At/DocumentId). Interview points
//     count toward tiers only after this stamp (points.js, B15), so
//     verifying the identity document recomputes points.
// Un-verifying (verified:false) clears the stamp(s) that point at
// this document. A verified document cannot be deleted by the
// provider (see DELETE /me/documents/:id).
router.post('/admin/providers/:id/documents/:docId/verify', requireAdmin, (req, res) => {
  const p = store.data.providers[req.params.id];
  if (!p) return res.status(404).json({ error: 'not_found', message: 'Provider not found.' });
  const doc = (p.documents || []).find((d) => d.id === req.params.docId);
  if (!doc) return res.status(404).json({ error: 'not_found', message: 'Document not found.' });
  if (!['licence', 'id'].includes(doc.kind)) return bad(res, 400, "Only licence and identity (id) documents are verified here; certificates and courses use the credentials endpoint.");
  const verified = req.body?.verified !== false;
  if (verified) {
    let profession = null;
    if (doc.kind === 'licence') {
      profession = String(req.body?.profession || p.providerType || p.role || '').trim();
      if (!['assistant', 'nurse', 'doctor', 'physio'].includes(profession)) return bad(res, 400, 'profession must be assistant, nurse, doctor or physio.');
    }
    doc.verified = true;
    doc.verifiedAt = nowIso();
    doc.verifiedBy = 'admin-document-review';
    if (profession) doc.verifiedProfession = profession;
    if (doc.kind === 'licence') {
      p.licenseDocumentId = doc.id;
      p.licenseVerifiedBy = 'admin-document-review';
      p.licenseVerifiedAt = nowIso();
      p.licenseDocumentVerified = true;
      p.licenseVerifiedProfession = profession;
    } else {
      p.identityDocumentId = doc.id;
      p.identityVerifiedBy = 'admin-document-review';
      p.identityVerifiedAt = nowIso();
      p.identityVerified = true;
    }
    store.audit('admin.document_verified', 'admin', { providerId: p.id, docId: doc.id, kind: doc.kind, profession: profession || null, method: 'admin-document-review' });
  } else {
    doc.verified = false;
    delete doc.verifiedAt;
    delete doc.verifiedBy;
    delete doc.verifiedProfession;
    if (doc.kind === 'licence' && p.licenseDocumentId === doc.id) {
      p.licenseDocumentId = null;
      p.licenseVerifiedBy = null;
      p.licenseVerifiedAt = null;
      p.licenseDocumentVerified = false;
      p.licenseVerifiedProfession = null;
    }
    if (doc.kind === 'id' && p.identityDocumentId === doc.id) {
      p.identityDocumentId = null;
      p.identityVerifiedBy = null;
      p.identityVerifiedAt = null;
      p.identityVerified = false;
    }
    store.audit('admin.document_unverified', 'admin', { providerId: p.id, docId: doc.id, kind: doc.kind });
  }
  // Identity verification may release held interview points (B15).
  recomputeProviderPoints(p);
  refreshCvEvaluation(p);
  store.save();
  res.json(store.publicProvider(p, { admin: true, points: p.points }));
});

// ---------------------------------------------------------------- v2.1.2 — admin review queue (applications)
// Each application shows the algorithmic score breakdown, interview
// score, points, and uploaded documents. The ADMIN (Mohamed) approves
// or rejects — the final decision is his; the recommendation is advisory.
function applicationView(p) {
  const pts = p.points || computePoints(p, Object.values(store.data.bookings));
  return {
    providerId: p.id, name: p.name, phone: p.phone, role: p.role, providerType: p.providerType || p.role,
    tier: p.tier, status: p.status, submittedAt: p.createdAt,
    rejectionReason: p.rejectionReason || null, rejectedAt: p.rejectedAt || null,
    interviewStatus: p.interviewStatus, interviewScore: p.interviewScore,
    // v2.1.16 (audit A10/B13/B15, step 6): what the admin actually
    // checked — unproctored interview, licence / identity document
    // verification, pending doctor/physio role change.
    interviewProctored: p.interviewProctored === true,
    interviewHeld: !!(pts && pts.interviewHeld),
    identityVerified: p.identityVerified === true,
    licenseDocumentVerified: p.licenseDocumentVerified === true,
    licenseVerifiedBy: p.licenseVerifiedBy || null,
    licenseVerifiedAt: p.licenseVerifiedAt || null,
    licenseVerifiedProfession: p.licenseVerifiedProfession || null,
    specialty: p.specialty || (p.cv && p.cv.specialty) || null,
    pendingRoleChange: p.pendingRoleChange || null,
    points: pts,
    cvEvaluation: p.cvEvaluation || evaluateProviderDocuments(p),
    documents: (p.documents || []).map((d) => ({ id: d.id, kind: d.kind, name: d.name, size: d.size, mime: d.mime, uploadedAt: d.uploadedAt, verified: d.verified === true })),
    certificates: p.certificates || [], courses: p.courses || [],
    languageBadges: p.languageBadges || {}, claimedLanguages: p.claimedLanguages || [],
  };
}

router.get('/admin/applications', requireAdmin, (req, res) => {
  const status = String(req.query.status || 'pending');
  let list = Object.values(store.data.providers);
  if (status !== 'all') list = list.filter((p) => p.status === status);
  list.sort((a, b) => new Date(a.createdAt) - new Date(b.createdAt));
  res.json({ applications: list.map(applicationView), count: list.length, status });
});

router.post('/admin/applications/:id/approve', requireAdmin, (req, res) => {
  const p = store.data.providers[req.params.id];
  if (!p) return res.status(404).json({ error: 'not_found', message: 'Provider not found.' });
  if (p.status === 'verified') return bad(res, 409, 'This application is already approved (provider verified).');
  // v2.1.13 (H14): approval requires a PASSED interview (a logged manual
  // pass sets interviewStatus='passed' too) AND a licence on file — a
  // provider must never be activated on documents alone.
  if (p.interviewStatus !== 'passed') return res.status(409).json({ error: 'interview_required', message: 'Cannot approve: the provider has not passed the acceptance interview yet (interviewStatus must be passed).' });
  if (!p.licenseHash && !p.licenseLast4) return res.status(409).json({ error: 'license_required', message: 'Cannot approve: no licence on file for this provider.' });
  // v2.1.16 (audit A10, step 6): activation requires the licence
  // DOCUMENT uploaded and admin-verified, AND the identity document
  // uploaded and admin-verified — for EVERY active provider. The
  // licence number on file alone is never enough.
  if (!licenceDocumentVerified(p)) return res.status(409).json({ error: 'license_document_required', message: 'Cannot approve: no admin-verified licence document on file. The provider must upload a licence document (kind licence) and the admin must verify it first.' });
  if (!identityDocumentVerified(p)) return res.status(409).json({ error: 'identity_document_required', message: 'Cannot approve: no admin-verified identity document on file. The provider must upload an identity document (kind id) and the admin must verify it first.' });
  const reason = String(req.body?.reason || '').slice(0, 500) || null;
  p.status = 'verified';
  p.roleVerified = true;
  recomputeProviderPoints(p);
  refreshCvEvaluation(p);
  store.audit('admin.application_approved', 'admin', { providerId: p.id, reason, cvScore: p.cvEvaluation ? p.cvEvaluation.total : null, recommendation: p.cvEvaluation ? p.cvEvaluation.recommendation : null });
  store.save();
  res.json(applicationView(p));
});

router.post('/admin/applications/:id/reject', requireAdmin, (req, res) => {
  const p = store.data.providers[req.params.id];
  if (!p) return res.status(404).json({ error: 'not_found', message: 'Provider not found.' });
  if (p.status === 'verified') return bad(res, 409, 'A verified provider cannot be rejected here — use suspend instead.');
  const reason = String(req.body?.reason || '').slice(0, 500) || null;
  p.status = 'rejected';
  p.rejectionReason = reason;
  p.rejectedAt = nowIso();
  store.audit('admin.application_rejected', 'admin', { providerId: p.id, reason, cvScore: p.cvEvaluation ? p.cvEvaluation.total : null });
  store.save();
  res.json(applicationView(p));
});

// v2.1.13 (H16): admin reopens a REJECTED application back to pending
// (the provider can then re-register with updated documents).
router.post('/admin/applications/:id/reopen', requireAdmin, (req, res) => {
  const p = store.data.providers[req.params.id];
  if (!p) return res.status(404).json({ error: 'not_found', message: 'Provider not found.' });
  if (p.status !== 'rejected') return bad(res, 409, `Only a rejected application can be reopened (status is ${p.status}).`);
  p.status = 'pending';
  p.rejectionReason = null;
  p.rejectedAt = null;
  store.audit('admin.application_reopened', 'admin', { providerId: p.id });
  store.save();
  res.json(applicationView(p));
});

// ---------------------------------------------------------------- v2.1.2 — receipt-photo payment confirmation
// For online payment (InstaPay / card) the patient uploads a receipt
// photo at booking (or right after, while the booking is still held).
// The booking stays pending until an admin reviews the receipt:
// acceptance is blocked while receipt.status is 'pending' (see the
// accept gate) and the radar hides it. Cash is unchanged (receipt at
// the visit). Never collect card data — receipt image only.
router.post('/bookings/:id/receipt', requireAuth, requireRole('patient'), (req, res) => {
  const b = loadBooking(req, res);
  if (!b) return;
  if (b.patientPhone !== req.user.phone) return res.status(403).json({ error: 'forbidden', message: 'Not your booking.' });
  if (b.paymentMethod === 'cash_receipt') return bad(res, 400, 'Cash payments use a receipt at the visit — no receipt photo is needed for this booking.');
  if (b.status !== 'held') return bad(res, 409, `Receipt photos can only be uploaded while the booking is held (status is ${b.status}).`);
  if (b.receipt && b.receipt.status === 'pending') return res.status(409).json({ error: 'receipt_pending_review', message: 'A receipt photo is already under admin review for this booking.' });
  if (b.receipt && b.receipt.status === 'approved') return res.status(409).json({ error: 'receipt_already_approved', message: 'The receipt for this booking is already approved.' });
  const parsed = receiptFromBody({ receiptImage: req.body?.receiptImage || req.body?.data }, b.paymentMethod);
  if (parsed.error) return bad(res, 400, parsed.error);
  if (!parsed.receipt) return bad(res, 400, 'receiptImage (base64 data URL, JPEG/PNG, max 3 MB) is required.');
  attachReceipt(b, parsed);
  store.audit('booking.receipt_uploaded', req.user.phone, { bookingId: b.id });
  store.save();
  res.status(201).json({ ok: true, bookingId: b.id, receipt: b.receipt, note: 'Receipt uploaded — the booking stays pending until the admin reviews it.' });
});

router.get('/admin/bookings/:id/receipt', requireAdmin, (req, res) => {
  const b = store.data.bookings[req.params.id];
  if (!b) return res.status(404).json({ error: 'not_found', message: 'Booking not found.' });
  const img = store.data.receiptImages[b.id] || null;
  res.json({ bookingId: b.id, receipt: b.receipt || null, image: img ? img.data : null, mime: img ? img.mime : null, size: img ? img.size : null });
});

router.post('/admin/bookings/:id/receipt/approve', requireAdmin, (req, res) => {
  const b = store.data.bookings[req.params.id];
  if (!b) return res.status(404).json({ error: 'not_found', message: 'Booking not found.' });
  if (!b.receipt) return bad(res, 409, 'This booking has no receipt photo.');
  if (b.receipt.status === 'approved') return bad(res, 409, 'Receipt already approved.');
  b.receipt.status = 'approved';
  b.receipt.reviewedAt = nowIso();
  b.receipt.note = String(req.body?.note || '').slice(0, 500) || null;
  b.receiptStatus = 'approved'; // v2.1.6 (C6)
  // v2.1.3 — a package booking held for receipt review starts once the
  // receipt is approved (the month's ledger record then becomes active).
  if (b.kind === 'package' && b.status === 'held') b.status = 'accepted';
  store.audit('admin.receipt_approved', 'admin', { bookingId: b.id });
  store.save();
  res.json({ ok: true, bookingId: b.id, receipt: b.receipt });
});

router.post('/admin/bookings/:id/receipt/reject', requireAdmin, (req, res) => {
  const b = store.data.bookings[req.params.id];
  if (!b) return res.status(404).json({ error: 'not_found', message: 'Booking not found.' });
  if (!b.receipt) return bad(res, 409, 'This booking has no receipt photo.');
  if (b.receipt.status === 'approved') return bad(res, 409, 'An approved receipt cannot be rejected — resolve it with the patient instead.');
  const note = String(req.body?.note || '').slice(0, 500);
  if (!note) return bad(res, 400, 'A rejection needs a short note for the patient (what is wrong with the receipt).');
  b.receipt.status = 'rejected';
  b.receipt.reviewedAt = nowIso();
  b.receipt.note = note;
  b.receiptStatus = 'rejected'; // v2.1.6 (C6)
  store.audit('admin.receipt_rejected', 'admin', { bookingId: b.id, note });
  store.save();
  res.json({ ok: true, bookingId: b.id, receipt: b.receipt, note: 'The patient can upload a new receipt photo while the booking is still held.' });
});

// ---------------------------------------------------------------- client reports (v2.1.7)
// Crash / unclean-exit / JS-error reports sent by the app itself (see
// web/app.js initSessionTracking). PUBLIC — the app may be logged out
// when it dies — and rate-limited to 10/hour per IP. Only allowlisted
// fields are stored, capped at 200 entries; tokens, PINs and passwords
// are never accepted or stored. Admin reads them via
// GET /api/admin/client-reports.
const CLIENT_REPORT_MAX = 200;
const CLIENT_REPORT_PER_HOUR = 10;
router.post('/client-report', (req, res) => {
  const ip = req.ip || 'unknown';
  const now = Date.now();
  const hourAgo = now - 60 * 60 * 1000;
  const limits = store.data.clientReportLimits || (store.data.clientReportLimits = {});
  const rec = limits[ip] || { requests: [] };
  rec.requests = (rec.requests || []).filter((t) => t > hourAgo);
  if (rec.requests.length >= CLIENT_REPORT_PER_HOUR) {
    return res.status(429).json({ error: 'rate_limited', message: 'Too many client reports from this IP.' });
  }
  rec.requests.push(now);
  limits[ip] = rec;
  const b = req.body || {};
  const kind = b.kind;
  if (kind !== 'unclean_exit' && kind !== 'js_error') return bad(res, 400, 'kind must be unclean_exit or js_error.');
  if (kind === 'js_error' && (typeof b.message !== 'string' || !b.message.trim())) return bad(res, 400, 'message is required for js_error reports.');
  const str = (v, max) => (typeof v === 'string' ? v.slice(0, max) : null);
  const entry = {
    id: newId('crep'), kind,
    lastScreen: str(b.lastScreen, 200),
    lastHeartbeat: typeof b.lastHeartbeat === 'number' ? b.lastHeartbeat : null,
    // v2.1.8 — the last native step the client marked before it died
    // (e.g. "push:register"): set around native calls that a JS
    // try/catch cannot catch, so the next report pinpoints the kill.
    lastStep: str(b.lastStep, 100),
    message: str(b.message, 2000),
    stack: str(b.stack, 2000),
    screen: str(b.screen, 200),
    userAgent: str(b.userAgent, 300),
    appVersion: str(b.appVersion, 40),
    // A phone is attached ONLY when the app is logged in; it is a
    // diagnostic hint only, never trusted for identity (the endpoint is
    // public). Any other field in the body (token, pin, password, ...)
    // is dropped, never stored.
    phone: (typeof b.phone === 'string' && /^01[0-9]{9}$/.test(b.phone)) ? b.phone : null,
    createdAt: nowIso(),
  };
  const list = store.data.clientReports || (store.data.clientReports = []);
  list.push(entry);
  while (list.length > CLIENT_REPORT_MAX) list.shift();
  store.save();
  res.json({ ok: true, id: entry.id });
});
router.get('/admin/client-reports', requireAdmin, (req, res) => {
  const limit = Math.min(200, Number(req.query.limit) || 100);
  res.json((store.data.clientReports || []).slice(-limit).reverse());
});

// ---------------------------------------------------------------- monitor (v2.1.1)
// READ-ONLY oversight summary for Muse (owner-approved 26 Nov 2026).
// Auth ONLY by header X-Monitor-Token exact match (timingSafeEqual when
// lengths match). Env unset -> 404 so the endpoint looks disabled.
// Wrong/missing token -> 401 generic. NO PII: no phones, names,
// addresses. Each access is audit-logged WITHOUT the token value.
router.get('/monitor/summary', (req, res) => {
  const configured = config.museMonitorToken;
  if (!configured) return res.status(404).json({ error: 'not_found', message: 'Route not found.' });
  const presented = req.headers['x-monitor-token'];
  let ok = false;
  if (typeof presented === 'string' && presented.length === configured.length) {
    try { ok = crypto.timingSafeEqual(Buffer.from(presented), Buffer.from(configured)); } catch { ok = false; }
  }
  if (!ok) return res.status(401).json({ error: 'unauthorized', message: 'Invalid or missing monitor token.' });
  const today = new Date().toISOString().slice(0, 10);
  const bookings = Object.values(store.data.bookings);
  const todayBookings = bookings.filter((b) => (b.createdAt || '').slice(0, 10) === today);
  const byStatus = {};
  for (const b of todayBookings) byStatus[b.status] = (byStatus[b.status] || 0) + 1;
  const openComplaints = store.data.safetyReports.filter((r) => r.type === 'complaint' && r.status === 'open');
  const openSos = store.data.sos.filter((x) => x.status === 'open');
  const overdueVisits = bookings.filter((b) => b.overdue && ['accepted', 'provider_confirmed'].includes(b.status));
  const circumventionReports = (store.data.circumventionReports || []).filter((r) => r.status === 'open');
  // Settlement snapshot (ledger only — no money movement here).
  let appOwes = 0, provOwes = 0, pending = 0, hold = 0;
  for (const b of bookings) {
    if (!['released', 'auto_released'].includes(b.status)) continue;
    const holdOpen = b.complaintStatus === 'open' || b.circumventionHold;
    const windowOpen = b.complaintDeadline && Date.now() < new Date(b.complaintDeadline).getTime() && b.complaintStatus !== 'rejected';
    if (holdOpen || windowOpen) hold += isCashBooking(b) ? Math.abs(cashNetEgp(b)) : (b.providerShareEgp || 0);
    else if (isCashBooking(b)) { const net = cashNetEgp(b); if (net >= 0) provOwes += net; else appOwes += -net; }
    else appOwes += b.providerShareEgp || 0;
  }
  for (const b of bookings) {
    if (['provider_confirmed', 'patient_confirmed', 'reviewed'].includes(b.status)) {
      if (b.kind === 'package') {
        // v2.1.3 — pending is only the UNRELEASED remainder (days already
        // released weekly are not pending anymore).
        const releasedProv = (b.packageDayReleases || []).reduce((s, x) => s + (x.providerShareEgp || 0), 0);
        pending += Math.max(0, (b.estimatedProviderShareEgp || 0) - releasedProv);
      } else pending += b.estimatedProviderShareEgp ?? b.providerShareEgp ?? 0;
    }
  }
  // v2.1.1 — repeat-booking rate (owner's launch metric, 26 Nov 2026):
  // share of patients with 2+ COMPLETED bookings, overall and last 30 days.
  // "Completed" = the visit happened (provider_confirmed or later) — a
  // cancelled/refunded/held booking never counts. Grouped by patient phone;
  // only counts + rates leave the server, never any phone or name.
  const COMPLETED = ['provider_confirmed', 'patient_confirmed', 'reviewed', 'released', 'auto_released'];
  const completedAt = (b) => b.releasedAt || b.patientConfirmedAt || b.providerConfirmedAt || b.createdAt || null;
  const repeatRate = (list) => {
    const perPatient = {};
    for (const b of list) {
      if (!COMPLETED.includes(b.status) || !b.patientPhone) continue;
      perPatient[b.patientPhone] = (perPatient[b.patientPhone] || 0) + 1;
    }
    const patients = Object.keys(perPatient).length;
    const repeat = Object.values(perPatient).filter((n) => n >= 2).length;
    return { patientsWithCompleted: patients, repeatPatients: repeat, rate: patients ? Math.round((repeat / patients) * 1000) / 1000 : 0 };
  };
  const thirtyDaysAgo = Date.now() - 30 * 24 * 60 * 60 * 1000;
  const recentCompleted = bookings.filter((b) => {
    const t = completedAt(b);
    return t && new Date(t).getTime() >= thirtyDaysAgo;
  });
  const repeatBookingRate = { overall: repeatRate(bookings), last30Days: repeatRate(recentCompleted) };
  // v2.1.2 — pending applications (no PII: provider id + scores only,
  // so the admin partner can read them and send Mohamed a
  // recommendation in chat) + receipts awaiting review.
  const pendingApplications = Object.values(store.data.providers)
    .filter((p) => p.status === 'pending')
    .map((p) => ({
      providerId: p.id, status: p.status,
      interviewStatus: p.interviewStatus,
      interviewScore: p.interviewScore ? p.interviewScore.total : null,
      pointsTotal: (p.points && p.points.total) || 0, tier: p.tier || 'Starter',
      cvScore: (p.cvEvaluation || evaluateProviderDocuments(p)).total,
      cvRecommendation: (p.cvEvaluation || evaluateProviderDocuments(p)).recommendation,
      documentsCount: (p.documents || []).length,
    }));
  const pendingReceipts = bookings
    .filter((b) => b.receipt && b.receipt.status === 'pending')
    .map((b) => ({ id: b.id }));
  // v2.1.3 — pending package requests + active packages (no PII: request
  // id + package type + status only, so the admin partner can read them
  // and send Mohamed a recommendation in chat).
  const pendingPackageRequests = (store.data.packageRequests || [])
    .filter((r) => r.status === 'submitted')
    .map((r) => ({ id: r.id, packageType: r.packageType, level: r.level || null, status: r.status }));
  const activePackages = bookings
    .filter((b) => b.kind === 'package' && ['accepted', 'provider_confirmed', 'patient_confirmed'].includes(b.status))
    .map((b) => ({ id: b.id, level: b.level || null, daysCompleted: b.daysCompleted || 0, extraDaysCompleted: b.extraDaysCompleted || 0 }));
  store.audit('monitor.access', 'monitor', { ip: req.ip });
  store.save();
  res.json({
    date: today,
    bookingsToday: { total: todayBookings.length, byStatus },
    openComplaints: { count: openComplaints.length, items: openComplaints.map((r) => ({ id: r.id, status: r.status })) },
    openSos: { count: openSos.length, items: openSos.map((x) => ({ id: x.id, bookingId: x.bookingId })) },
    overdueVisits: { count: overdueVisits.length, items: overdueVisits.map((b) => ({ id: b.id })) },
    circumventionReports: { count: circumventionReports.length, items: circumventionReports.map((r) => ({ id: r.id, bookingId: r.bookingId })) },
    settlement: { appOwesProviderEgp: appOwes, providerOwesAppEgp: provOwes, pendingEgp: pending, complaintHoldEgp: hold },
    repeatBookingRate,
    pendingApplications: { count: pendingApplications.length, items: pendingApplications },
    pendingReceipts: { count: pendingReceipts.length, items: pendingReceipts },
    pendingPackageRequests: { count: pendingPackageRequests.length, items: pendingPackageRequests },
    activePackages: { count: activePackages.length, items: activePackages },
    medicalFileInterestCount: (store.data.medicalFileInterest || {}).count || 0,
  });
});

// ---------------------------------------------------------------- OTP
router.post('/otp/request', async (req, res) => {
  const phone = normalizePhone(req.body?.phone);
  const channel = req.body?.channel === 'sms' ? 'sms' : 'whatsapp'; // WhatsApp first
  if (!phone) return bad(res, 400, 'Valid Egyptian phone number required (01xxxxxxxxx).');
  const rec = store.data.otps[phone] || { requests: [] };
  const hourAgo = Date.now() - 60 * 60 * 1000;
  rec.requests = (rec.requests || []).filter((t) => t > hourAgo);
  if (rec.requests.length >= config.otpMaxRequestsPerHour) {
    return res.status(429).json({ error: 'rate_limited', message: 'Too many OTP requests for this number. Try again later.' });
  }
  const code = makeCode();
  // v2.1.1 (audit #15 / M18): bcrypt-hashed code, NEVER logged; a
  // re-request does NOT reset the attempt counter.
  rec.codeHashBcrypt = hashOtpCode(code);
  delete rec.codeHash;
  rec.expiresAt = new Date(Date.now() + config.otpTtlMinutes * 60 * 1000).toISOString();
  rec.attempts = rec.attempts || 0;
  rec.channel = channel;
  rec.requests.push(Date.now());
  store.data.otps[phone] = rec;
  // This handler is async: a synchronous throw here would reject the
  // promise, which Express 4 does not catch, and crash the whole process.
  // Persist defensively and fail closed with a 500 instead.
  try {
    store.save();
  } catch (e) {
    console.error('[error] otp/request save failed:', e && e.message);
    return res.status(500).json({ error: 'internal', message: 'Could not store OTP request.' });
  }
  try {
    const provider = pickProvider(channel);
    await provider.send({ phone, channel, code });
  } catch (e) {
    store.audit('auth.otp_request_failed', phone, { channel });
    // A real provider failure must never look like a success.
    return res.status(502).json({ error: 'otp_provider_error', message: e.message });
  }
  // The code is NEVER returned in the response.
  res.json({ ok: true, channel, expires_in_seconds: config.otpTtlMinutes * 60, message: 'OTP sent.' });
});

router.post('/otp/verify', (req, res) => {
  const phone = normalizePhone(req.body?.phone);
  const code = String(req.body?.code || '').trim();
  if (!phone || !/^\d{6}$/.test(code)) return bad(res, 400, 'Phone and 6-digit code required.');
  const rec = store.data.otps[phone];
  // v2.1.1 (audit #8): the demo-code bypass works ONLY when mockOtp is
  // true (dev/test). In production it never applies.
  const isDemo = config.mockOtp && (phone === '01000000001' || phone === '01000000002') && code === DEMO_OTP;
  if (!isDemo) {
    if (!rec) { store.audit('auth.otp_verify_failed', phone, { reason: 'no_otp' }); return res.status(401).json({ error: 'unauthorized', message: 'No OTP requested for this number.' }); }
    if (new Date(rec.expiresAt).getTime() < Date.now()) {
      delete store.data.otps[phone]; store.save();
      store.audit('auth.otp_verify_failed', phone, { reason: 'expired' });
      return res.status(401).json({ error: 'unauthorized', message: 'OTP expired. Request a new one.' });
    }
    if ((rec.attempts || 0) >= config.otpMaxAttempts) {
      delete store.data.otps[phone]; store.save();
      store.audit('auth.otp_verify_failed', phone, { reason: 'too_many_attempts' });
      return res.status(401).json({ error: 'unauthorized', message: 'Too many wrong attempts. Request a new OTP.' });
    }
    if (!verifyOtpCode(code, rec)) {
      rec.attempts = (rec.attempts || 0) + 1;
      store.save();
      store.audit('auth.otp_verify_failed', phone, { reason: 'wrong_code' });
      return res.status(401).json({ error: 'unauthorized', message: 'Wrong OTP code.' });
    }
  }
  delete store.data.otps[phone];
  if (!store.data.users[phone]) store.data.users[phone] = { phone, createdAt: nowIso() };
  const provider = store.getProviderByPhone(phone);
  const role = provider ? 'provider' : 'patient';
  const tokens = issueTokens({ phone, role, providerId: provider ? provider.id : null });
  store.audit('auth.otp_verified', phone, { role });
  store.save();
  // `token` is the field the web frontend reads (alias of accessToken).
  res.json({ ...tokens, token: tokens.accessToken, role, providerId: provider ? provider.id : null, phone });
});

// ---------------------------------------------------------------- phone-only login (fallback)
// OWNER DECISION 24 Nov 2026: Meta refused the WhatsApp OTP template 7
// times (template creation not permitted for this account) and the
// display-name edit is disabled, so OTP login cannot work yet. The owner
// explicitly authorized login by phone number alone — the v1.3 behaviour —
// until OTP is unblocked. SECURITY CAVEAT: phone-only login means anyone
// who knows a phone number can log in as that number's account. The OTP
// endpoints and the Meta WhatsApp provider in src/otp.js are KEPT intact
// so OTP can be re-enabled later without rebuilding the auth flow.
//   POST /api/auth/login-phone { phone, role? }
//   role=provider: only a phone already registered as a provider works
//     (unknown provider phone -> 403). role absent/patient: the phone is
//     a patient; a user record is created on first use (patients only).
//   Rate limit: same per-phone cap as OTP requests (5/hour) + an IP
//     limiter in app.js. Every login is audit-logged.
//   v2.1.8 — password gate: { phone, password?, role? }. Accounts with
//     a passwordHash REQUIRE the matching password (wrong password ->
//     generic 401, never revealing which field is wrong; 5 failures in
//     15 minutes -> 429 lockout). Accounts without one (legacy, or a
//     brand-new phone) log in phone-only ONCE and the client forces
//     set-password immediately (response: requiresPassword: true); a
//     temp password from an admin reset forces it too
//     (requiresPasswordChange: true).

// ---------------------------------------------------------------- v2.1.8
// Password-gated login (owner decision 26 Nov 2026): phone-only login
// was the security review's C1 — anyone who knew a number could take
// over the account. Login is now phone + a password the user chooses
// themselves; the server stores ONLY a bcrypt hash (cost 10), never
// plaintext, never in logs or audit entries. Full OTP stays deferred
// until full launch, so the legacy phone-only path is kept ONLY as a
// one-time migration step: an account without a passwordHash logs in
// once and the client immediately forces set-password, after which
// password login is mandatory.
// Migration shape: user records carry passwordHash (string | undefined),
// passwordSetAt (ISO | undefined), mustChangePassword (bool).
const PASSWORD_MIN_LENGTH = 6;
const PASSWORD_MAX_LENGTH = 128;
const PASSWORD_LOCKOUT_MAX = 5; // failed attempts in the window -> 429
const PASSWORD_LOCKOUT_WINDOW_MS = 15 * 60 * 1000;
function validPassword(pw) {
  return typeof pw === 'string' && pw.length >= PASSWORD_MIN_LENGTH && pw.length <= PASSWORD_MAX_LENGTH;
}
function hashPassword(pw) { return bcrypt.hashSync(pw, 10); }
function passwordMatches(pw, hash) {
  if (typeof pw !== 'string' || typeof hash !== 'string' || !hash) return false;
  try { return bcrypt.compareSync(pw, hash); } catch (e) { return false; }
}
function recentLoginFailures(phone) {
  const bucket = (store.data.loginFailures || {})[phone];
  if (!bucket || !Array.isArray(bucket.failures)) return [];
  const since = Date.now() - PASSWORD_LOCKOUT_WINDOW_MS;
  return bucket.failures.filter((t) => typeof t === 'number' && t > since);
}
function recordLoginFailure(phone) {
  const failures = store.data.loginFailures || (store.data.loginFailures = {});
  const bucket = failures[phone] || (failures[phone] = { failures: [] });
  bucket.failures = recentLoginFailures(phone);
  bucket.failures.push(Date.now());
  store.save();
}
function clearLoginFailures(phone) {
  if (store.data.loginFailures && store.data.loginFailures[phone]) {
    delete store.data.loginFailures[phone];
    store.save();
  }
}
// Revoke every live refresh token for a phone (used after an admin
// password reset so a stolen session cannot outlive the reset).
function revokeUserRefreshTokens(phone) {
  let revoked = 0;
  for (const rec of Object.values(store.data.refreshTokens || {})) {
    if (rec && rec.phone === phone && !rec.revoked) { rec.revoked = true; revoked++; }
  }
  if (revoked) store.save();
  return revoked;
}
// Temporary password for admin resets: 8 chars from an unambiguous
// alphabet (no 0/O/1/l/I) — the admin reads it to the user once; the
// user must choose their own password on next login.
function generateTempPassword() {
  const chars = 'abcdefghjkmnpqrstuvwxyz23456789';
  let out = '';
  for (const b of crypto.randomBytes(8)) out += chars[b % chars.length];
  return out;
}
// The authMethod + refresh TTL of the phone's most recent live refresh
// token — used when a route issues fresh tokens for an already
// authenticated phone (provider registration). Phone-only sessions keep
// the 24h refresh; password sessions keep 30 days (v2.1.10); OTP
// sessions keep the configured TTL.
function authMethodForPhone(phone) {
  let latest = null;
  for (const rec of Object.values(store.data.refreshTokens || {})) {
    if (rec && rec.phone === phone && !rec.revoked && (!latest || (rec.createdAt || 0) > (latest.createdAt || 0))) latest = rec;
  }
  if (!latest) return { refreshTtlDays: 1, authMethod: 'phone-only' };
  if (latest.authMethod === 'phone-only') return { refreshTtlDays: 1, authMethod: 'phone-only' };
  if (latest.authMethod === 'password') return { refreshTtlDays: 30, authMethod: 'password' };
  return { refreshTtlDays: config.refreshTtlDays, authMethod: latest.authMethod || null };
}
// Per-phone attempt cap shared by login-phone and register (5/hour,
// same bucket as OTP requests). Returns true when the cap is hit.
// Register uses its OWN bucket (phoneRegisterLogins): a registration
// must not consume the login attempts of the same phone (or a fresh
// registration would eat the lockout test's 5 login attempts).
function phoneRateLimitExceeded(phone, bucketKey) {
  const key = bucketKey || 'phoneLogins';
  const logins = store.data[key] || (store.data[key] = {});
  const rec = logins[phone] || { requests: [] };
  const hourAgo = Date.now() - 60 * 60 * 1000;
  rec.requests = (rec.requests || []).filter((t) => t > hourAgo);
  if (rec.requests.length >= config.otpMaxRequestsPerHour) return true;
  rec.requests.push(Date.now());
  logins[phone] = rec;
  return false;
}
// New-device bookkeeping shared by login-phone and register (v2.1.6 C1
// interim): records the device on the user record and returns whether
// it is unseen. Audit + the new-device warning are the caller's job.
function recordDevice(userRec, req) {
  userRec.devices = userRec.devices || [];
  const rawDeviceId = typeof req.body?.deviceId === 'string' ? req.body.deviceId.trim().slice(0, 128) : '';
  const deviceId = rawDeviceId || `ua:${sha256(req.headers['user-agent'] || 'unknown').slice(0, 12)}`;
  const known = userRec.devices.find((d) => d.id === deviceId);
  const isNewDevice = !known;
  if (known) known.lastSeenAt = nowIso();
  else userRec.devices.push({ id: deviceId, firstSeenAt: nowIso(), lastSeenAt: nowIso(), userAgent: String(req.headers['user-agent'] || '').slice(0, 200) });
  return { isNewDevice, deviceId };
}
// Best-effort in-app + push warning when a login comes from a device
// that is not the account's first — if it was not the owner, they can
// contact the admin. A failed notification never blocks login.
function warnNewDevice(phone, userRec, isNewDevice) {
  if (!isNewDevice || userRec.devices.length <= 1) return;
  notify.notifyUser(phone, {
    type: 'security', titleAr: 'دخول من جهاز جديد', titleEn: 'Login from a new device',
    bodyAr: 'تم الدخول إلى حسابك من جهاز لم نره من قبل. إذا لم يكن هذا أنت، تواصل مع إدارة التطبيق فورًا.',
    bodyEn: 'Your account was signed in from a device we have not seen before. If this was not you, contact the app admin right away.',
    data: { type: 'new_device' }, critical: false,
  }).catch(() => {});
}
router.post('/auth/login-phone', (req, res) => {
  const phone = normalizePhone(req.body?.phone);
  if (!phone) return bad(res, 400, 'Valid Egyptian phone number required (01xxxxxxxxx).');
  // v2.1.0 — phone-only login is ONLY a fallback while no real OTP
  // provider is configured. Once ANY OTP provider is switched on (SMS
  // or WhatsApp — owner decision 26 Nov 2026: code-ready now,
  // activation later), phone-only login is disabled in production —
  // anyone who knows a number could otherwise enter as that account.
  // Dev/test are unaffected (mock OTP there).
  if (config.isProd && config.anyOtpConfigured()) {
    return res.status(410).json({ error: 'phone_login_disabled', message: 'Phone-only login is disabled now that OTP login is active. Request a login code instead.' });
  }
  const provider = store.getProviderByPhone(phone);
  if (req.body?.role === 'provider' && !provider) {
    return res.status(403).json({ error: 'forbidden', message: 'This phone is not registered as a provider. Register as a provider first.' });
  }
  // v2.1.8 — honour the requested role. A phone can be BOTH a patient
  // and a provider (a nurse booking care for a family member), so the
  // token role must be the role the user asked to log in as. The 403
  // above already rejects role=provider for a phone with no provider
  // record. (Previously the provider record forced a provider token
  // even for role=patient, so dual-role users could never use the
  // patient side — favourites, booking and complaint all 403'd.
  // Found by the v2.1.8 Playwright viewport test.)
  const role = req.body?.role === 'provider' ? 'provider' : 'patient';
  // v2.1.8 — lockout FIRST: a password account with 5 failed attempts
  // in 15 minutes is locked out (429 + audit) before the hourly cap is
  // consulted, so the lockout is observable and audited on its own
  // (both caps are 5, so the hourly cap would otherwise mask it).
  const existingUser = store.data.users[phone];
  if (existingUser && typeof existingUser.passwordHash === 'string' && existingUser.passwordHash && recentLoginFailures(phone).length >= PASSWORD_LOCKOUT_MAX) {
    store.audit('auth.login_locked_out', phone, { role });
    return res.status(429).json({ error: 'rate_limited', message: 'Too many failed login attempts for this number. Try again in 15 minutes.' });
  }
  if (phoneRateLimitExceeded(phone)) {
    return res.status(429).json({ error: 'rate_limited', message: 'Too many login attempts for this number. Try again later.' });
  }
  if (!store.data.users[phone]) store.data.users[phone] = { phone, createdAt: nowIso() };
  const userRec = store.data.users[phone];
  // v2.1.8 — password gate (see the helpers above). A password account
  // requires its password; a legacy account logs in phone-only ONCE
  // and the client forces set-password (requiresPassword: true).
  const hasPassword = typeof userRec.passwordHash === 'string' && !!userRec.passwordHash;
  let authMethod = 'phone-only';
  let requiresPassword = false;
  let requiresPasswordChange = false;
  if (hasPassword) {
    if (!passwordMatches(req.body?.password, userRec.passwordHash)) {
      // Generic 401 — never reveal whether the phone or the password
      // was wrong. No password value is logged or audited.
      recordLoginFailure(phone);
      store.audit('auth.login_wrong_password', phone, { role });
      return res.status(401).json({ error: 'unauthorized', message: 'رقم الهاتف أو كلمة المرور غير صحيحة' });
    }
    clearLoginFailures(phone);
    authMethod = 'password';
    if (userRec.mustChangePassword) requiresPasswordChange = true;
  } else {
    requiresPassword = true;
  }
  // v2.1.13 (M23): a login refreshes an expired TEMPORARY suspension —
  // if suspendedUntil has passed, the suspension is cleared (audited)
  // and the provider is unblocked. A permanent ban never expires.
  if (provider) refreshSuspension(provider);
  // v2.1.10: password logins get a 30-day refresh (the password
  // verifies the caller, so the v2.1.6 C1 interim no longer applies);
  // legacy phone-only logins keep the SHORT 24h refresh until OTP
  // lands — a stolen session from a known phone number dies in a day.
  const tokens = issueTokens({ phone, role, providerId: provider ? provider.id : null }, undefined, { refreshTtlDays: authMethod === 'password' ? 30 : 1, authMethod });
  // v2.1.6 (C1 interim): REAL new-device detection. The app sends a
  // persistent deviceId (web: localStorage; see web/app.js); when it is
  // absent the fingerprint falls back to a hash of the User-Agent.
  // A login from an unseen device alerts the user in-app and is
  // audited + listed in the admin dashboard. (The old check only
  // flagged the FIRST login ever — it compared the request count
  // after pushing the current request.)
  const { isNewDevice, deviceId } = recordDevice(userRec, req);
  store.audit(isNewDevice ? 'auth.phone_login_new_device' : 'auth.phone_login', phone, { role, authMethod: hasPassword ? 'password' : 'phone-only-fallback', newDevice: isNewDevice, deviceId: deviceId.slice(0, 24) });
  warnNewDevice(phone, userRec, isNewDevice);
  store.save();
  // `token` is the field the web frontend reads (alias of accessToken).
  res.json({ ...tokens, token: tokens.accessToken, role, providerId: provider ? provider.id : null, phone, authMethod, newDevice: isNewDevice, requiresPassword, requiresPasswordChange });
});

// ---------------------------------------------------------------- v2.1.8
// POST /api/auth/register { phone, password, terms, deviceId? } — a new
// user registers with a phone + a password OF THEIR OWN choosing (min 6
// chars). The server stores ONLY the bcrypt hash, never plaintext, and
// issues the same tokens as login (15-min access, 30-day refresh —
// v2.1.10: the password verifies the caller). The
// terms scroll-to-accept is server-enforced, like provider registration.
// Registering an already-registered phone is a 409 (sign in instead).
router.post('/auth/register', (req, res) => {
  const phone = normalizePhone(req.body?.phone);
  if (!phone) return bad(res, 400, 'Valid Egyptian phone number required (01xxxxxxxxx).');
  const password = req.body?.password;
  if (!validPassword(password)) return bad(res, 400, `Password must be at least ${PASSWORD_MIN_LENGTH} characters.`);
  if (!termsAccepted(req.body?.terms)) return termsError(res);
  // v2.1.16 (audit A6, step 4) — registration collects health data
  // (diagnosis / medications / notes in later bookings and packages),
  // so the separate health-data consent is required too.
  if (!healthDataConsentAccepted(req.body)) return healthDataConsentError(res);
  if (store.data.users[phone]) return res.status(409).json({ error: 'conflict', message: 'This phone number is already registered. Sign in instead.' });
  if (phoneRateLimitExceeded(phone, 'phoneRegisterLogins')) {
    return res.status(429).json({ error: 'rate_limited', message: 'Too many registration attempts for this number. Try again later.' });
  }
  const userRec = { phone, createdAt: nowIso(), passwordHash: hashPassword(password), passwordSetAt: nowIso(), mustChangePassword: false, devices: [], healthDataConsent: buildHealthDataConsent() };
  // v2.1.14 — referral: every user gets a unique referral code; a code
  // supplied at registration links the new patient to the referrer
  // (only while the referral offer is active; self-referral ignored).
  // The reward itself is paid when the referred patient's FIRST
  // booking is released (see maybeIssueReferralVouchers).
  userRec.referralCode = makeReferralCode();
  userRec.referredBy = null;
  userRec.referralRewarded = false;
  userRec.firstVisitDiscountUsed = false;
  const suppliedCode = String(req.body?.referralCode || '').trim().toUpperCase();
  if (suppliedCode && activeReferralOffer()) {
    const owner = Object.values(store.data.users).find((u) => u.referralCode === suppliedCode);
    if (owner && owner.phone !== phone) userRec.referredBy = owner.phone;
  }
  store.data.users[phone] = userRec;
  recordTermsAcceptance(phone);
  const tokens = issueTokens({ phone, role: 'patient', providerId: null }, undefined, { refreshTtlDays: 30, authMethod: 'password' });
  const { isNewDevice, deviceId } = recordDevice(userRec, req);
  store.audit('auth.registered', phone, { role: 'patient', authMethod: 'password', newDevice: isNewDevice, deviceId: deviceId.slice(0, 24), referredBy: userRec.referredBy });
  warnNewDevice(phone, userRec, isNewDevice);
  store.save();
  res.status(201).json({ ...tokens, token: tokens.accessToken, role: 'patient', providerId: null, phone, authMethod: 'password', newDevice: isNewDevice, requiresPassword: false, requiresPasswordChange: false, referralCode: userRec.referralCode, referredBy: userRec.referredBy });
});

// POST /api/auth/set-password { password } — the logged-in user chooses
// (or changes) their own password. Used by the migration gate (legacy
// accounts on first login) and after an admin reset (temp password).
// The password value is never logged or audited — only the fact that a
// password was set, and whether it was a temp-password change.
router.post('/auth/set-password', requireAuth, (req, res) => {
  const password = req.body?.password;
  if (!validPassword(password)) return bad(res, 400, `Password must be at least ${PASSWORD_MIN_LENGTH} characters.`);
  const userRec = store.data.users[req.user.phone] || (store.data.users[req.user.phone] = { phone: req.user.phone, createdAt: nowIso() });
  const wasTemp = userRec.mustChangePassword === true;
  userRec.passwordHash = hashPassword(password);
  userRec.passwordSetAt = nowIso();
  userRec.mustChangePassword = false;
  store.audit('auth.password_set', req.user.phone, { via: wasTemp ? 'temp' : 'self' });
  store.save();
  res.json({ ok: true, requiresPassword: false, requiresPasswordChange: false });
});

// ---------------------------------------------------------------- auth
router.post('/auth/refresh', (req, res) => {
  const presented = req.body?.refreshToken;
  const rec = verifyRefreshToken(presented);
  if (!rec) {
    // v2.1.1 (M9): reuse of a revoked/unknown refresh token revokes the
    // whole family + audits 'auth.refresh_reuse'.
    const fam = detectRefreshReuse(presented);
    store.audit('auth.refresh_failed', typeof presented === 'string' ? 'unknown' : 'unknown', { reuseDetected: !!fam, familyId: fam || undefined });
    return res.status(401).json({ error: 'unauthorized', message: 'Invalid or expired refresh token.' });
  }
  // Rotate within the SAME family; revoke the old token.
  // v2.1.6 (C1 interim): a phone-only family keeps its short 24h
  // refresh lifetime on rotation; OTP families keep 7 days.
  // v2.1.10: password families keep 30 days on rotation — the password
  // verifies the caller, so the C1 interim no longer applies to them.
  const tokens = issueTokens({ phone: rec.phone, role: rec.role, providerId: rec.providerId }, rec.familyId,
    rec.authMethod === 'phone-only' ? { refreshTtlDays: 1, authMethod: rec.authMethod }
    : rec.authMethod === 'password' ? { refreshTtlDays: 30, authMethod: rec.authMethod }
    : { authMethod: rec.authMethod || null });
  rec.revoked = true;
  store.save();
  store.audit('auth.refresh_used', rec.phone, { familyId: rec.familyId });
  res.json(tokens);
});

router.post('/auth/logout', requireAuth, (req, res) => {
  const ok = revokeRefreshToken(req.body?.refreshToken);
  store.audit('auth.logout', req.user.phone, {});
  res.json({ ok: true, refresh_revoked: ok });
});

// ---------------------------------------------------------------- bookings
// Normalizes the web frontend's field names to the server's canonical ones.
// Client-sent totals/fees are IGNORED — the server always recomputes prices.
const ASSISTANT_BAND_YEARS = { asst_lt2: 1, asst_2_4: 3.5, asst_5_9: 7, asst_10p: 12 };
// v2.1.14 (item 11) — city: 'el-quseir' | 'hurghada'. Missing/empty
// -> the default (El Quseir); unknown -> null (validateBookingInput
// rejects it with 400; the provider-registration handler rejects it
// the same way). Old records without a city read as the default.
function validCityInput(v) {
  if (v == null || String(v).trim() === '') return cat.DEFAULT_CITY;
  const c = String(v).toLowerCase().trim();
  return cat.isValidCity(c) ? c : null;
}
function normalizeBookingBody(raw) {
  const b = { ...(raw || {}) };
  b.patientName = b.patientName || b.name;
  let svc = b.serviceCode || b.service;
  if (ASSISTANT_BAND_YEARS[svc] != null) { b.experienceYears = ASSISTANT_BAND_YEARS[svc]; svc = 'assistant'; }
  b.serviceCode = svc;
  b.distanceKm = b.distanceKm ?? b.km;
  if (b.hotelId == null && typeof b.hotel === 'string' && b.hotel) {
    const h = store.data.hotels.find((x) => x.name_en === b.hotel || x.name_ar === b.hotel || x.id === b.hotel);
    if (h) b.hotelId = h.id;
  }
  b.transport = b.transport || (b.transportProvided ? 'roundtrip' : 'none');
  if (b.paymentMethod === 'cash') b.paymentMethod = 'cash_receipt';
  b.respectCharterAccepted = b.respectCharterAccepted ?? b.charterAccepted ?? false;
  b.scheduledAt = b.scheduledAt || (b.date && b.time ? `${b.date}T${b.time}:00` : b.date || null);
  b.alternateContact = b.alternateContact || b.altContact || null;
  b.surgeryType = b.surgeryType || b.operation || null;
  b.dressingSchedule = b.dressingSchedule || b.schedule || null;
  b.licenseNo = b.licenseNo || b.licence || null;
  // v2.1.13 (H6): the web frontend sends the long field names — map
  // them to the server's canonical short ones, and keep payerRole.
  b.policyNo = b.policyNo || b.policyNumber || null;
  b.passportNo = b.passportNo || b.passportNumber || null;
  b.payerRole = b.payerRole || null;
  b.city = validCityInput(b.city); // v2.1.14 (item 11) — null when unknown (rejected by validateBookingInput)
  if (Array.isArray(b.certificates)) b.certificates = b.certificates.map((c) => (typeof c === 'string' ? c : c.name)).filter(Boolean);
  return b;
}
function priceBooking({ serviceCode, experienceYears, distanceKm, hotelId, transport }) {
  // v2.1.14 — prices are phase-aware: the live commission band selects
  // the phase price list (§8); already-held bookings keep their locked
  // amount, only NEW bookings price at the current phase.
  const base = cat.servicePriceEgp(serviceCode, { experienceYears, phaseIndex: currentCommissionBand() });
  if (base == null) return { error: 'Unknown service or missing experienceYears for assistant.' };
  let distance = distanceKm;
  let hotel = null;
  if (hotelId) {
    hotel = store.data.hotels.find((h) => h.id === hotelId);
    if (!hotel) return { error: 'Unknown hotel id.' };
    distance = hotel.distance_km;
  }
  // v2.1.1 (audit #23): a missing distance is NOT silently 0 — the
  // client must send distanceKm or a hotelId (the web flow requires
  // km/hotel first). Callers map this to 400 'distance_required'.
  if (distance == null) return { error: 'distance_required' };
  const fee = cat.distanceFee(distance, transport);
  if (fee.error) return { error: fee.error };
  if (fee.contract_required) {
    return { contract_required: true, distanceKm: distance, band: fee.band, message: 'Over 35 km: special contract only, no automatic pricing.' };
  }
  return { baseEgp: base, distanceFeeEgp: fee.fee_egp, totalEgp: base + fee.fee_egp, distanceKm: distance, band: fee.band, hotel };
}

// v2.1.1 (M11/M13): shared booking-input validation. Returns an error
// response object when invalid, else null. Length caps: name <=120,
// notes <=1000, address <=300. scheduledAt must be a valid date.
// triage.dangerSigns must be an array; triage.level==='emergency'
// rejects the booking even with empty dangerSigns.
function validateBookingInput(b) {
  if (b.patientName && typeof b.patientName === 'string' && b.patientName.length > 120) return { status: 400, error: 'validation_error', message: 'patientName is too long (max 120 characters).' };
  if (b.notes && String(b.notes).length > 1000) return { status: 400, error: 'validation_error', message: 'notes are too long (max 1000 characters).' };
  if (b.address && String(b.address).length > 300) return { status: 400, error: 'validation_error', message: 'address is too long (max 300 characters).' };
  if (b.scheduledAt && !validScheduledAt(b.scheduledAt)) return { status: 400, error: 'validation_error', message: 'scheduledAt must be a valid date, not in the past.' };
  // v2.1.13 (M5): a home visit needs an address — enforced only when
  // the client explicitly says locMode is 'home' (older clients that
  // do not send locMode are unaffected).
  if (b.locMode === 'home' && (!b.address || !String(b.address).trim())) return { status: 400, error: 'validation_error', message: 'address is required for a home visit (locMode=home).' };
  if (b.triage && b.triage.dangerSigns !== undefined && !Array.isArray(b.triage.dangerSigns)) return { status: 400, error: 'validation_error', message: 'triage.dangerSigns must be an array.' };
  if (b.city == null) return { status: 400, error: 'validation_error', message: "city must be 'el-quseir' or 'hurghada'." };
  return null;
}
function validatePreferredProvider(b) {
  if (b.preferredProviderId == null || b.preferredProviderId === '') return null;
  if (isReservedId(String(b.preferredProviderId))) return { status: 400, error: 'validation_error', message: 'Invalid preferredProviderId.' };
  const pp = store.data.providers[b.preferredProviderId];
  if (!pp || pp.status !== 'verified') return { status: 400, error: 'validation_error', message: 'preferredProviderId must be a verified provider.' };
  return null;
}
function triageRejects(triage) {
  const t = triage || {};
  if (t.level === 'emergency' || t.danger === true || t.emergency === true) return true;
  const danger = Array.isArray(t.dangerSigns) ? t.dangerSigns.filter((x) => cat.DANGER_SIGNS.includes(x)) : [];
  return danger.length > 0;
}

router.post('/bookings', requireAuth, requireRole('patient'), (req, res) => {
  const b = normalizeBookingBody(req.body);
  if (b.respectCharterAccepted !== true) {
    return bad(res, 400, 'Respect charter must be accepted before booking (respectCharterAccepted=true).', { charter: 'Treat the healthcare provider with respect: no insults, harassment or threats; keep the appointment; prepare the place. Violations lead to warning then account suspension.' });
  }
  // v2.0.8 — Terms & Conditions are mandatory (same version for everyone).
  if (!termsAccepted(req.body)) return termsError(res);
  const vErr = validateBookingInput(b) || validatePreferredProvider(b);
  if (vErr) return res.status(vErr.status).json({ error: vErr.error, message: vErr.message });
  if (!b.patientName || typeof b.patientName !== 'string') return bad(res, 400, 'patientName required.');
  if (!b.serviceCode || !cat.SERVICES[b.serviceCode]) return bad(res, 400, 'Valid serviceCode required.');
  if (isReservedId(b.serviceCode)) return bad(res, 400, 'Valid serviceCode required.');
  // v2.1.16 (audit A8, step 5) — video consultation is NOT bookable:
  // the app has no video-call infrastructure at all (no call links, no
  // doctor name/specialty/licence shown before payment). The catalog
  // entry stays (450 EGP) for a future rebuild; new bookings are
  // rejected here, and the client hides video from every picker.
  if (b.serviceCode === 'video') return bad(res, 400, 'استشارة الفيديو غير متاحة حاليًا.');
  if (!['cash_receipt', 'instapay'].includes(b.paymentMethod)) return bad(res, 400, 'paymentMethod must be cash_receipt or instapay.');
  // v2.1.1 — explicit written consent (owner decision 26 Nov 2026,
  // after legal review): a high-risk service may not be booked without
  // the patient's explicit written consent (consentGiven=true).
  if (requireHighRiskConsent(req, res, b.serviceCode)) return;
  // v2.1.16 (audit A2, step 3) — doctor's order gate: HIGH-risk services
  // need an UPLOADED doctor-order document (POST /me/documents, kind
  // 'doctor_order') that actually exists, plus the order date and the
  // ordering doctor's licence number. A free-text doctor name + order
  // number no longer satisfies the gate — it is stored only as display
  // info when the client sends it. Suture removal keeps its free-text
  // gate: B3 (step 7) owns moving it to a document reference.
  const doctorOrder = b.doctorOrder && typeof b.doctorOrder === 'object' ? b.doctorOrder : null;
  const orderFreeText = doctorOrder && String(doctorOrder.doctorName || '').trim() && String(doctorOrder.orderNumber || '').trim()
    ? { doctorName: String(doctorOrder.doctorName).trim().slice(0, 120), orderNumber: String(doctorOrder.orderNumber).trim().slice(0, 80) }
    : null;
  let orderDoc = null;
  if (cat.isHighRiskService(b.serviceCode)) {
    orderDoc = validateDoctorOrder(req, res, req.user.phone);
    if (!orderDoc) return;
  } else if (b.serviceCode === 'suture_removal' && !orderFreeText) {
    return bad(res, 400, 'This service requires a written doctor order (ordering doctor name + order number). No order = no booking.');
  }
  // Emergency triage — ANY danger sign rejects the booking (M13: a
  // level of 'emergency' rejects even with an empty dangerSigns array).
  const triage = b.triage || {};
  const danger = Array.isArray(triage.dangerSigns) ? triage.dangerSigns.filter((x) => cat.DANGER_SIGNS.includes(x)) : [];
  if (triageRejects(triage)) {
    store.audit('booking.triage_rejected', req.user.phone, { danger });
    return res.status(422).json({
      error: 'emergency_triage',
      message: 'Danger sign detected. Do NOT book a home visit — call the ambulance now.',
      ambulance: '123', danger_signs: danger,
    });
  }
  const priced = priceBooking(b);
  if (priced.error === 'distance_required') return res.status(400).json({ error: 'distance_required', message: 'distanceKm or hotelId is required — the distance cannot be assumed to be 0.' });
  if (priced.error) return bad(res, 400, priced.error);
  if (priced.contract_required) {
    return res.status(422).json({ error: 'contract_required', ...priced });
  }
  // v2.1.2 — receipt photo for online payment (InstaPay): parsed and
  // validated here; cash bookings reject a receipt image (receipt at
  // the visit instead). The booking stays pending until the admin
  // reviews the receipt (see the accept gate).
  const receiptParsed = receiptFromBody(req.body, b.paymentMethod);
  if (receiptParsed.error) return bad(res, 400, receiptParsed.error);
  // v2.1.6 (C6): an online payment without a receipt is rejected here —
  // the receipt is the only proof the money exists.
  const receiptErr = receiptRequiredError(b.paymentMethod, receiptParsed);
  if (receiptErr) return bad(res, 400, receiptErr);
  const id = newId('bk');
  // v2.0.9 — auto-apply one loyalty voucher when the booking is >= 300 EGP.
  // The provider's share is computed on the FULL price at release; the
  // app funds the 50 EGP discount (see releaseBooking).
  // v2.1.13: the client may decline the voucher (useVoucher=false);
  // by default it applies.
  const vou = b.useVoucher === false ? null : findVoucher(req.user.phone, priced.totalEgp);
  // v2.1.14 — first-visit discount: 20% (max 50 EGP) off a brand-new
  // patient's first local booking, app-funded, provider paid on the
  // FULL price (see sharesFor). Applied once per patient.
  const firstVisitDiscountEgp = firstVisitDiscountFor(req.user.phone, priced.totalEgp);
  const booking = {
    id, kind: 'standard', city: b.city || cat.DEFAULT_CITY, patientPhone: req.user.phone, patientName: capStr(b.patientName, 120),
    serviceCode: b.serviceCode, serviceName: cat.SERVICES[b.serviceCode].name_en,
    category: cat.SERVICES[b.serviceCode].category || 'nursing',
    riskLevel: cat.SERVICES[b.serviceCode].riskLevel || 'standard',
    preferredProviderId: b.preferredProviderId || null,
    night: isNight(b.scheduledAt),
    status: 'held', // ledger: booking recorded, awaiting provider acceptance (RECORDS ONLY — no money is held by the app)
    amountEgp: priced.totalEgp, baseEgp: priced.baseEgp, distanceFeeEgp: priced.distanceFeeEgp,
    // v2.1.13 (M33): commission base = service only; the distance fee
    // is pass-through, kept in full by the provider.
    commissionBaseEgp: priced.baseEgp, passThroughEgp: priced.distanceFeeEgp,
    voucherId: vou ? vou.id : null, voucherDiscountEgp: vou ? vou.amountEgp : 0,
    firstVisitDiscountEgp,
    amountPayableEgp: priced.totalEgp - (vou ? vou.amountEgp : 0) - firstVisitDiscountEgp,
    distanceKm: priced.distanceKm, distanceBand: priced.band, distanceEstimate: true,
    transport: b.transport || 'none', hotelId: b.hotelId || null,
    currency: 'EGP', amountForeign: null, fxRate: null,
    paymentMethod: b.paymentMethod, respectCharterAccepted: true,
    payerRole: b.payerRole || null, // v2.1.13 (H6)
    termsAcceptedVersion: config.termsVersion, termsAcceptedAt: nowIso(),
    // v2.1.16 (audit A2, step 3) — the uploaded doctor-order document
    // reference + order date + ordering doctor's licence. The free-text
    // doctorOrder is display info only when the client sends it.
    // doctorOrderConfirmed is NOT trusted from the client for high-risk
    // services: only the provider's completion-time confirmation against
    // the stored document counts (see complete-provider).
    doctorOrder: orderFreeText,
    doctorOrderDocumentId: orderDoc ? orderDoc.documentId : null,
    doctorOrderDate: orderDoc ? orderDoc.date : null,
    doctorOrderDoctorLicense: orderDoc ? orderDoc.license : null,
    doctorOrderConfirmed: cat.isHighRiskService(b.serviceCode) ? false : b.doctorOrderConfirmed === true,
    doctorOrderSeenByProvider: false,
    // v2.1.16 (audit B1, step 3) — explicit written consent for high-risk
    // services, stored with the risk text it was given against
    // ({ given, at, textVersion, textHash, risksShown }); null for
    // standard services.
    consent: cat.isHighRiskService(b.serviceCode) ? buildHighRiskConsent(b.serviceCode) : null,
    triage: { dangerSigns: danger, notes: triage.notes ? capStr(triage.notes, 1000) : null },
    address: b.address ? capStr(b.address, 300) : null, scheduledAt: b.scheduledAt || null, notes: b.notes ? capStr(b.notes, 1000) : null,
    alternateContact: b.alternateContact || null, // admin-only if needed
    providerId: null, commissionPct: null, providerShareEgp: null, appShareEgp: null, estimatedProviderShareEgp: null, languageBonusEgp: 0,
    receipt: null,
    vitals: null, review: null, providerReview: null, complaint: false,
    circumventionHold: false, circumventionReportId: null,
    complaintStatus: null, complaintDeadline: null, complaintAt: null, complaintResolvedAt: null,
    settleableAt: null, cancelledAt: null, refundedAt: null, refundEgp: null,
    cashCollectedByProvider: b.paymentMethod === 'cash_receipt', // v2.1.13 (B1): cash derives from the payment method
    overdue: false,
    createdAt: nowIso(), acceptedAt: null, providerConfirmedAt: null,
    patientConfirmedAt: null, reviewedAt: null, releasedAt: null, releaseMode: null,
  };
  attachReceipt(booking, receiptParsed);
  store.data.bookings[id] = booking;
  if (vou) { vou.status = 'used'; vou.usedAt = nowIso(); vou.usedBookingId = id; }
  if (firstVisitDiscountEgp > 0) {
    const userRec = store.data.users[req.user.phone];
    if (userRec) userRec.firstVisitDiscountUsed = true;
  }
  store.audit('booking.created', req.user.phone, { bookingId: id, serviceCode: b.serviceCode, totalEgp: booking.amountEgp, voucherId: booking.voucherId, voucherDiscountEgp: booking.voucherDiscountEgp, firstVisitDiscountEgp, receipt: booking.receipt ? booking.receipt.status : null });
  if (cat.isHighRiskService(b.serviceCode)) store.audit('booking.high_risk_consent', req.user.phone, { bookingId: id, serviceCode: b.serviceCode });
  recordTermsAcceptance(req.user.phone);
  store.save();
  // Payment number is shown only AFTER the booking is confirmed (accepted),
  // so it is NOT included here.
  res.status(201).json(pubBooking(req, booking));
});

router.get('/bookings/mine', requireAuth, (req, res) => {
  const all = Object.values(store.data.bookings);
  const mine = req.user.role === 'provider'
    ? all.filter((b) => b.providerId === req.user.providerId)
    : all.filter((b) => b.patientPhone === req.user.phone);
  mine.sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
  res.json(mine.map((b) => pubBooking(req, b, { includePaymentNumber: b.status !== 'held' && b.status !== 'cancelled' })));
});

router.get('/bookings/:id', requireAuth, (req, res) => {
  const b = loadBooking(req, res);
  if (!b) return;
  if (!canSeeBooking(req, b)) return res.status(403).json({ error: 'forbidden', message: 'This booking does not belong to you.' });
  res.json(pubBooking(req, b, { includePaymentNumber: b.status !== 'held' && b.status !== 'cancelled' }));
});

// v2.1.16 (audit A2, step 3) — the ASSIGNED provider (or the booking's
// own patient) reads the uploaded doctor-order document WITH content,
// so the provider confirms completion against the IMAGE, not a bare
// boolean. Anyone else gets the radar view / 403 via canSeeBooking.
router.get('/bookings/:id/doctor-order', requireAuth, (req, res) => {
  const b = loadBooking(req, res);
  if (!b) return;
  if (!canSeeBooking(req, b)) return res.status(403).json({ error: 'forbidden', message: 'This booking does not belong to you.' });
  if (!b.doctorOrderDocumentId) return res.status(404).json({ error: 'not_found', message: 'This booking has no doctor-order document.' });
  const doc = findPatientDocument(b.patientPhone, b.doctorOrderDocumentId, 'doctor_order');
  if (!doc) return res.status(404).json({ error: 'not_found', message: 'The doctor-order document is no longer on file.' });
  store.audit('booking.doctor_order_read', req.user.phone, { bookingId: b.id, docId: doc.id });
  res.json({ id: doc.id, bookingId: b.id, kind: doc.kind, name: doc.name, size: doc.size, mime: doc.mime, uploadedAt: doc.uploadedAt, data: doc.data, orderDate: b.doctorOrderDate || null, doctorLicense: b.doctorOrderDoctorLicense || null });
});

// v2.0.1 — cancellation: the client may cancel a PENDING booking (held,
// not yet accepted) at any time. Once a provider has ACCEPTED, the client
// may cancel ONLY within 15 minutes of ACCEPTANCE (config.cancelWindowMs
// measured from b.acceptedAt, falling back to b.createdAt for records
// accepted before this rule). After the window the server rejects the
// cancellation (409 cancel_window_closed). An early cancellation refunds
// the full amount the patient actually paid (refundEgp = amountEgp) —
// InstaPay refunds are reviewed within 3 working days and transferred
// to the same number by the administration (manual); a cash booking
// needs no refund (terms §4).
// v2.1.16 (audit B6, step 7) — the window runs from ACCEPTANCE, not
// creation: the old code measured from createdAt, so a booking accepted
// late was un-cancellable at once. Terms §6 states the acceptance rule.
router.post('/bookings/:id/cancel', requireAuth, requireRole('patient'), (req, res) => {
  const b = loadBooking(req, res);
  if (!b) return;
  if (b.patientPhone !== req.user.phone) return res.status(403).json({ error: 'forbidden', message: 'Not your booking.' });
  if (!['held', 'accepted'].includes(b.status)) {
    return bad(res, 409, `Cannot cancel while status is ${b.status}.`, { status: b.status });
  }
  // v2.1.3 — packages do NOT use the 15-minute window (terms §12):
  // cancel any time before the package completes. Before the start date
  // = full refund; after the start = refund of the remaining days at the
  // package daily rate (final price ÷ 26) + unworked extra days.
  if (b.kind === 'package') {
    const startMs = new Date(b.startDate + 'T00:00:00Z').getTime();
    const beforeStart = Date.now() < startMs;
    b.status = 'cancelled';
    b.cancelledAt = nowIso();
    if (beforeStart) {
      b.refundEgp = refundAmount(b);
    } else {
      // v2.1.13 (B3): refund exactly what was NOT worked — the
      // unreleased remainder (packageRefundRemaining counts RELEASED
      // days only, so a day under packageReviewRequired is never
      // deducted: its release never happened).
      b.refundEgp = packageRefundRemaining(b);
    }
    b.refundedAt = nowIso();
    // v2.1.13 (B2/M30): the unreleased refunded amount becomes a
    // reversing adjustment (for a cash package the provider holds the
    // cash, so the full refund is owed back to the app; for a non-cash
    // package the adjustment is a record with no financial effect —
    // the refund is a ledger record with no financial effect — no money
    // is held by the app) and any voucher is restored.
    if (b.providerId) createSettlementAdjustment(b.providerId, b, 'package_cancel', { providerShareEgp: 0, appShareEgp: 0, refundEgp: b.refundEgp, settledProviderShareEgp: 0 });
    restoreVoucher(b);
    store.audit('booking.cancelled', req.user.phone, { bookingId: b.id, kind: 'package', refundEgp: b.refundEgp, beforeStart });
    store.save();
    res.json({ ...pubBooking(req, b, { includePaymentNumber: false }), note: beforeStart ? 'تم إلغاء الباقة قبل بدئها. إن كنت دفعت عبر InstaPay، يُراجَع طلب الاسترداد (المبلغ كاملًا) خلال 3 أيام عمل ويُحوَّل المبلغ إلى نفس الرقم؛ حجز الكاش لا يستلزم استردادًا.' : 'تم إلغاء الباقة بعد بدئها. إن كنت دفعت عبر InstaPay، يُراجَع طلب الاسترداد (الأيام المتبقية بسعر اليوم) خلال 3 أيام عمل ويُحوَّل المبلغ إلى نفس الرقم؛ حجز الكاش لا يستلزم استردادًا.' });
    return;
  }
  // v2.1.13 (B4): a PENDING booking (held, not yet accepted) can be
  // cancelled at any time — the 15-minute window applies only once a
  // provider has accepted. A pending booking has no provider yet, so
  // cancelling it costs nobody anything.
  if (b.status === 'accepted') {
    // v2.1.16 (audit B6, step 7) — 15 minutes from ACCEPTANCE
    // (acceptedAt; createdAt is only the fallback for pre-change records).
    const acceptMs = new Date(b.acceptedAt || b.createdAt).getTime();
    const deadline = acceptMs + config.cancelWindowMs;
    if (Date.now() > deadline) {
      return res.status(409).json({ error: 'cancel_window_closed', message: 'Cancellation is only allowed within 15 minutes after a provider accepts. The 15-minute window has passed.', cancelDeadline: new Date(deadline).toISOString() });
    }
  }
  b.status = 'cancelled';
  b.cancelledAt = nowIso();
  b.refundEgp = refundAmount(b); // full refund of what the patient actually paid (after any voucher discount)
  b.refundedAt = nowIso();
  restoreVoucher(b); // v2.1.13 (M30): a cancelled booking's voucher goes back to the patient
  store.audit('booking.cancelled', req.user.phone, { bookingId: b.id, refundEgp: b.refundEgp, wasAccepted: !!b.providerId });
  store.save();
  // v2.1.16 (audit A5, step 4) — the refund text is the audit's wording:
  // InstaPay refunds are reviewed within 3 working days and transferred
  // to the same number by the app administration (manual — no automated
  // payout exists yet); a cash booking needs no refund.
  res.json({ ...pubBooking(req, b, { includePaymentNumber: false }), note: 'تم إلغاء الحجز. إن كنت دفعت عبر InstaPay، يُراجَع طلب الاسترداد خلال 3 أيام عمل ويُحوَّل المبلغ إلى نفس الرقم؛ حجز الكاش لا يستلزم استردادًا.' });
});

router.post('/bookings/:id/confirm-patient', requireAuth, requireRole('patient'), (req, res) => {
  const b = loadBooking(req, res);
  if (!b) return;
  if (b.patientPhone !== req.user.phone) return res.status(403).json({ error: 'forbidden', message: 'Not your booking.' });
  if (b.status !== 'provider_confirmed') return bad(res, 409, `Cannot confirm patient side while status is ${b.status}. Provider must confirm completion first.`);
  b.status = 'patient_confirmed';
  b.patientConfirmedAt = nowIso();
  // v2.0.1: the 24-hour complaint window starts at service completion.
  b.complaintDeadline = new Date(new Date(b.patientConfirmedAt).getTime() + config.complaintWindowMs).toISOString();
  b.settleableAt = b.complaintDeadline;
  store.audit('booking.patient_confirmed', req.user.phone, { bookingId: b.id, complaintDeadline: b.complaintDeadline });
  store.save();
  res.json({ ...pubBooking(req, b, { includePaymentNumber: true }), note: 'If no review is submitted within 1 hour and there is no complaint, the visit is recorded as released in the settlement ledger (records only — no money is held by the app). It becomes finally settleable only after the 24-hour complaint window ends with no open complaint.' });
});

router.post('/bookings/:id/review', requireAuth, requireRole('patient'), (req, res) => {
  const b = loadBooking(req, res);
  if (!b) return;
  if (b.patientPhone !== req.user.phone) return res.status(403).json({ error: 'forbidden', message: 'Not your booking.' });
  if (b.status !== 'patient_confirmed') return bad(res, 409, `Cannot review while status is ${b.status}. Confirm receipt of the service first.`);
  const rating = Number(req.body?.rating);
  if (!Number.isInteger(rating) || rating < 1 || rating > 5) return bad(res, 400, 'rating must be an integer 1–5.');
  // v2.0.8 — anti-circumvention question (required in the review form):
  // "Did the provider ask you to deal outside the app?" A "yes" creates
  // an admin circumvention report and HOLDS this booking's release for
  // manual review — exactly like an open complaint.
  const circumventionReported = req.body?.circumventionReported;
  // v2.1.13 (M27): the anti-circumvention question is REQUIRED — a
  // review without an answer is rejected (the old code only validated
  // it when present, so reviews silently skipped the question).
  if (typeof circumventionReported !== 'boolean') {
    return bad(res, 400, 'circumventionReported is required and must be true or false.');
  }
  b.review = { rating, comment: String(req.body?.comment || '').slice(0, 1000), at: nowIso(), circumventionReported: circumventionReported === true };
  b.status = 'reviewed';
  b.reviewedAt = nowIso();
  if (circumventionReported === true) {
    const report = { id: newId('circ'), bookingId: b.id, providerId: b.providerId || null, patientPhone: b.patientPhone, type: 'circumvention', description: 'Patient reported in the review: the provider asked to deal outside the app.', at: nowIso(), status: 'open' };
    store.data.circumventionReports.push(report);
    b.circumventionHold = true;
    b.circumventionReportId = report.id;
    store.audit('circumvention.reported', req.user.phone, { bookingId: b.id, providerId: b.providerId, reportId: report.id });
  }
  const p = b.providerId ? store.data.providers[b.providerId] : null;
  if (p) {
    // v2.1.1 (L4): the average is recomputed over ALL reviews, INCLUDING
    // this visit — the old formula never counted the current visit.
    recomputeRatingAvg(p);
    recomputeProviderPoints(p);
  }
  store.audit('booking.reviewed', req.user.phone, { bookingId: b.id, rating, circumventionReported: circumventionReported === true });
  if (b.complaint || b.circumventionHold) {
    // v2.0.8: an open complaint OR a circumvention hold pauses the
    // release — status stays 'reviewed' until admin resolves it (the
    // sweep releases it once the hold is cleared).
    store.save();
    return res.json({ ...pubBooking(req, b, { includePaymentNumber: true }), note: b.circumventionHold ? 'Review recorded. The visit\u2019s settlement is paused for admin review because you reported a request to deal outside the app.' : 'Review recorded. The settlement release is paused while your complaint is under review.' });
  }
  if (b.kind === 'package') releasePackageBooking(b, 'reviewed'); // v2.1.3 — package final release is per-day, never a lump sum
  else releaseBooking(b, 'reviewed'); // review marks the visit released in the settlement ledger at once (provisional; final settlement after the 24h complaint window)
  res.json(pubBooking(req, b, { includePaymentNumber: true }));
});

router.post('/bookings/:id/rate-patient', requireAuth, requireRole('provider'), (req, res) => {
  const b = loadBooking(req, res);
  if (!b) return;
  if (b.providerId !== req.user.providerId) return res.status(403).json({ error: 'forbidden', message: 'Not your booking.' });
  if (!['provider_confirmed', 'patient_confirmed', 'reviewed', 'released', 'auto_released'].includes(b.status)) {
    return bad(res, 409, `Cannot rate the patient while status is ${b.status}.`);
  }
  const rating = Number(req.body?.rating);
  if (!Number.isInteger(rating) || rating < 1 || rating > 5) return bad(res, 400, 'rating must be an integer 1–5.');
  b.providerReview = { rating, comment: String(req.body?.comment || '').slice(0, 1000), at: nowIso() };
  store.audit('booking.patient_rated', req.user.phone, { bookingId: b.id, rating });
  store.save();
  res.json(pubBooking(req, b, { includePaymentNumber: true }));
});

router.post('/bookings/:id/safety-report', requireAuth, (req, res) => {
  const b = loadBooking(req, res);
  if (!b) return;
  if (!canSeeBooking(req, b)) return res.status(403).json({ error: 'forbidden', message: 'Not your booking.' });
  const type = req.body?.type || (req.body?.text ? 'safety' : null);
  if (!['complaint', 'safety', 'other'].includes(type)) return bad(res, 400, 'type must be complaint, safety or other.');
  // v2.1.1 (M11): a provider cannot file a complaint on their OWN
  // booking (it would pause their own payout release).
  if (type === 'complaint' && req.user.role === 'provider' && b.providerId === req.user.providerId) {
    return res.status(403).json({ error: 'forbidden', message: 'A provider cannot file a complaint on their own booking.' });
  }
  // v2.1.1 (M11): safety reports are capped at 5/day per booking.
  const dayKey = `${b.id}:${new Date().toISOString().slice(0, 10)}`;
  const daily = store.data.safetyDaily || (store.data.safetyDaily = {});
  if ((daily[dayKey] || 0) >= 5) return res.status(429).json({ error: 'rate_limited', message: 'Too many safety reports for this booking today (max 5).' });
  const desc = String(req.body?.description || req.body?.text || '').slice(0, 1000);
  if (!desc) return bad(res, 400, 'description required.');
  // v2.0.1 — refund complaints: only within 24 hours after the service
  // was completed (patient confirmation). Before completion, or after the
  // window closed, a refund complaint is rejected; urgent safety issues
  // must be sent as type 'safety' instead.
  if (type === 'complaint') {
    if (b.complaintStatus === 'open') {
      return bad(res, 409, 'A complaint is already open for this booking. Wait for the admin review.');
    }
    if (!b.patientConfirmedAt) {
      return bad(res, 409, 'Refund complaints are only accepted within 24 hours after the service is completed. For an urgent safety issue, send type safety instead.');
    }
    const deadline = b.complaintDeadline
      ? new Date(b.complaintDeadline).getTime()
      : new Date(b.patientConfirmedAt).getTime() + config.complaintWindowMs;
    if (Date.now() > deadline) {
      return res.status(422).json({ error: 'complaint_window_closed', message: 'The 24-hour complaint window has closed. No refund can be requested for this booking.', complaintDeadline: new Date(deadline).toISOString() });
    }
  }
  const report = { id: newId('sr'), bookingId: b.id, reporterPhone: req.user.phone, reporterRole: req.user.role, type, description: desc, at: nowIso(), status: 'open' };
  store.data.safetyReports.push(report);
  daily[dayKey] = (daily[dayKey] || 0) + 1;
  if (type === 'complaint') {
    b.complaint = true; // blocks auto-release until admin reviews
    b.complaintStatus = 'open';
    b.complaintAt = nowIso();
    if (!b.complaintDeadline) b.complaintDeadline = new Date(new Date(b.patientConfirmedAt).getTime() + config.complaintWindowMs).toISOString();
    b.settleableAt = b.complaintDeadline;
  }
  store.audit('booking.safety_report', req.user.phone, { bookingId: b.id, type });
  store.save();
  // v2.1.13 (H8): complaints and safety reports reach the ADMIN too —
  // in-app + push to the admin phone (fire-and-forget, never blocks).
  if (type === 'complaint' || type === 'safety') {
    notifyAdmin({
      type: 'safety_report', critical: true,
      titleAr: type === 'complaint' ? 'شكوى جديدة' : 'بلاغ سلامة جديد',
      titleEn: type === 'complaint' ? 'New complaint' : 'New safety report',
      bodyAr: `حجز ${b.id} — ${desc.slice(0, 120)}`,
      bodyEn: `Booking ${b.id}`,
      data: { bookingId: b.id, reportId: report.id, reportType: type },
    });
  }
  res.status(201).json({ ok: true, reportId: report.id, complaintDeadline: b.complaintDeadline || null, note: type === 'complaint' ? 'Complaint recorded — automatic release is paused until admin review. You have 24 hours from service completion to complain; after admin review an accepted complaint is refunded in full.' : 'Report recorded for admin review.' });
});

router.post('/bookings/:id/sos', requireAuth, (req, res) => {
  const b = loadBooking(req, res);
  if (!b) return;
  if (!canSeeBooking(req, b)) return res.status(403).json({ error: 'forbidden', message: 'Not your booking.' });
  if (!['accepted', 'provider_confirmed'].includes(b.status)) {
    return bad(res, 409, 'SOS is for active visits only.');
  }
  // v2.1.1 (M11): SOS is capped at 5/day per booking.
  const sosDayKey = `${b.id}:${new Date().toISOString().slice(0, 10)}`;
  const sosDaily = store.data.sosDaily || (store.data.sosDaily = {});
  if ((sosDaily[sosDayKey] || 0) >= 5) return res.status(429).json({ error: 'rate_limited', message: 'Too many SOS alerts for this booking today (max 5). If this is an emergency, call the ambulance — اتصل بالإسعاف 123.' });
  sosDaily[sosDayKey] = (sosDaily[sosDayKey] || 0) + 1;
  const alert = { id: newId('sos'), bookingId: b.id, phone: req.user.phone, role: req.user.role, at: nowIso(), status: 'open' };
  store.data.sos.push(alert);
  store.audit('sos.raised', req.user.phone, { bookingId: b.id });
  store.save();
  // v2.1.13 (B5): SOS must reach the ADMIN — in-app + push to the
  // admin phone (fire-and-forget, never blocks the response).
  notifyAdmin({
    type: 'sos', critical: true,
    titleAr: 'تنبيه SOS — طوارئ',
    titleEn: 'SOS alert — emergency',
    bodyAr: `SOS من ${req.user.role === 'provider' ? 'مقدم الخدمة' : 'المريض'} — حجز ${b.id}`,
    bodyEn: `SOS from ${req.user.role} — booking ${b.id}`,
    data: { bookingId: b.id, sosId: alert.id },
  });
  res.status(201).json({ ok: true, sosId: alert.id, message: 'SOS alert sent to admin immediately.' });
});

// ---------------------------------------------------------------- v2.0.8 — masked in-app messaging
// The ONLY contact channel between patient and provider. Numbers are
// never shown on either side; the thread opens at acceptance and closes
// 24h after completion. Any message containing a phone-number pattern
// is rejected — the channel must never become a way to exchange numbers.
router.get('/bookings/:id/messages', requireAuth, (req, res) => {
  const b = loadBooking(req, res);
  if (!b) return;
  if (!canSeeBooking(req, b)) return res.status(403).json({ error: 'forbidden', message: 'This booking does not belong to you.' });
  if (!messageWindowOpen(b)) {
    return res.json({ bookingId: b.id, open: false, messages: (store.data.messages[b.id] || []).map((m) => ({ id: m.id, senderRole: m.senderRole, text: m.text, at: m.at })), note: 'This conversation is closed. Contact admin from the booking screen if you need help.' });
  }
  const list = (store.data.messages[b.id] || []).map((m) => ({ id: m.id, senderRole: m.senderRole, text: m.text, at: m.at }));
  res.json({ bookingId: b.id, open: true, messages: list });
});

router.post('/bookings/:id/messages', requireAuth, (req, res) => {
  const b = loadBooking(req, res);
  if (!b) return;
  if (!canSeeBooking(req, b)) return res.status(403).json({ error: 'forbidden', message: 'This booking does not belong to you.' });
  if (!messageWindowOpen(b)) {
    return res.status(409).json({ error: 'closed', message: 'This conversation is closed. Contact admin from the booking screen if you need help.' });
  }
  const text = String(req.body?.text || '').trim();
  if (!text) return bad(res, 400, 'Message text required.');
  if (text.length > 1000) return bad(res, 400, 'Message is too long (max 1000 characters).');
  if (containsPhoneNumber(text)) {
    store.audit('messages.phone_blocked', req.user.phone, { bookingId: b.id });
    return res.status(400).json({ error: 'phone_number_not_allowed', message: 'Phone numbers cannot be shared here — contact stays inside the app only, to protect both sides.' });
  }
  const msg = { id: newId('msg'), bookingId: b.id, senderRole: req.user.role, senderPhone: req.user.phone, text, at: nowIso() };
  (store.data.messages[b.id] = store.data.messages[b.id] || []).push(msg);
  store.audit('messages.sent', req.user.phone, { bookingId: b.id, role: req.user.role });
  store.save();
  res.status(201).json({ id: msg.id, senderRole: msg.senderRole, text: msg.text, at: msg.at });
});

// v2.1.13 (M28): admin read-only view of a booking's chat (moderation
// / dispute review) — the admin can read the thread without being a
// party to the booking.
router.get('/admin/bookings/:id/messages', requireAdmin, (req, res) => {
  const b = store.data.bookings[req.params.id];
  if (!b) return res.status(404).json({ error: 'not_found', message: 'Booking not found.' });
  const list = (store.data.messages[b.id] || []).map((m) => ({ id: m.id, senderRole: m.senderRole, text: m.text, at: m.at }));
  res.json({ bookingId: b.id, messages: list, count: list.length });
});

router.post('/bookings/:id/cash-collected', requireAuth, requireRole('provider'), (req, res) => {
  const b = loadBooking(req, res);
  if (!b) return;
  if (b.providerId !== req.user.providerId) return res.status(403).json({ error: 'forbidden', message: 'Not your booking.' });
  // v2.1.13 (B1): this endpoint is a MANUAL override for cash bookings
  // only — a non-cash booking can never be marked cash-collected (cash
  // is derived from the payment method at creation).
  if (b.paymentMethod !== 'cash_receipt') {
    return bad(res, 400, 'This booking was not paid in cash — only cash_receipt bookings can be marked cash-collected.');
  }
  const blockedCash = providerBlocked(store.data.providers[req.user.providerId]);
  if (blockedCash) return res.status(403).json({ error: 'forbidden', message: blockedCash });
  if (!['released', 'auto_released'].includes(b.status)) {
    return bad(res, 409, 'Cash can only be marked collected after the booking is released.');
  }
  b.cashCollectedByProvider = true;
  store.audit('booking.cash_collected', req.user.phone, { bookingId: b.id, appShareEgp: b.appShareEgp, note: 'Provider holds the cash — app share is now owed by the provider.' });
  store.save();
  res.json(pubBooking(req, b, { includePaymentNumber: true }));
});

// Manual + scheduled settlement-ledger sweep (admin only via HTTP; interval calls it directly).
// v2.1.0 — the sweep is async now (review reminder + settlement
// notifications + SMS fallback pass).
router.post('/jobs/sweep', requireAdmin, async (req, res) => {
  const result = await sweepAutoRelease();
  // v2.1.14 — periodic ATS re-evaluation (at most once per provider
  // per 6-month cycle; never bans anyone).
  const reevaluated = runPeriodicReevaluation();
  if (reevaluated.length) store.save();
  // v2.1.14 — the monthly commission-band review runs inside
  // sweepAutoRelease (result.commissionReview), so the interval sweep
  // runs it too; the HTTP handler only reports it.
  store.audit('jobs.sweep', req.user.phone, { ...result, reevaluated: reevaluated.length });
  res.json({ ok: true, ...result, reevaluated: reevaluated.map((r) => ({ providerId: r.providerId, tier: r.tier, previousTier: r.previousTier, tierDropped: r.tierDropped })) });
});

// v2.1.14 — manual commission-band review (admin): force the monthly
// review now (same rule as the sweep: two consecutive months above the
// threshold to step down, never up). Returns the review + current state.
router.post('/admin/commission/review', requireAdmin, (req, res) => {
  const review = reviewCommissionBand('admin');
  store.save();
  store.audit('admin.commission_review', req.user.phone, { ...review });
  res.json({ ok: true, review, commission: commissionBandState() });
});

// ------------------------------------------------------------------ v2.1.3
// Monthly packages — quote-based pricing (owner-approved 26 Nov 2026).
// Flow: patient submits a package request (case assessment) → admin
// reviews and sets the final price (written quote) + assigns the provider
// → patient accepts (full month paid upfront — cash at the first visit,
// or InstaPay to the announced payment number) or declines.
// Catalog prices are INDICATIVE ("starting from") — never the final
// price. No loyalty vouchers on packages (the "بدل" offer price is
// already the discount). The booking records the 4-extra-days option
// (none / substitute / overtime) and its price. The optional "first
// assessment visit" was deliberately NOT built: the patient can already
// book a standard visit themselves and mention the package in the notes;
// there is no admin-creates-booking path to build it on.
function normalizePackageRequest(raw, req) {
  const b = raw || {};
  return {
    packageType: String(b.packageType || '').trim(),
    // v2.1.3 refinement — the requested care level (assistant /
    // technician / specialist). Optional in the body: when omitted the
    // server derives it from the package; when given it must match the
    // package's level (the package IS the level choice in the form).
    level: String(b.level || '').trim() || null,
    // Currency of the quote: EGP for local packages; USD/EUR for
    // tourist residence packages (default USD).
    currency: String(b.currency || '').trim().toUpperCase() || null,
    // v2.1.13 (B6): the patient's name falls back to the account name,
    // then the phone — the request no longer fails when the form omits
    // a field the account already knows.
    patientName: String(b.patientName || req?.user?.name || req?.user?.phone || '').trim(),
    condition: String(b.condition || '').trim(),
    conditionItems: Array.isArray(b.conditionItems) ? b.conditionItems.map((x) => String(x).trim()).filter(Boolean) : [],
    diagnosis: String(b.diagnosis || '').trim(),
    treatment: String(b.treatment || '').trim(),
    needs: Array.isArray(b.needs) ? b.needs.map((x) => String(x).trim()).filter(Boolean) : [],
    needsNote: String(b.needsNote || '').trim(),
    // v2.1.16 (audit A3) — reference to the uploaded written doctor's
    // order document (POST /me/documents, kind 'doctor_order'). Required
    // for high-risk packages (catheter / IV needs, or specialist level);
    // step 3 enforces that the reference actually exists, with the order
    // date and the ordering doctor's licence number alongside it.
    doctorOrderDocumentId: String(b.doctorOrderDocumentId || '').trim() || null,
    doctorOrderDate: String(b.doctorOrderDate || '').trim() || null,
    doctorOrderDoctorLicense: String(b.doctorOrderDoctorLicense || '').trim() || null,
    startDate: String(b.startDate || '').trim(),
    address: String(b.address || '').trim(),
    distanceKm: b.distanceKm != null ? Number(b.distanceKm) : null,
    notes: String(b.notes || '').trim(),
  };
}
function publicPackageRequest(r) { return r ? { ...r } : null; }

// Patient submits a package request (case assessment). Terms acceptance
// is required, like every booking.
router.post('/package-requests', requireAuth, requireRole('patient'), (req, res) => {
  if (!termsAccepted(req.body)) return termsError(res);
  // v2.1.16 (audit A6, step 4) — a package request carries health data
  // (condition / diagnosis / treatment), so the separate health-data
  // consent is required and stored on the request.
  if (!healthDataConsentAccepted(req.body)) return healthDataConsentError(res);
  const f = normalizePackageRequest(req.body, req);
  f.healthDataConsent = buildHealthDataConsent();
  const pkg = packageTypeOf(f.packageType);
  if (!pkg) return bad(res, 400, 'packageType must be one of: ' + [...Object.keys(cat.MONTHLY_PACKAGES), ...Object.keys(cat.TOURIST_PACKAGES)].join(', '));
  const family = packageFamily(pkg);
  // Currency: local packages are EGP only; tourist packages are USD or
  // EUR (default USD when the client does not say).
  let currency = f.currency;
  if (family === 'local') {
    if (currency && currency !== 'EGP') return bad(res, 400, 'Local packages are priced in EGP only.');
    currency = 'EGP';
  } else {
    if (!currency) currency = 'USD';
    if (!['USD', 'EUR'].includes(currency)) return bad(res, 400, 'Tourist packages are priced in USD or EUR only.');
  }
  // Requested level: when the client sends one it must be a real level
  // AND match the package's level (the package select in the form is
  // the level choice — a mismatch is a client bug, not a quote).
  if (f.level && !cat.PACKAGE_LEVELS.includes(f.level)) return bad(res, 400, 'level must be assistant, technician or specialist.');
  if (f.level && f.level !== pkg.level) return bad(res, 400, `level ${f.level} does not match package ${f.packageType} (level ${pkg.level}).`);
  f.level = pkg.level;
  f.currency = currency;
  // Elderly packages (owner refinement 26 Nov 2026): the price is NOT
  // fixed by mobile/bedridden alone — it also depends on the elderly
  // person's TREATMENT and CONDITION. The request form must capture
  // treatment/medications explicitly (condition is already required
  // for every package); the admin sets the final price from treatment
  // + condition + mobility + level needed.
  if (f.packageType.startsWith('package_elderly_') && !f.treatment) return bad(res, 400, 'treatment (medications) is required for elderly packages — the final price depends on it.');
  if (!f.patientName || f.patientName.length > 120) return bad(res, 400, 'patientName required (max 120 characters).');
  // v2.1.13 (H7): a non-empty conditionItems array is an alternative to
  // the condition text — the server synthesises the text from the items'
  // Arabic labels, so the request never fails for a missing free-text
  // condition. (Invalid items are still rejected by the check below.)
  if (!f.condition && f.conditionItems.length) {
    f.condition = f.conditionItems.map((c) => (cat.PACKAGE_CONDITIONS.find((x) => x.code === c) || {}).name_ar || c).join('، ');
  }
  if (!f.condition || f.condition.length > 500) return bad(res, 400, 'condition required (what the patient suffers from, max 500 characters).');
  const badCond = f.conditionItems.filter((c) => !cat.PACKAGE_CONDITIONS.some((x) => x.code === c));
  if (badCond.length) return bad(res, 400, 'Unknown condition item: ' + badCond.join(', '));
  if (f.diagnosis.length > 500) return bad(res, 400, 'diagnosis is too long (max 500 characters).');
  if (f.treatment.length > 500) return bad(res, 400, 'treatment is too long (max 500 characters).');
  const badNeed = f.needs.filter((n) => !cat.PACKAGE_NEEDS.some((x) => x.code === n));
  if (badNeed.length) return bad(res, 400, 'Unknown care need: ' + badNeed.join(', '));
  // v2.1.16 (audit A3 + A2/B1, step 3) — high-risk packages (catheter /
  // IV needs, or specialist level) need an UPLOADED doctor-order document
  // that actually exists (with order date + ordering doctor's licence)
  // AND a recorded explicit consent against the package risk text,
  // BEFORE any quote. Same consent shape as the main booking path
  // ({ given, at, textVersion, textHash, risksShown }).
  if (packageNeedsHighRiskGates(f.needs, f.level)) {
    const orderDoc = validateDoctorOrder(req, res, req.user.phone);
    if (!orderDoc) return;
    f.doctorOrderDocumentId = orderDoc.documentId;
    f.doctorOrderDate = orderDoc.date;
    f.doctorOrderDoctorLicense = orderDoc.license;
    if (requireHighRiskConsent(req, res, 'package')) return;
    f.consent = buildHighRiskConsent('package');
    f.highRiskPackage = true;
  } else {
    f.consent = null;
    f.highRiskPackage = false;
  }
  if (f.needsNote.length > 500) return bad(res, 400, 'needsNote is too long (max 500 characters).');
  if (!/^\d{4}-\d{2}-\d{2}$/.test(f.startDate) || Number.isNaN(new Date(f.startDate + 'T00:00:00Z').getTime())) return bad(res, 400, 'startDate must be a valid YYYY-MM-DD date.');
  const startMs = new Date(f.startDate + 'T00:00:00Z').getTime();
  const todayMs = new Date(new Date().toISOString().slice(0, 10) + 'T00:00:00Z').getTime();
  if (startMs < todayMs) return bad(res, 400, 'startDate cannot be in the past.');
  if (!f.address || f.address.length > 300) return bad(res, 400, 'address required (max 300 characters).');
  if (f.distanceKm != null && (!Number.isFinite(f.distanceKm) || f.distanceKm < 0 || f.distanceKm > 100)) return bad(res, 400, 'distanceKm must be 0–100.');
  if (f.notes.length > 1000) return bad(res, 400, 'notes are too long (max 1000 characters).');
  const r = {
    id: newId('pkr'), patientPhone: req.user.phone, ...f,
    status: 'submitted', quote: null, bookingId: null,
    createdAt: nowIso(), quotedAt: null, decidedAt: null,
  };
  store.data.packageRequests.push(r);
  store.audit('package.request_created', req.user.phone, { requestId: r.id, packageType: r.packageType, startDate: r.startDate, highRiskPackage: !!r.highRiskPackage, doctorOrderDocumentId: r.doctorOrderDocumentId || null });
  store.save();
  res.status(201).json(publicPackageRequest(r));
});

router.get('/package-requests/mine', requireAuth, requireRole('patient'), (req, res) => {
  const list = (store.data.packageRequests || []).filter((r) => r.patientPhone === req.user.phone).slice().reverse();
  res.json({ requests: list.map(publicPackageRequest) });
});

router.get('/admin/package-requests', requireAdmin, (req, res) => {
  const list = (store.data.packageRequests || []).slice().reverse();
  res.json({ requests: list.map(publicPackageRequest) });
});

// Admin sets the written quote: final price + provider (+ substitute for
// the 4 extra days) + which extra-days option. The provider must be
// verified AND interview-passed; a physio specialist cannot take a
// nursing package (and vice versa). v2.1.3 refinement: the admin may
// CONFIRM OR RAISE the care level in the quote (optional `packageType`
// override — same shift, same local/tourist family), and the provider
// must meet the FINAL package's level gate (assistant never takes
// medical work; specialist needs a Pro+ nurse or a doctor). Tourist
// packages additionally require a tourist-compatible provider.
router.post('/admin/package-requests/:id/quote', requireAdmin, (req, res) => {
  if (rejectReservedId(req, res)) return;
  const r = (store.data.packageRequests || []).find((x) => x.id === req.params.id);
  if (!r) return res.status(404).json({ error: 'not_found', message: 'Package request not found.' });
  if (r.status !== 'submitted') return bad(res, 409, `Cannot quote a request in status ${r.status}.`);
  const requestedPkg = packageTypeOf(r.packageType);
  if (!requestedPkg) return bad(res, 400, 'The requested package no longer exists.');
  const finalCode = String(req.body?.packageType || r.packageType);
  const pkg = packageTypeOf(finalCode);
  if (!pkg) return bad(res, 400, 'packageType must be a valid package code.');
  if (pkg.shiftHours !== requestedPkg.shiftHours) return bad(res, 400, 'The quoted package must have the same shift length as the requested package (12h or 24h).');
  if (packageFamily(pkg) !== packageFamily(requestedPkg)) return bad(res, 400, 'Cannot switch between local and tourist packages in a quote.');
  // v2.1.16 (audit A3) — the high-risk gates must hold BEFORE any quote,
  // judged on the FINAL package (the admin may have raised the level):
  // catheter / IV needs, or a specialist-level final package, need the
  // doctor-order document reference + recorded consent on the request.
  // Step 3 re-checks that the referenced document still exists — a
  // patient who deleted the order after requesting cannot be quoted.
  if (packageNeedsHighRiskGates(r.needs, pkg.level)) {
    if (!r.doctorOrderDocumentId || !findPatientDocument(r.patientPhone, r.doctorOrderDocumentId, 'doctor_order')) return bad(res, 400, 'Cannot quote: this package includes high-risk care (catheter or IV fluids) or specialist-level care, and the request has no doctor-order document on file (doctorOrderDocumentId).');
    if (!r.consent || r.consent.given !== true || r.consent.textVersion !== cat.HIGH_RISK_CONSENT_VERSION) return bad(res, 400, 'Cannot quote: this package includes high-risk care (catheter or IV fluids) or specialist-level care, and the request has no recorded explicit patient consent.');
  }
  const currency = r.currency || 'EGP';
  const fx = packageFxRate(currency);
  // Final price in the booking currency. `finalPrice` is the field;
  // `finalPriceEgp` is accepted as a legacy alias (identical for EGP).
  const finalPrice = Number(req.body?.finalPrice ?? req.body?.finalPriceEgp);
  if (!Number.isInteger(finalPrice) || finalPrice <= 0) return bad(res, 400, 'finalPrice must be a positive integer in the package currency.');
  const finalPriceEgp = currency === 'EGP' ? finalPrice : Math.round(finalPrice * fx);
  const providerId = String(req.body?.providerId || '');
  const p = store.data.providers[providerId];
  if (!p) return bad(res, 400, 'providerId must be an existing provider.');
  const blocked = providerBlocked(p);
  if (blocked) return bad(res, 409, blocked);
  if (p.status !== 'verified') return bad(res, 409, 'The assigned provider must be verified first.');
  if (p.interviewStatus !== 'passed') return bad(res, 409, 'The assigned provider must have passed the acceptance interview.');
  const providerCategory = p.providerType === 'physio' ? 'physio' : 'nursing';
  if (pkg.category !== providerCategory) return bad(res, 409, 'The assigned provider type does not match this package type.');
  if (!providerMeetsPackageLevel(p, pkg.level)) return bad(res, 409, `The assigned provider does not meet the ${packageLevelName(pkg.level)} level for this package.`);
  if (packageFamily(pkg) === 'tourist' && !touristCompatible(p)) return bad(res, 409, 'The assigned provider is not tourist-compatible (interview + in-app English test).');
  const extraDaysOption = String(req.body?.extraDaysOption || 'none');
  if (!['none', 'substitute', 'overtime'].includes(extraDaysOption)) return bad(res, 400, 'extraDaysOption must be none, substitute or overtime.');
  let substituteProviderId = null;
  if (extraDaysOption === 'substitute') {
    substituteProviderId = String(req.body?.substituteProviderId || '');
    const sub = store.data.providers[substituteProviderId];
    if (!sub) return bad(res, 400, 'substituteProviderId is required when extraDaysOption is substitute.');
    const subBlocked = providerBlocked(sub);
    if (subBlocked) return bad(res, 409, subBlocked);
    if (sub.status !== 'verified' || sub.interviewStatus !== 'passed') return bad(res, 409, 'The substitute provider must be verified and have passed the interview.');
    if (substituteProviderId === providerId) return bad(res, 400, 'The substitute provider must be different from the main provider.');
    if (!providerMeetsPackageLevel(sub, pkg.level)) return bad(res, 409, `The substitute provider does not meet the ${packageLevelName(pkg.level)} level for this package.`);
    if (packageFamily(pkg) === 'tourist' && !touristCompatible(sub)) return bad(res, 409, 'The substitute provider is not tourist-compatible (interview + in-app English test).');
  }
  const waived = packageOvertimePremiumWaived();
  const extraDailyRate = cat.packageExtraDailyRate(pkg, extraDaysOption, waived, currency);
  const extraDaysPrice = extraDaysOption === 'none' ? 0 : extraDailyRate * cat.PACKAGE_OFF_DAYS;
  const extraDaysPriceEgp = Math.round(extraDaysPrice * fx);
  const total = finalPrice + extraDaysPrice;
  const totalEgp = finalPriceEgp + extraDaysPriceEgp;
  r.quote = {
    packageType: pkg.code, level: pkg.level, currency,
    // v2.1.13 (L18): the FX rate is LOCKED at offer creation — the
    // acceptance uses this rate, never a fresh lookup (the rate may
    // have moved between quote and accept).
    fxRate: fx,
    finalPrice, finalPriceEgp,
    extraDays: { option: extraDaysOption, days: extraDaysOption === 'none' ? 0 : cat.PACKAGE_OFF_DAYS, dailyRate: extraDaysOption === 'none' ? 0 : extraDailyRate, dailyRateEgp: extraDaysOption === 'none' ? 0 : Math.round(extraDailyRate * fx), price: extraDaysPrice, priceEgp: extraDaysPriceEgp, premiumWaived: extraDaysOption === 'overtime' ? waived : false },
    total, totalEgp, providerId, substituteProviderId,
    note: String(req.body?.quoteNote || '').slice(0, 500), quotedAt: nowIso(),
  };
  r.status = 'quoted';
  r.quotedAt = nowIso();
  store.audit('package.quoted', 'admin', { requestId: r.id, packageType: pkg.code, level: pkg.level, currency, finalPrice, totalEgp, providerId, extraDaysOption });
  store.save();
  res.json(publicPackageRequest(r));
});

// Patient accepts the quote: a package booking is created and the full
// month is paid upfront (cash at the first visit, or InstaPay to the
// announced payment number). Cash = the provider collects the month's
// cash at the first visit (cashCollectedByProvider set now, so weekly
// day releases make the app share owed by the provider).
// InstaPay + receipt photo = recorded as paid once the admin approves
// the receipt; the admin pays the provider's share manually after
// completion.
router.post('/package-requests/:id/accept', requireAuth, requireRole('patient'), (req, res) => {
  if (rejectReservedId(req, res)) return;
  const r = (store.data.packageRequests || []).find((x) => x.id === req.params.id);
  if (!r) return res.status(404).json({ error: 'not_found', message: 'Package request not found.' });
  if (r.patientPhone !== req.user.phone) return res.status(403).json({ error: 'forbidden', message: 'Not your package request.' });
  if (r.status !== 'quoted' || !r.quote) return bad(res, 409, `Cannot accept a request in status ${r.status}.`);
  if (!termsAccepted(req.body)) return termsError(res);
  const paymentMethod = String(req.body?.paymentMethod || '');
  if (!['cash_receipt', 'instapay'].includes(paymentMethod)) return bad(res, 400, 'paymentMethod must be cash_receipt or instapay.');
  const parsed = receiptFromBody(req.body, paymentMethod);
  if (parsed.error) return bad(res, 400, parsed.error);
  // v2.1.6 (C6): a package is NEVER created 'accepted' without an
  // approved receipt or explicitly recorded cash terms. Online payment
  // without a receipt is rejected here; cash records its terms below.
  const receiptErrPkg = receiptRequiredError(paymentMethod, parsed);
  if (receiptErrPkg) return bad(res, 400, receiptErrPkg);
  const p = store.data.providers[r.quote.providerId];
  if (!p) return bad(res, 409, 'The assigned provider no longer exists.');
  const blocked = providerBlocked(p);
  if (blocked) return bad(res, 409, blocked);
  // The quote's final package (the admin may have raised the level) and
  // its level gate are re-checked at accept — a tier change between
  // quote and accept must not let an unqualified provider through.
  const pkg = packageTypeOf(r.quote.packageType || r.packageType);
  if (!pkg) return bad(res, 409, 'The quoted package no longer exists.');
  if (!providerMeetsPackageLevel(p, pkg.level)) return bad(res, 409, `The assigned provider does not meet the ${packageLevelName(pkg.level)} level for this package.`);
  if (packageFamily(pkg) === 'tourist' && !touristCompatible(p)) return bad(res, 409, 'The assigned provider is not tourist-compatible (interview + in-app English test).');
  // v2.1.14 — packages ALWAYS pay the fixed steady rate (TIERS
  // 15/12/8) from day one, whatever the current volume band is (§9).
  const pct = packageCommissionPct(p.tier);
  const currency = r.quote.currency || r.currency || 'EGP';
  // v2.1.13 (L18): use the rate LOCKED at quote time (fall back to a
  // fresh lookup only for quotes written before v2.1.13).
  const fx = r.quote.fxRate || packageFxRate(currency);
  const total = r.quote.total;
  const totalEgp = r.quote.totalEgp;
  const startDate = r.startDate;
  const endDate = new Date(new Date(startDate + 'T00:00:00Z').getTime() + (cat.PACKAGE_DAYS + cat.PACKAGE_OFF_DAYS - 1) * 24 * 60 * 60 * 1000).toISOString().slice(0, 10);
  const b = {
    id: newId('bk'), kind: 'package', city: (r.city || cat.DEFAULT_CITY), serviceCode: pkg.code, serviceName: pkg.name_en,
    category: pkg.category, riskLevel: packageNeedsHighRiskGates(r.needs, pkg.level) ? 'high' : 'standard',
    patientPhone: req.user.phone, patientName: r.patientName,
    providerId: r.quote.providerId, substituteProviderId: r.quote.substituteProviderId || null,
    packageRequestId: r.id, packageType: pkg.code, level: pkg.level,
    // v2.1.16 (audit A3) — the doctor-order document reference, the
    // recorded consent and the high-risk flag travel with the package
    // booking: every logged day of a high-risk package needs the safety
    // checklist (see POST /bookings/:id/package-day).
    doctorOrderDocumentId: r.doctorOrderDocumentId || null,
    doctorOrderDate: r.doctorOrderDate || null,
    doctorOrderDoctorLicense: r.doctorOrderDoctorLicense || null,
    consent: r.consent || null,
    highRiskPackage: packageNeedsHighRiskGates(r.needs, pkg.level),
    currency, fxRate: currency === 'EGP' ? null : fx,
    amountForeign: currency === 'EGP' ? null : total,
    amountEgp: totalEgp, amountPayableEgp: totalEgp,
    basePackageEgp: r.quote.finalPriceEgp, basePackage: r.quote.finalPrice,
    extraDays: r.quote.extraDays,
    dailyRateEgp: Math.max(1, Math.round(r.quote.finalPriceEgp / cat.PACKAGE_DAYS)),
    dailyRate: Math.max(1, Math.round(r.quote.finalPrice / cat.PACKAGE_DAYS)),
    startDate, endDate,
    daysLog: [], daysCompleted: 0, extraDaysCompleted: 0, daysReleased: 0, packageDayReleases: [],
    distanceKm: r.distanceKm, address: r.address,
    paymentMethod, status: parsed.receipt ? 'held' : 'accepted',
    commissionPct: pct, estimatedProviderShareEgp: Math.round(totalEgp * (1 - pct / 100)),
    cashCollectedByProvider: paymentMethod === 'cash_receipt',
    // v2.1.6 (C6): a cash package is 'accepted' ONLY with explicitly
    // recorded cash terms (the patient chose cash-with-receipt at the
    // first visit); an online package without a receipt never reaches
    // here (rejected above) and stays 'held' until admin approval.
    cashTerms: paymentMethod === 'cash_receipt' ? { method: 'cash_receipt', recordedAt: nowIso(), note: 'Cash with receipt, collected by the provider at the first visit; the ledger records the month as payable in weekly releases — no money is held by the app.' } : null,
    receiptStatus: receiptStatusOf({ paymentMethod, receipt: parsed.receipt || null }),
    createdAt: nowIso(),
    vitals: null, review: null, providerReview: null, complaint: false,
    appShareEgp: null, providerShareEgp: null,
  };
  attachReceipt(b, parsed);
  store.data.bookings[b.id] = b;
  r.status = 'accepted';
  r.bookingId = b.id;
  r.decidedAt = nowIso();
  store.audit('package.accepted', req.user.phone, { requestId: r.id, bookingId: b.id, packageType: pkg.code, level: pkg.level, currency, totalEgp, paymentMethod, receiptPending: !!parsed.receipt });
  store.save();
  res.status(201).json(pubBooking(req, b, { includePaymentNumber: true }));
});

router.post('/package-requests/:id/decline', requireAuth, requireRole('patient'), (req, res) => {
  if (rejectReservedId(req, res)) return;
  const r = (store.data.packageRequests || []).find((x) => x.id === req.params.id);
  if (!r) return res.status(404).json({ error: 'not_found', message: 'Package request not found.' });
  if (r.patientPhone !== req.user.phone) return res.status(403).json({ error: 'forbidden', message: 'Not your package request.' });
  if (r.status !== 'quoted') return bad(res, 409, `Cannot decline a request in status ${r.status}.`);
  r.status = 'declined';
  r.decidedAt = nowIso();
  store.audit('package.declined', req.user.phone, { requestId: r.id });
  store.save();
  res.json(publicPackageRequest(r));
});

// Admin toggles the launch offer: waive the +25% overtime premium on the
// 4 extra days (owner decision 26 Nov 2026). Default OFF (env fallback).
// `until` is optional; an expired setting stops applying on its own.
router.post('/admin/package-offer', requireAdmin, (req, res) => {
  const waived = req.body?.overtimePremiumWaived;
  if (typeof waived !== 'boolean') return bad(res, 400, 'overtimePremiumWaived must be true or false.');
  const until = req.body?.until ? String(req.body.until) : null;
  if (until && Number.isNaN(new Date(until).getTime())) return bad(res, 400, 'until must be a valid date.');
  store.data.packageOffer = { overtimePremiumWaived: waived, until: until || null, setAt: nowIso() };
  store.audit('package.offer_set', 'admin', { overtimePremiumWaived: waived, until: until || null });
  store.save();
  res.json({ packageOffer: store.data.packageOffer });
});

// Provider logs one completed day of a package. Regular days: main
// provider only, max 26, inside [startDate, endDate], never a future day,
// one entry per date. Extra days: only when the quote chose an option —
// 'substitute' days by the substitute provider, 'overtime' days by the
// main provider, max 4. The day's share is released by the weekly sweep.
router.post('/bookings/:id/package-day', requireAuth, requireRole('provider'), (req, res) => {
  const b = loadBooking(req, res);
  if (!b) return;
  if (b.kind !== 'package') return bad(res, 400, 'This endpoint is for monthly package bookings only.');
  if (!canSeeBooking(req, b)) return res.status(403).json({ error: 'forbidden', message: 'Not your package booking.' });
  const blocked = providerBlocked(store.data.providers[req.user.providerId]);
  if (blocked) return res.status(403).json({ error: 'forbidden', message: blocked });
  if (b.status !== 'accepted') return bad(res, 409, `Cannot log days while status is ${b.status}.`);
  const date = String(req.body?.date || '').trim();
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date) || Number.isNaN(new Date(date + 'T00:00:00Z').getTime())) return bad(res, 400, 'date must be a valid YYYY-MM-DD date.');
  const type = String(req.body?.type || 'regular');
  if (!['regular', 'extra'].includes(type)) return bad(res, 400, 'type must be regular or extra.');
  const startMs = new Date(b.startDate + 'T00:00:00Z').getTime();
  const endMs = new Date(b.endDate + 'T00:00:00Z').getTime();
  const dayMs = new Date(date + 'T00:00:00Z').getTime();
  if (dayMs < startMs || dayMs > endMs) return bad(res, 409, 'date is outside the package period.');
  const todayMs = new Date(new Date().toISOString().slice(0, 10) + 'T00:00:00Z').getTime();
  if (dayMs > todayMs) return bad(res, 409, 'Cannot log a future day.');
  if ((b.daysLog || []).some((d) => d.date === date)) return bad(res, 409, 'This day is already logged.');
  const isSubstitute = b.substituteProviderId && req.user.providerId === b.substituteProviderId;
  if (type === 'regular') {
    if (isSubstitute) return bad(res, 403, 'The substitute provider logs extra days only.');
    if ((b.daysCompleted || 0) >= cat.PACKAGE_DAYS) return bad(res, 409, 'All 26 regular days are already logged.');
  } else {
    if (!b.extraDays || b.extraDays.option === 'none') return bad(res, 409, 'This package has no extra days.');
    if ((b.extraDaysCompleted || 0) >= cat.PACKAGE_OFF_DAYS) return bad(res, 409, 'All 4 extra days are already logged.');
    if (b.extraDays.option === 'substitute' && !isSubstitute) return bad(res, 403, 'Extra days on this package are covered by the substitute provider.');
    if (b.extraDays.option === 'overtime' && isSubstitute) return bad(res, 403, 'Overtime extra days are worked by the main provider.');
  }
  const rateEgp = type === 'regular'
    // v2.1.3 — the 26th regular day absorbs the rounding remainder so the
    // 26 days sum EXACTLY to the quoted base price (26 × round(12600/26)
    // = 12610, not 12600 — the last day is 475, not 485).
    ? ((b.daysCompleted || 0) + 1 >= cat.PACKAGE_DAYS ? (b.basePackageEgp || 0) - (cat.PACKAGE_DAYS - 1) * packageDailyRate(b) : packageDailyRate(b))
    : b.extraDays.dailyRateEgp;
  // v2.1.3 refinement — the same rate in the booking currency (for
  // display; the ledger always uses rateEgp). The 26th regular day
  // absorbs the foreign remainder too (base − 25 × daily rate).
  const rate = type === 'regular'
    ? ((b.daysCompleted || 0) + 1 >= cat.PACKAGE_DAYS ? (b.basePackage ?? b.basePackageEgp ?? 0) - (cat.PACKAGE_DAYS - 1) * (b.dailyRate ?? packageDailyRate(b)) : (b.dailyRate ?? packageDailyRate(b)))
    : (b.extraDays.dailyRate ?? b.extraDays.dailyRateEgp);
  // v2.1.6 (C7): a day carries its EVIDENCE — optional vitals recorded
  // at the visit (BP/pulse/temp/SpO2, same ranges as visit vitals) and
  // the patient's confirmation (default false). A day becomes releasable
  // only when the patient confirms it, or when vitals exist and 72h
  // pass with no dispute (see packageDayReleasable). The admin can
  // confirm a day on the patient's behalf.
  let vitals = null;
  if (req.body?.vitals && typeof req.body.vitals === 'object') {
    const v = req.body.vitals;
    const num = (k, min, max) => {
      const n = Number(v[k]);
      return Number.isFinite(n) && n >= min && n <= max ? n : null;
    };
    const parsedVitals = {
      bpSystolic: num('bpSystolic', 50, 300), bpDiastolic: num('bpDiastolic', 30, 200),
      pulse: num('pulse', 20, 250), temp: num('temp', 30, 45), oxygen: num('oxygen', 50, 100),
    };
    const given = ['bpSystolic', 'bpDiastolic', 'pulse', 'temp', 'oxygen'].filter((k) => v[k] !== undefined && v[k] !== null && v[k] !== '');
    if (given.length && given.some((k) => parsedVitals[k] == null)) {
      return bad(res, 400, `Day vitals out of range: ${given.filter((k) => parsedVitals[k] == null).join(', ')}`);
    }
    if (given.length) vitals = { ...parsedVitals, at: nowIso(), notes: String(v.notes || '').slice(0, 500) };
  }
  // v2.1.16 (audit A3 + A2/B2, step 3) — a high-risk package day needs
  // the SAME safety checklist the main booking completion requires (all
  // four items), stored VERBATIM as submitted (never rewritten all-true),
  // AND the provider must confirm against the booking's stored
  // doctor-order document (doctorOrderDocumentId must match it).
  let daySafetyChecklist = null;
  if (b.highRiskPackage === true) {
    const sc = req.body?.safetyChecklist || {};
    const missing = cat.HIGH_RISK_CHECKLIST.filter((k) => sc[k] !== true);
    if (missing.length) {
      return bad(res, 409, `High-risk package day: complete the safety checklist before logging the day (missing: ${missing.join(', ')}).`, { required: cat.HIGH_RISK_CHECKLIST, missing });
    }
    if (!b.doctorOrderDocumentId || req.body?.doctorOrderDocumentId !== b.doctorOrderDocumentId || !findPatientDocument(b.patientPhone, b.doctorOrderDocumentId, 'doctor_order')) {
      return bad(res, 409, 'High-risk package day: confirm against the stored doctor-order document (send doctorOrderDocumentId matching the booking).');
    }
    daySafetyChecklist = { orderSeen: sc.orderSeen === true, sterileTechnique: sc.sterileTechnique === true, identityConfirmed: sc.identityConfirmed === true, complicationCheck: sc.complicationCheck === true, at: nowIso() };
  }
  const entry = { date, type, providerId: req.user.providerId, rateEgp, rate, currency: b.currency || 'EGP', loggedAt: nowIso(), released: false, releasedAt: null, weekKey: null,
    vitals, patientConfirmed: false, patientConfirmedAt: null, confirmedBy: null, safetyChecklist: daySafetyChecklist };
  b.daysLog.push(entry);
  if (type === 'regular') b.daysCompleted = (b.daysCompleted || 0) + 1;
  else b.extraDaysCompleted = (b.extraDaysCompleted || 0) + 1;
  store.audit('package.day_logged', req.user.phone, { bookingId: b.id, date, type, rateEgp, vitals: !!vitals });
  // v2.1.6 (C7): bulk registration — more than 3 days logged in ONE
  // calendar day for this package forces an admin review before ANY
  // day of the package releases (a provider filling 26 days at once
  // must not be paid from a silent record).
  const todayStr = new Date().toISOString().slice(0, 10);
  const loggedToday = (b.daysLog || []).filter((d) => (d.loggedAt || '').slice(0, 10) === todayStr).length;
  if (loggedToday > 3 && !b.packageReviewRequired) {
    b.packageReviewRequired = true;
    b.packageReviewReason = `${loggedToday} days logged on ${todayStr} — bulk registration, admin review required before release.`;
    store.audit('package.bulk_days_flagged', req.user.phone, { bookingId: b.id, loggedToday, date: todayStr });
  }
  store.save();
  res.json(pubBooking(req, b, { includePaymentNumber: true }));
});

// v2.1.6 (C7): the patient confirms a logged package day (the visit
// happened). A confirmed day is releasable at the next weekly sweep.
// Only the patient who owns the booking can confirm; the date must be
// a logged, unreleased day, not in the future.
router.post('/bookings/:id/package-day/:date/confirm', requireAuth, requireRole('patient'), (req, res) => {
  const b = loadBooking(req, res);
  if (!b) return;
  if (b.kind !== 'package') return bad(res, 400, 'This endpoint is for monthly package bookings only.');
  if (b.patientPhone !== req.user.phone) return res.status(403).json({ error: 'forbidden', message: 'Not your package booking.' });
  const date = String(req.params.date || '').trim();
  const d = (b.daysLog || []).find((x) => x.date === date);
  if (!d) return res.status(404).json({ error: 'not_found', message: 'No logged day for this date.' });
  if (d.released) return bad(res, 409, 'This day is already released.');
  if (d.patientConfirmed) return bad(res, 409, 'This day is already confirmed.');
  d.patientConfirmed = true;
  d.patientConfirmedAt = nowIso();
  d.confirmedBy = 'patient';
  store.audit('package.day_confirmed', req.user.phone, { bookingId: b.id, date, by: 'patient' });
  store.save();
  res.json({ ok: true, bookingId: b.id, date, patientConfirmed: true });
});

// v2.1.6 (C7): the admin confirms a day on the patient's behalf (e.g.
// an elderly patient who called by phone, or a patient who cannot use
// the app). Audited with the admin as the actor.
router.post('/admin/bookings/:id/package-day/:date/confirm', requireAdmin, (req, res) => {
  const b = store.data.bookings[req.params.id];
  if (!b) return res.status(404).json({ error: 'not_found', message: 'Booking not found.' });
  if (b.kind !== 'package') return bad(res, 400, 'This endpoint is for monthly package bookings only.');
  const date = String(req.params.date || '').trim();
  const d = (b.daysLog || []).find((x) => x.date === date);
  if (!d) return res.status(404).json({ error: 'not_found', message: 'No logged day for this date.' });
  if (d.released) return bad(res, 409, 'This day is already released.');
  if (d.patientConfirmed) return bad(res, 409, 'This day is already confirmed.');
  d.patientConfirmed = true;
  d.patientConfirmedAt = nowIso();
  d.confirmedBy = 'admin';
  store.audit('package.day_confirmed', 'admin', { bookingId: b.id, date, by: 'admin' });
  store.save();
  res.json({ ok: true, bookingId: b.id, date, patientConfirmed: true, confirmedBy: 'admin' });
});

// v2.1.6 (C7): the admin clears the bulk-registration review flag
// after reviewing the package (the days then release normally).
router.post('/admin/bookings/:id/package-review/clear', requireAdmin, (req, res) => {
  const b = store.data.bookings[req.params.id];
  if (!b) return res.status(404).json({ error: 'not_found', message: 'Booking not found.' });
  if (b.kind !== 'package') return bad(res, 400, 'This endpoint is for monthly package bookings only.');
  if (!b.packageReviewRequired) return bad(res, 409, 'This package has no pending review.');
  b.packageReviewRequired = false;
  b.packageReviewClearedAt = nowIso();
  store.audit('package.review_cleared', 'admin', { bookingId: b.id, reason: b.packageReviewReason || null });
  store.save();
  res.json({ ok: true, bookingId: b.id, packageReviewRequired: false });
});

// Main provider completes the package: all 26 regular days logged, OR
// the 30-day period has ended. Unworked days (regular or extra) are
// refunded to the patient — recorded as partialRefundEgp for the admin
// to settle; they are never released to any provider.
router.post('/bookings/:id/package-complete', requireAuth, requireRole('provider'), (req, res) => {
  const b = loadBooking(req, res);
  if (!b) return;
  if (b.kind !== 'package') return bad(res, 400, 'This endpoint is for monthly package bookings only.');
  if (b.providerId !== req.user.providerId) return res.status(403).json({ error: 'forbidden', message: 'Only the main provider completes the package.' });
  const blocked = providerBlocked(store.data.providers[req.user.providerId]);
  if (blocked) return res.status(403).json({ error: 'forbidden', message: blocked });
  if (b.status !== 'accepted') return bad(res, 409, `Cannot complete while status is ${b.status}.`);
  const endMs = new Date(b.endDate + 'T00:00:00Z').getTime() + 24 * 60 * 60 * 1000 - 1;
  const allRegularDone = (b.daysCompleted || 0) >= cat.PACKAGE_DAYS;
  if (!allRegularDone && Date.now() <= endMs) {
    return bad(res, 409, `All ${cat.PACKAGE_DAYS} regular days must be logged before completing (logged: ${b.daysCompleted || 0}).`);
  }
  let partialRefundEgp = 0;
  const unworkedRegular = cat.PACKAGE_DAYS - (b.daysCompleted || 0);
  if (unworkedRegular > 0) partialRefundEgp += unworkedRegular * packageDailyRate(b);
  if (b.extraDays && b.extraDays.option !== 'none') {
    const unworkedExtra = cat.PACKAGE_OFF_DAYS - (b.extraDaysCompleted || 0);
    if (unworkedExtra > 0) partialRefundEgp += unworkedExtra * b.extraDays.dailyRateEgp;
  }
  if (partialRefundEgp > 0) b.partialRefundEgp = (b.partialRefundEgp || 0) + partialRefundEgp;
  b.status = 'provider_confirmed';
  b.providerConfirmedAt = nowIso();
  store.audit('package.completed', req.user.phone, { bookingId: b.id, daysCompleted: b.daysCompleted || 0, extraDaysCompleted: b.extraDaysCompleted || 0, partialRefundEgp });
  store.save();
  res.json({ ...pubBooking(req, b, { includePaymentNumber: true }), partialRefundEgp });
});

module.exports = { router, sweepAutoRelease };

// ---------------------------------------------------------------- providers
// v2.1.13 (H17): Egyptian national-ID structure — 14 digits: first
// digit 2 (born 1900s) or 3 (born 2000s); digits 2–7 a valid birthdate
// (YYMMDD, leap years included); digits 8–9 a governorate code 01–27
// or 88 (born abroad).
function validEgyptianNationalId(id) {
  if (!/^\d{14}$/.test(id)) return false;
  const century = id[0] === '2' ? 1900 : id[0] === '3' ? 2000 : null;
  if (century == null) return false;
  const yy = Number(id.slice(1, 3)), mm = Number(id.slice(3, 5)), dd = Number(id.slice(5, 7));
  if (mm < 1 || mm > 12 || dd < 1) return false;
  if (dd > new Date(century + yy, mm, 0).getDate()) return false;
  const gov = Number(id.slice(7, 9));
  return (gov >= 1 && gov <= 27) || gov === 88;
}
// v2.1.16 (audit A10, step 6) — licence NUMBER format check.
// This is a FORMAT check only, NOT a registry verification: no
// Nursing Syndicate / Ministry of Health / Medical Syndicate lookup
// exists in this codebase, and no published licence-number pattern
// for Egyptian nursing / medical / physiotherapy licences was found
// (web search 10 Dec 2026: the Ministry/Syndicate registers
// practitioners but publishes no number format to validate against).
// So the number itself is only checked for shape, and the REAL check
// is the uploaded licence DOCUMENT, read and verified by an admin
// before activation (licenceDocumentVerified below + POST
// /admin/providers/:id/documents/:docId/verify). Rules (interim,
// conservative — a real format per profession replaces them once the
// regulator's pattern is confirmed):
//   - at least 6 characters, letters/digits plus '-' or '/' only;
//   - not a single repeated character (e.g. '111111', 'AAAAAA');
//   - no digit run of 6+ that is strictly sequential ascending or
//     descending (e.g. '123456', '987654'). Shorter runs are allowed:
//     real test fixtures such as 'LIC-98765' (5-digit run) pass.
function validLicenceNoFormat(licenseNo) {
  const v = String(licenseNo || '').trim();
  if (v.length < 6) return false;
  if (!/^[A-Za-z0-9][A-Za-z0-9/-]*$/.test(v)) return false;
  const core = v.replace(/[-/]/g, '');
  if (core.length < 2) return false;
  if ([...core].every((ch) => ch === core[0])) return false;
  for (const run of (v.match(/\d+/g) || [])) {
    if (run.length < 6) continue;
    let asc = true, desc = true;
    for (let i = 1; i < run.length; i++) {
      const d = Number(run[i]) - Number(run[i - 1]);
      if (d !== 1) asc = false;
      if (d !== -1) desc = false;
    }
    if (asc || desc) return false;
  }
  return true;
}
// v2.1.16 (audit A10/B13, step 6) — is the provider's licence document
// ADMIN-VERIFIED? True only when the provider record carries the
// verification stamp AND the stamped document is still on the record,
// kind 'licence', and still marked verified. The stamp is written by
// POST /admin/providers/:id/documents/:docId/verify after the admin
// reads the uploaded file; un-verifying the document clears it.
function licenceDocumentVerified(p) {
  if (!p || p.licenseDocumentVerified !== true || !p.licenseDocumentId) return false;
  return (p.documents || []).some((d) => d.id === p.licenseDocumentId && d.kind === 'licence' && d.verified === true);
}
function identityDocumentVerified(p) {
  if (!p || p.identityVerified !== true || !p.identityDocumentId) return false;
  return (p.documents || []).some((d) => d.id === p.identityDocumentId && d.kind === 'id' && d.verified === true);
}
// v2.1.16 (audit B13, step 6) — shared second-approval application of
// a pending doctor/physio role change. Caller must have checked the
// pending record exists, the approver differs from the requester, the
// licence document is still verified for the target profession, and
// (for doctors) a listed specialty is on the record or supplied.
// Applies the role, clears the pending record, recomputes points and
// audit-logs the PRIOR role (from/to/requestedBy/approvedBy).
function applyPendingRoleChange(p, approvedBy, specialty) {
  const pending = p.pendingRoleChange || {};
  const from = p.role;
  const to = pending.to;
  p.role = to;
  p.providerType = to;
  if (to === 'doctor' && specialty) {
    p.specialty = specialty;
    p.cv = { ...(p.cv || {}), specialty };
  }
  p.pendingRoleChange = null;
  recomputeProviderPoints(p);
  refreshCvEvaluation(p);
  store.audit('admin.role_changed', 'admin', { providerId: p.id, from, to, requestedBy: pending.requestedBy || null, approvedBy });
  store.save();
  return { from, to };
}
// The admin identity the role-change flow records. The app has ONE
// shared admin session (a single ADMIN_PIN → one admin JWT; see
// auth.js requireAdmin), so there are no separate admin accounts to
// tell apart by credential. The two-step control therefore
// distinguishes the two admins by the DECLARED admin name each one
// types (requestedBy / approvedBy), recorded in the audit log — a
// procedural four-eyes check, not a cryptographic separation.
function adminLabel(req) {
  const v = String(req.body?.adminName || req.body?.requestedBy || req.body?.approvedBy || '').trim().slice(0, 120);
  return v || 'admin';
}
// Uniqueness across providers. Hashes are salted, so comparison goes
// through matchesSaltedHash (legacy plain-sha256 hashes are handled by
// the same helper). `exceptId` excludes the provider's own record, so a
// re-registration is not blocked by its own previous values.
function duplicateNationalId(nationalId, exceptId) {
  return Object.values(store.data.providers).some((x) => x.id !== exceptId && x.nationalIdHash && matchesSaltedHash(nationalId, x.nationalIdHash));
}
function duplicateLicense(licenseNo, exceptId) {
  return Object.values(store.data.providers).some((x) => x.id !== exceptId && x.licenseHash && matchesSaltedHash(licenseNo, x.licenseHash));
}
router.post('/providers/register', requireAuth, (req, res) => handleProviderRegister(req, res, null));
// v2.1.15 (owner decision 29 Nov 2026) — "Join as a doctor" button on the
// doctors page: doctors register through THIS dedicated endpoint, never
// through the general provider field (which no longer offers 'doctor').
// The endpoint forces providerType 'doctor' whatever the client sends;
// every other gate is identical to the general path (terms, ATS gates,
// interview, admin approval, points/tiers).
router.post('/providers/register-doctor', requireAuth, (req, res) => handleProviderRegister(req, res, 'doctor'));
// Shared core for both registration entry points. forcedType null means
// "take the type from the body" (general path); a value forces that type
// (doctor-join path).
function handleProviderRegister(req, res, forcedType) {
  const b = normalizeBookingBody(req.body);
  const existing = store.getProviderByPhone(req.user.phone);
  // v2.1.13 (H16): a REJECTED application may re-register — the record
  // is reset to pending and the submitted fields updated, but the
  // interview record is KEPT (no interview re-take is needed).
  const reregistering = existing && existing.status === 'rejected';
  if (existing && !reregistering) {
    return res.status(409).json({ error: 'conflict', message: 'This phone is already registered as a provider.' });
  }
  // v2.0.8 — Terms & Conditions (incl. the non-circumvention clause)
  // must be accepted with the current version before registration.
  if (!termsAccepted(req.body)) return termsError(res);
  // v2.1.13 (M19): the body claim is not enough — the SERVER must hold
  // a terms record for this phone (recorded by POST /api/me/terms, or
  // by /auth/register). A client that only claims acceptance is refused.
  const userRec = store.data.users[req.user.phone];
  if (!userRec || userRec.termsAcceptedVersion !== config.termsVersion) {
    return bad(res, 400, 'Terms & Conditions must be accepted in the app first (POST /api/me/terms) before registering as a provider.');
  }
  if (!b.name || typeof b.name !== 'string') return bad(res, 400, 'name required.');
  if (b.name.trim().length < 2) return bad(res, 400, 'name must be at least 2 characters.'); // v2.1.13 (L10)
  if (b.name.length > 120) return bad(res, 400, 'name is too long (max 120 characters).');
  // v2.1.1: providerType is validated against an allowlist; role is
  // provisional until admin verification sets the verified role.
  // v2.1.15 (owner decision 29 Nov 2026): 'doctor' is NOT on the public
  // list any more — doctors have their own tile/page since v2.1.14 and
  // register only via POST /api/providers/register-doctor (the "Join as
  // a doctor" button on the doctors page) or through the admin. The
  // admin role-update endpoint keeps 'doctor' for existing/admin-set
  // records (see §5816), and the interview bank, package-level gates
  // and accept gates still understand the type.
  const providerType = forcedType || (b.providerType || b.role);
  const allowedTypes = forcedType ? [forcedType] : ['assistant', 'nurse', 'physio'];
  if (!allowedTypes.includes(providerType)) return bad(res, 400, `providerType must be one of: ${allowedTypes.join(', ')}. Doctors register via the "Join as a doctor" button on the doctors page.`);
  if (isReservedId(String(providerType))) return bad(res, 400, 'Invalid providerType.');
  const nationalId = String(b.nationalId || '');
  const licenseNo = String(b.licenseNo || '');
  if (!validEgyptianNationalId(nationalId)) return bad(res, 400, 'nationalId must be a valid Egyptian national ID (14 digits: first digit 2 or 3, valid birthdate, governorate code 01–27 or 88).');
  // v2.1.16 (audit A10, step 6): the licence number is FORMAT-checked
  // only (>= 6 chars, letters/digits + '-'/'/', no repeated character
  // or long sequential digit run — see validLicenceNoFormat). This is
  // NOT a registry verification: no syndicate/ministry lookup exists.
  // The real check is the uploaded licence document, admin-verified
  // before activation (licenceDocumentVerified).
  if (!validLicenceNoFormat(licenseNo)) return bad(res, 400, 'licenseNo must be at least 6 characters (letters/digits, - or / only), not a repeated character or sequential digits. The licence document itself is verified by an admin before activation.');
  // v2.1.14 — ATS hard gates (owner-approved 29 Nov 2026): the
  // application is AUTO-REJECTED when any gate fails — qualification,
  // licence, valid national ID, >=1 certificate. The 400 names the
  // failed gates (error ats_gate_failed) so the client shows them.
  // (National ID / licence failures above are the same gates in their
  // older error shape; the qualification + certificate gates are new.)
  const qualification = String(b.qualification || (b.cv && b.cv.qualification) || '').trim();
  // v2.1.15 — doctor-join only: the doctor's specialty (GP / cardiology /
  // ...) is optional, stored on the CV so the admin sees it at review.
  // The general path sends none, so this stays null there.
  // v2.1.16 (audit A10, step 6): SUPERSEDES the above — the specialty
  // is now MANDATORY for doctors and must be one of
  // catalog.DOCTOR_SPECIALTIES (a real specialty name, not free text).
  // The admin confirms it again at verification time; a doctor record
  // without a listed specialty can never be activated.
  const specialty = String(b.specialty || '').trim().slice(0, 120);
  if (providerType === 'doctor' && !cat.DOCTOR_SPECIALTIES.includes(specialty)) {
    return bad(res, 400, `specialty is required for doctors and must be one of: ${cat.DOCTOR_SPECIALTIES.join(', ')}.`);
  }
  const gateFailed = [];
  if (!qualification || qualification.length < 2) gateFailed.push({ gate: 'qualification', message: 'Nursing qualification is required.' });
  // v2.1.16 (ATS certificate-upload fix) — a certificate counts ONLY
  // as a genuinely UPLOADED document: the client uploads each file
  // on selection (POST /api/me/documents, kind 'certificate', patient
  // token) and submits the returned document ids here. A metadata
  // filename with no uploaded file behind it NEVER passes — that was
  // the v2.1.15 bug (names shown as "previously selected" while the
  // file input was empty at submit). Re-registration also counts the
  // existing record's own uploaded certificate documents.
  const certDocIds = Array.isArray(req.body?.certificateDocumentIds) ? req.body.certificateDocumentIds.map((x) => String(x)).filter(Boolean) : [];
  const userDocs = (userRec && Array.isArray(userRec.documents)) ? userRec.documents : [];
  const matchedCertDocs = certDocIds.map((id) => userDocs.find((d) => d.id === id && d.kind === 'certificate')).filter(Boolean);
  const existingCertDocs = reregistering ? ((existing.documents || []).filter((d) => d.kind === 'certificate')) : [];
  const certCount = matchedCertDocs.length + existingCertDocs.length;
  if (certCount < 1) gateFailed.push({ gate: 'certificate', message: 'At least one certificate is required.' });
  if (gateFailed.length) return res.status(400).json({ error: 'ats_gate_failed', message: 'This application does not pass the automatic ATS screening: ' + gateFailed.map((g) => g.message).join(' '), failedGates: gateFailed });
  // v2.1.13 (H17): a national ID / licence may belong to ONE provider.
  if (duplicateNationalId(nationalId, reregistering ? existing.id : null)) return res.status(409).json({ error: 'conflict', message: 'This national ID is already registered to another provider.' });
  if (duplicateLicense(licenseNo, reregistering ? existing.id : null)) return res.status(409).json({ error: 'conflict', message: 'This licence number is already registered to another provider.' });
  // v2.1.16 (ATS certificate-upload fix) — certificates are built
  // ONLY from genuinely uploaded documents (matchedCertDocs, moved
  // onto the provider record below) — never from the body's metadata
  // names. On re-registration the existing entries are kept as-is
  // (including any admin verification) and only newly uploaded
  // documents are added. The REAL files feed the algorithmic CV
  // evaluation (refreshCvEvaluation at the end of this handler).
  // Courses stay metadata at registration ({name, verified:false}
  // until admin verifies them). v2.1.14: an optional expiresAt per
  // entry (ISO date) — an expired credential stops counting toward
  // points until renewed (see points.js freshness).
  const certEntry = (c) => {
    if (typeof c === 'string') return { name: String(c).slice(0, 200), verified: false };
    const e = { name: String(c.name || '').slice(0, 200), verified: false };
    if (c.expiresAt && Number.isFinite(new Date(c.expiresAt).getTime())) e.expiresAt = new Date(c.expiresAt).toISOString();
    return e;
  };
  const baseCerts = reregistering
    ? (existing.certificates || []).map((c) => (typeof c === 'string' ? { name: String(c).slice(0, 200), verified: false } : { ...c, name: String(c.name || '').slice(0, 200) })).filter((c) => c.name)
    : [];
  const newCertNames = matchedCertDocs.map((d) => String(d.name || '').slice(0, 200)).filter(Boolean);
  const certificates = [
    ...baseCerts,
    ...newCertNames.filter((n) => !baseCerts.some((c) => c.name === n)).map((n) => ({ name: n, verified: false })),
  ].slice(0, 20);
  const courses = Array.isArray(b.courses)
    ? b.courses.map(certEntry).filter((c) => c.name).slice(0, 20)
    : [];
  const extraLanguages = Array.isArray(b.extraLanguages)
    ? b.extraLanguages.filter((l) => l && l.language).map((l) => ({ language: String(l.language).toLowerCase().slice(0, 5), certified: l.certified === true })).slice(0, 5)
    : [];
  const claimedLanguages = [...new Set([
    ...(Array.isArray(b.claimedLanguages) ? b.claimedLanguages : []),
    ...(Array.isArray(b.extraLanguages) ? b.extraLanguages : []),
    ...(Array.isArray(b.languageCertificates) ? b.languageCertificates : []),
  ].map((l) => (typeof l === 'string' ? l : (l && l.language) || '')).filter(Boolean).map((l) => String(l).toLowerCase().slice(0, 10)))].slice(0, 7);
  const languageCertificates = Array.isArray(b.languageCertificates)
    ? b.languageCertificates.filter((l) => l && l.language).map((l) => ({ language: String(l.language).toLowerCase().slice(0, 10), certificateName: String(l.certificateName || l.name || '').slice(0, 200), verified: false })).slice(0, 5)
    : extraLanguages.filter((l) => l.certified).map((l) => ({ language: l.language, certificateName: '', verified: false }));
  if (reregistering) {
    // v2.1.13 (H16): reset to pending, update the submitted fields,
    // clear the rejection — but KEEP the interview record
    // (store.data.interviews + interviewStatus/Score/Points), the
    // joined date and the points history.
    if (b.city == null) return bad(res, 400, "city must be 'el-quseir' or 'hurghada'.");
    Object.assign(existing, {
      name: b.name.trim().slice(0, 120), role: providerType, providerType,
      city: b.city, // v2.1.14 (item 11) — provider's city; radar + lists filter by it
      status: 'pending', rejectionReason: null, rejectedAt: null,
      nationalIdHash: saltedSha256(nationalId), nationalIdLast4: nationalId.slice(-4),
      licenseHash: saltedSha256(licenseNo), licenseLast4: licenseNo.slice(-4),
      certificates, courses, languageCertificates, extraLanguages, claimedLanguages,
      qualification, cv: { ...(existing.cv || {}), qualification, specialty: specialty || (existing.cv && existing.cv.specialty) || null },
      specialty: specialty || existing.specialty || (existing.cv && existing.cv.specialty) || null,
      termsAcceptedVersion: config.termsVersion, termsAcceptedAt: nowIso(),
      lastReevaluatedAt: nowIso(), // v2.1.14: new application restarts the 6-month clock
    });
    // v2.1.16 (ATS certificate-upload fix) — newly uploaded certificate
    // documents move from the user record onto the provider record.
    if (matchedCertDocs.length) {
      existing.documents = [...(existing.documents || []).filter((d) => !matchedCertDocs.some((m) => m.id === d.id)), ...matchedCertDocs];
      if (userRec) userRec.documents = (userRec.documents || []).filter((d) => !matchedCertDocs.some((m) => m.id === d.id));
    }
    recordTermsAcceptance(req.user.phone);
    recomputeProviderPoints(existing);
    existing.atsGates = atsGateCheck(existing);
    refreshCvEvaluation(existing);
    store.audit('provider.reregistered', req.user.phone, { providerId: existing.id, role: providerType, providerType });
    store.save();
    notifyAdmin({
      type: 'provider_application', titleAr: 'طلب تسجيل مقدم خدمة جديد',
      titleEn: 'New provider application',
      bodyAr: `${existing.name} — ${providerType} (إعادة تسجيل)`,
      bodyEn: `${existing.name} — ${providerType} (re-registration)`,
      data: { providerId: existing.id },
    });
    const { refreshTtlDays, authMethod } = authMethodForPhone(req.user.phone);
    const tokens = issueTokens({ phone: req.user.phone, role: 'provider', providerId: existing.id }, undefined, { refreshTtlDays, authMethod });
    return res.status(200).json({ ...store.publicProvider(existing, { self: true, points: existing.points }), next: 'Take the 36-question interview: POST /api/providers/interview/start', tokens: { ...tokens, token: tokens.accessToken, role: 'provider', providerId: existing.id, phone: req.user.phone, authMethod } });
  }
  const id = newId('prov');
  // v2.1.14 (item 11): the provider registers in a city; an unknown
  // city is rejected (normalizeBookingBody already defaulted a missing
  // city to El Quseir, so only an explicit unknown value reaches null).
  if (b.city == null) return bad(res, 400, "city must be 'el-quseir' or 'hurghada'.");
  const p = {
    id, demo: false, phone: req.user.phone, name: b.name.trim().slice(0, 120), role: providerType, providerType,
    city: b.city, // v2.1.14 (item 11)
    tier: 'Starter', status: 'pending',
    termsAcceptedVersion: config.termsVersion, termsAcceptedAt: nowIso(),
    warnings: [], suspended: false, suspendedUntil: null, suspendedReason: null, permanentBan: false,
    // v2.1.1 (M18): salted sha256; only last4 ever leaves the server.
    nationalIdHash: saltedSha256(nationalId), nationalIdLast4: nationalId.slice(-4),
    licenseHash: saltedSha256(licenseNo), licenseLast4: licenseNo.slice(-4),
    certificates, courses, languageCertificates, extraLanguages, claimedLanguages,
    // v2.1.14 — ATS CV (structured): the qualification is a hard gate
    // at registration; the rest of the CV is filled in the provider's
    // CV form (POST /api/providers/me/cv) and feeds completeness.
    qualification, cv: { qualification, specialty: specialty || null, experienceYears: null, workplace: null, summary: null, languages: claimedLanguages.slice() },
    // v2.1.16 (audit A10, step 6): doctor specialty on the record
    // itself (publicProvider reads it); null for non-doctors.
    specialty: specialty || null,
    // v2.1.16 (audit A10/B15, step 6): licence / identity document
    // verification state. All start unverified; only the admin
    // document-verify endpoint sets them, after reading the file.
    // licenseVerifiedBy is always 'admin-document-review' — a human
    // admin reading the document, NOT a registry lookup.
    identityVerified: false, identityVerifiedBy: null, identityVerifiedAt: null, identityDocumentId: null,
    licenseDocumentVerified: false, licenseVerifiedBy: null, licenseVerifiedAt: null, licenseDocumentId: null, licenseVerifiedProfession: null,
    pendingRoleChange: null,
    atsGates: null,
    // v2.1.14 — the 6-month periodic re-evaluation clock starts at
    // registration (the provider IS evaluated here: points are computed
    // just below). Without this stamp the first sweep would treat the
    // provider as overdue and re-evaluate immediately — wiping any
    // manual tier the admin set minutes earlier (e.g. Elite for a
    // launch-face nurse). Pre-v2.1.14 records keep null and get their
    // one-time catch-up evaluation on the first sweep.
    lastReevaluatedAt: nowIso(),
    languageBadges: {}, languageTests: {}, documents: matchedCertDocs, cvEvaluation: null,
    verifiedCertificates: 0, // +5 points each (max 20) — set by admin certificate review
    interviewStatus: 'not_started', interviewScore: null, interviewPoints: 0,
    // v2.1.16 (audit B15, step 6): the interview is UNPROCTORED — an
    // in-app multiple-choice test with no identity check or proctor.
    // Always false; recorded with the interview result (submit) and
    // surfaced in the admin view so it is never mistaken for a
    // proctored exam.
    interviewProctored: false,
    interviewEnglishCorrect: null, interviewEnglishTotal: null,
    ratingAvg: null, completedVisits: 0, casesByWeek: {},
    joinedAt: nowIso(), createdAt: nowIso(),
    redFlagCount: 0, redFlagApprovalRequired: false, redFlagRetakeAllowed: false, canRetakeAt: null,
    buddyId: null, stayBonusPaid: false,
  };
  store.data.providers[id] = p;
  store.data.providersByPhone[req.user.phone] = id;
  // v2.1.16 (ATS certificate-upload fix) — the uploaded certificate
  // documents now live on the provider record; drop them from the
  // user record so they are not counted twice.
  if (matchedCertDocs.length && userRec) userRec.documents = (userRec.documents || []).filter((d) => !matchedCertDocs.some((m) => m.id === d.id));
  recordTermsAcceptance(req.user.phone);
  recomputeProviderPoints(p);
  p.atsGates = atsGateCheck(p);
  refreshCvEvaluation(p);
  store.audit('provider.registered', req.user.phone, { providerId: id, role: providerType, providerType });
  store.save();
  // v2.1.13 (H10): a new provider application reaches the ADMIN too.
  notifyAdmin({
    type: 'provider_application', titleAr: 'طلب تسجيل مقدم خدمة جديد',
    titleEn: 'New provider application',
    bodyAr: `${p.name} — ${providerType}`,
    bodyEn: `${p.name} — ${providerType}`,
    data: { providerId: id },
  });
  // v2.1.8 — return fresh provider-role tokens with the response, so
  // the client switches to the provider role WITHOUT re-logging in
  // (re-login would need the password the client does not store).
  // The new tokens keep the phone's current authMethod + refresh TTL.
  const { refreshTtlDays, authMethod } = authMethodForPhone(req.user.phone);
  const tokens = issueTokens({ phone: req.user.phone, role: 'provider', providerId: id }, undefined, { refreshTtlDays, authMethod });
  res.status(201).json({ ...store.publicProvider(p, { self: true, points: p.points }), next: 'Take the 36-question interview: POST /api/providers/interview/start', tokens: { ...tokens, token: tokens.accessToken, role: 'provider', providerId: id, phone: req.user.phone, authMethod } });
}

router.get('/providers/me', requireAuth, requireRole('provider'), (req, res) => {
  const p = store.data.providers[req.user.providerId];
  if (!p) return res.status(404).json({ error: 'not_found', message: 'Provider record not found.' });
  res.json(store.publicProvider(p, { self: true, points: recomputeProviderPoints(p, { auditTier: false }) }));
});

// v2.1.14 — ATS CV: the structured CV form (the CV itself is ATS-
// compatible by construction). The provider fills/updates it; the
// server validates, stores it on the record, recomputes points +
// ATS gates, and refreshes the algorithmic evaluation. Uploaded files
// stay as EVIDENCE (POST /api/me/documents) — the CV fields are the
// structured data the filter reads.
router.post('/providers/me/cv', requireAuth, requireRole('provider'), (req, res) => {
  const p = store.data.providers[req.user.providerId];
  if (!p) return res.status(404).json({ error: 'not_found', message: 'Provider record not found.' });
  const b = req.body || {};
  const cv = { ...(p.cv || {}) };
  if (b.qualification != null) {
    const q = String(b.qualification).trim().slice(0, 120);
    if (q.length < 2) return bad(res, 400, 'qualification must be at least 2 characters.');
    cv.qualification = q; p.qualification = q;
  }
  if (b.experienceYears != null) {
    const n = Number(b.experienceYears);
    if (!Number.isFinite(n) || n < 0 || n > 60) return bad(res, 400, 'experienceYears must be 0–60.');
    cv.experienceYears = Math.floor(n);
  }
  if (b.workplace != null) cv.workplace = String(b.workplace).trim().slice(0, 200) || null;
  if (b.summary != null) cv.summary = String(b.summary).trim().slice(0, 1000) || null;
  if (b.languages != null) {
    if (!Array.isArray(b.languages)) return bad(res, 400, 'languages must be an array.');
    cv.languages = [...new Set(b.languages.map((l) => String(l).toLowerCase().slice(0, 10)).filter(Boolean))].slice(0, 7);
  }
  p.cv = cv;
  p.atsGates = atsGateCheck(p);
  recomputeProviderPoints(p);
  refreshCvEvaluation(p);
  store.audit('provider.cv_updated', p.id, { qualification: !!cv.qualification, experienceYears: cv.experienceYears ?? null });
  store.save();
  res.json(store.publicProvider(p, { self: true, points: p.points }));
});

// v2.1.14 — the provider's own bag(s): active bag + history. The
// admin manages bags from the admin panel (issue / return / forfeit).
router.get('/providers/bag', requireAuth, requireRole('provider'), (req, res) => {
  const pid = req.user.providerId;
  const bags = (store.data.bags || []).filter((b) => b.providerId === pid).slice().reverse().map(publicBag);
  res.json({ bags, active: bags.find((b) => b.status === 'active') || null });
});

router.get('/providers/radar', requireAuth, requireRole('provider'), (req, res) => {
  const p = store.data.providers[req.user.providerId];
  if (!p) return res.status(404).json({ error: 'not_found', message: 'Provider record not found.' });
  if (p.interviewStatus !== 'passed') {
    return res.status(403).json({ error: 'forbidden', message: 'Pass the interview first — radar is locked until interviewStatus=passed.' });
  }
  // v2.1.1 (audit #11): radar requires admin-verified status, not just
  // an interview pass.
  if (p.status !== 'verified') {
    return res.status(403).json({ error: 'forbidden', message: 'Admin document verification is required before radar access (status=verified).' });
  }
  // v2.0.8 — a suspended / banned provider sees no radar at all.
  const blocked = providerBlocked(p);
  if (blocked) return res.status(403).json({ error: 'forbidden', message: blocked });
  // v2.0.8 — maxKm is capped at 35 (the auto-pricing limit); the radar
  // returns MINIMAL items only (store.radarBooking): no patient phone,
  // name, address, contact, notes, triage or insurer data.
  const maxKm = Math.min(35, Number(req.query.maxKm) || 35);
  const nowMs = Date.now();
  const held = Object.values(store.data.bookings)
    .filter((b) => b.status === 'held' && !b.providerId && (b.distanceKm ?? 99) <= maxKm
      // v2.1.14 (item 11) — a provider sees only their own city's bookings.
      && (b.city || 'el-quseir') === (p.city || 'el-quseir')
      // v2.1.0 — high-risk tier: nursing assistants never see high-risk
      // bookings on the radar (they cannot accept them — enforced at
      // accept time too). Nurses and doctors see everything.
      && !(p.providerType === 'assistant' && cat.isHighRiskService(b.serviceCode))
      // v2.1.13 (nurse-only): cannula + IV fluids are nurse-only —
      // assistants never see them on the radar either. v2.1.16
      // (audit B4/A12): cannula-only and tourist IV fluids too.
      && !(p.providerType === 'assistant' && cat.isNurseOnlyService(b.serviceCode))
      // v2.1.1 — physio-category services ONLY to providerType 'physio'.
      && !(b.category === 'physio' && p.providerType !== 'physio')
      // v2.1.16 (audit A1/A12) — doctor-only services (GP / specialist /
      // video / tourist doctor) are hidden from everyone but doctors.
      && !(cat.isDoctorOnlyService(b.serviceCode) && p.providerType !== 'doctor')
      // v2.1.2 — tourist bookings ONLY to providers who passed the
      // in-app test for THAT booking's language (interview passed +
      // test passed) and are not English-blocked. A certificate alone
      // no longer grants the badge (supersedes v2.1.1).
      && !(b.kind === 'tourist' && (!touristCompatibleFor(p, b.language) || englishBlocked(p)))
      // v2.1.2 — a booking whose receipt photo is still under admin
      // review cannot be accepted yet, so it stays off the radar too.
      // v2.1.6 (C6): an online booking with NO receipt at all is also
      // hidden (it cannot exist after the creation fix, but older data
      // and direct API calls must stay blocked).
      && !receiptBlocked(b)
      // v2.1.1 — Elite early access: bookings created <30 min ago are
      // visible ONLY to Elite providers; everyone else sees them after
      // 30 minutes.
      && !(nowMs - new Date(b.createdAt).getTime() < 30 * 60 * 1000 && p.tier !== 'Elite'))
    .sort((a, b) => {
      // Preferred bookings first, then nearest.
      const aPref = a.preferredProviderId === p.id ? 0 : 1;
      const bPref = b.preferredProviderId === p.id ? 0 : 1;
      if (aPref !== bPref) return aPref - bPref;
      return (a.distanceKm ?? 99) - (b.distanceKm ?? 99);
    })
    .map((b) => store.radarBooking(b, {
      eliteEarly: nowMs - new Date(b.createdAt).getTime() < 30 * 60 * 1000,
      preferredForYou: b.preferredProviderId === p.id,
    }));
  res.json({ providerId: p.id, tier: p.tier, pending: held });
});

router.post('/bookings/:id/accept', requireAuth, requireRole('provider'), (req, res) => {
  const b = loadBooking(req, res);
  if (!b) return;
  if (isReservedId(req.params.id)) return res.status(400).json({ error: 'validation_error', message: 'Invalid identifier.' });
  const p = store.data.providers[req.user.providerId];
  if (!p || p.interviewStatus !== 'passed') {
    return res.status(403).json({ error: 'forbidden', message: 'Pass the interview first.' });
  }
  // v2.1.1 (audit #11): accept requires admin-verified status.
  if (p.status !== 'verified') {
    return res.status(403).json({ error: 'forbidden', message: 'Admin document verification is required before accepting work (status=verified).' });
  }
  // v2.1.2 — defense in depth: tourist bookings need the in-app test
  // for this booking's language (interview passed + test passed) and a
  // non-blocked English check; physio services need a physio provider.
  if (b.kind === 'tourist' && (!touristCompatibleFor(p, b.language) || englishBlocked(p))) {
    return res.status(403).json({ error: 'forbidden', message: `Tourist bookings in ${b.language || 'en'} require the in-app ${(b.language || 'en').toUpperCase()} language test (interview passed + test passed).` });
  }
  // v2.1.2 — a receipt photo under admin review blocks acceptance
  // until the admin confirms or rejects it. v2.1.6 (C6): an online
  // booking with NO receipt at all is blocked the same way.
  if (receiptBlocked(b)) {
    const rec = b.receipt;
    const msg = receiptPending(b)
      ? 'This booking has a receipt photo under admin review — it cannot be accepted until the admin confirms or rejects the receipt.'
      : (rec && rec.status === 'rejected'
        ? 'The receipt photo for this booking was rejected by the admin — it cannot be accepted until the patient uploads a new receipt.'
        : 'This booking has an online payment with no receipt photo — it cannot be accepted until the patient uploads a receipt.');
    return res.status(403).json({ error: 'receipt_pending_review', message: msg });
  }
  if (b.category === 'physio' && p.providerType !== 'physio') {
    return res.status(403).json({ error: 'forbidden', message: 'Physiotherapy services can only be accepted by a physiotherapy specialist.' });
  }
  // v2.1.16 (audit A1/A12) — doctor-only services: only a doctor may
  // accept a GP / specialist / video / tourist-doctor booking.
  if (cat.isDoctorOnlyService(b.serviceCode) && p.providerType !== 'doctor') {
    return res.status(403).json({ error: 'forbidden', message: 'Doctor services can only be accepted by a doctor.' });
  }
  // v2.1.14 (item 11) — a provider accepts only bookings in their own
  // city (the radar hides other cities; this is the server-side gate).
  if ((b.city || 'el-quseir') !== (p.city || 'el-quseir')) {
    return res.status(403).json({ error: 'forbidden', message: 'This booking is in another city.' });
  }
  // v2.0.8 — a suspended / banned provider cannot accept work.
  const blocked = providerBlocked(p);
  if (blocked) return res.status(403).json({ error: 'forbidden', message: blocked });
  // v2.1.13 (nurse-only): cannula + IV fluids are for nurses (or
  // doctors) only — assistants cannot accept them, enforced here and
  // hidden from them on the radar. v2.1.16 (audit B4/A12): cannula-only
  // and tourist IV fluids are nurse-only too (see NURSE_ONLY_SERVICES).
  if (cat.isNurseOnlyService(b.serviceCode)) {
    if (p.role !== 'nurse' && p.role !== 'doctor') {
      return res.status(403).json({ error: 'forbidden', message: 'This service can only be accepted by a verified nurse (or doctor). Nursing assistants cannot take this booking.' });
    }
  }
  // v2.1.0 — high-risk tier (owner refinement 26 Nov 2026): only VERIFIED
  // nurses (or doctors) may accept high-risk bookings. Nursing assistants
  // cannot — enforced here, and the radar hides these bookings from them.
  if (cat.isHighRiskService(b.serviceCode)) {
    if (p.role !== 'nurse' && p.role !== 'doctor') {
      return res.status(403).json({ error: 'forbidden', message: 'High-risk services can only be accepted by a verified nurse (or doctor). Nursing assistants cannot take these bookings.' });
    }
    if (p.status !== 'verified') {
      return res.status(403).json({ error: 'forbidden', message: 'High-risk services can only be accepted after admin document verification (status=verified).' });
    }
  }
  if (b.status !== 'held' || b.providerId) return bad(res, 409, `Booking cannot be accepted while status is ${b.status}.`);
  b.providerId = p.id;
  // v2.0.9 — commission is locked at accept time. An active promo month
  // overrides the tier rate (e.g. 0%); otherwise the VOLUME-STEPPED rate
  // applies (v2.1.14: launch 30/25/20 at the current band — packages
  // never use this, they pay the fixed 15/12/8). Already-accepted
  // bookings keep the commissionPct they locked in.
  const promoNow = activePromo();
  b.commissionPct = promoNow ? promoNow.commissionPct : effectiveCommissionPct(p.tier);
  b.promoCommissionPct = promoNow ? promoNow.commissionPct : null;
  b.commissionTier = p.tier;
  // v2.1.4 — launch-month shift offer is locked at accept time, exactly
  // like the commission: only single shift12/shift24 bookings accepted
  // while the offer is active get the 700/1,200 reference. Packages,
  // elderly shifts and every other service never get it. The reference
  // total = amount paid with the base price swapped for its reference
  // (distance fee unchanged). The ESTIMATED share uses the reference so
  // the wallet shows the topped-up pending amount before release.
  const offerNow = activeLaunchOffer();
  const offerRef = offerNow ? launchOfferReferenceFor(b) : null;
  if (offerRef != null) {
    b.launchOffer = { active: true, referenceEgp: offerRef, referenceBaseEgp: cat.LAUNCH_OFFER_REFERENCE[b.serviceCode], topupEgp: offerRef - b.amountEgp, setAt: offerNow.setAt || null };
  } else {
    b.launchOffer = null;
  }
  // v2.1.1 (audit M7): ESTIMATED provider share at accept time, so the
  // wallet shows a pending amount before release. Computed with the
  // SAME formula releaseBooking uses (sharesFor, v2.1.13 M33) so the
  // estimate and the release always agree.
  b.estimatedProviderShareEgp = sharesFor(b, b.commissionPct).providerShareEgp;
  b.status = 'accepted';
  b.acceptedAt = nowIso();
  store.audit('booking.accepted', req.user.phone, { bookingId: b.id, providerId: p.id, commissionPct: b.commissionPct, promoApplied: !!promoNow, launchOfferApplied: offerRef != null, launchOfferReferenceEgp: offerRef });
  store.save();
  // v2.1.0 — notify the patient (critical: booking accepted). Fire and
  // forget — the in-app record is written synchronously inside notifyUser;
  // push/SMS delivery must never block the response.
  notify.notifyUser(b.patientPhone, {
    type: 'booking_accepted', critical: true,
    titleAr: 'تم قبول حجزك', titleEn: 'Your booking was accepted',
    bodyAr: 'قبل مقدم الخدمة حجزك، وهو في الطريق إليك. تابع وصوله من التطبيق.',
    bodyEn: 'Your booking was accepted — your provider is on the way. Track the visit in the app.',
    data: { bookingId: b.id },
    validUntilMs: Date.now() + 6 * 60 * 60 * 1000,
  }).catch((e) => console.error('[notify] booking.accepted:', e.message));
  res.json(pubBooking(req, b, { includePaymentNumber: true }));
});

// v2.1.0 — provider marks themselves en route (after acceptance, before
// the visit). The patient gets a critical notification (in-app + push,
// SMS fallback when push cannot reach them). Does not change the
// settlement ledger, status, or any window — it only stamps enRouteAt.
router.post('/bookings/:id/en-route', requireAuth, requireRole('provider'), (req, res) => {
  const b = loadBooking(req, res);
  if (!b) return;
  if (b.providerId !== req.user.providerId) return res.status(403).json({ error: 'forbidden', message: 'Not your booking.' });
  if (b.status !== 'accepted') return bad(res, 409, `Cannot mark en route while status is ${b.status}.`);
  b.enRouteAt = nowIso();
  store.audit('booking.en_route', req.user.phone, { bookingId: b.id });
  store.save();
  notify.notifyUser(b.patientPhone, {
    type: 'provider_en_route', critical: true,
    titleAr: 'مقدم الخدمة في الطريق', titleEn: 'Your provider is on the way',
    bodyAr: 'مقدم الخدمة في الطريق إليك الآن. تابع وصوله من التطبيق.',
    bodyEn: 'Your provider is on the way to you now. Track their arrival in the app.',
    data: { bookingId: b.id },
    validUntilMs: Date.now() + 2 * 60 * 60 * 1000,
  }).catch((e) => console.error('[notify] booking.en_route:', e.message));
  res.json(pubBooking(req, b, { includePaymentNumber: true }));
});

router.post('/bookings/:id/vitals', requireAuth, requireRole('provider'), (req, res) => {
  const b = loadBooking(req, res);
  if (!b) return;
  if (b.providerId !== req.user.providerId) return res.status(403).json({ error: 'forbidden', message: 'Not your booking.' });
  const blockedVitals = providerBlocked(store.data.providers[req.user.providerId]);
  if (blockedVitals) return res.status(403).json({ error: 'forbidden', message: blockedVitals });
  if (store.data.providers[req.user.providerId]?.status !== 'verified') return res.status(403).json({ error: 'forbidden', message: 'Admin document verification is required (status=verified).' });
  if (b.status !== 'accepted') return bad(res, 409, `Vitals are recorded during an accepted visit (status is ${b.status}).`);
  const v = req.body || {};
  const num = (k, min, max) => {
    const n = Number(v[k]);
    return Number.isFinite(n) && n >= min && n <= max ? n : null;
  };
  const vitals = {
    bpSystolic: num('bpSystolic', 50, 300), bpDiastolic: num('bpDiastolic', 30, 200),
    pulse: num('pulse', 20, 250), glucose: num('glucose', 20, 900),
    oxygen: num('oxygen', 50, 100), temp: num('temp', 30, 45),
  };
  const missing = Object.entries(vitals).filter(([, x]) => x == null).map(([k]) => k);
  if (missing.length) return bad(res, 400, `Mandatory vitals missing or out of range: ${missing.join(', ')}`, { required: ['bpSystolic', 'bpDiastolic', 'pulse', 'glucose', 'oxygen', 'temp'] });
  b.vitals = { ...vitals, at: nowIso(), notes: String(v.notes || '').slice(0, 500) };
  b.vitalsAt = nowIso(); // v2.1.1 (audit #28): first on-site event — the late-visit clock starts here
  // v2.1.0 — suture removal: the provider may confirm here that they
  // have seen the written doctor order (also accepted at completion).
  if (v.doctorOrderSeen === true) b.doctorOrderSeenByProvider = true;
  store.audit('booking.vitals', req.user.phone, { bookingId: b.id });
  store.save();
  res.json(pubBooking(req, b, { includePaymentNumber: true }));
});

router.post('/bookings/:id/complete-provider', requireAuth, requireRole('provider'), (req, res) => {
  const b = loadBooking(req, res);
  if (!b) return;
  if (b.providerId !== req.user.providerId) return res.status(403).json({ error: 'forbidden', message: 'Not your booking.' });
  const blockedComplete = providerBlocked(store.data.providers[req.user.providerId]);
  if (blockedComplete) return res.status(403).json({ error: 'forbidden', message: blockedComplete });
  if (store.data.providers[req.user.providerId]?.status !== 'verified') return res.status(403).json({ error: 'forbidden', message: 'Admin document verification is required (status=verified).' });
  if (b.status !== 'accepted') return bad(res, 409, `Cannot confirm completion while status is ${b.status}.`);
  if (!b.vitals) return bad(res, 409, 'Mandatory vitals must be recorded before completing the visit.');
  // v2.1.6 (C8): a visit cannot be completed less than 10 minutes
  // after acceptance — instant accept→complete cycles are the signature
  // of fake-visit farming. The clock starts at acceptance (the provider
  // accepts when they arrive on site). Rejected attempts are audited so
  // repeated attempts flag the provider in the admin dashboard.
  if (b.acceptedAt && config.minVisitMs > 0) {
    const acceptMs = new Date(b.acceptedAt).getTime();
    if (Number.isFinite(acceptMs) && Date.now() - acceptMs < config.minVisitMs) {
      store.audit('booking.complete_too_fast', req.user.phone, { bookingId: b.id, providerId: req.user.providerId, acceptedAt: b.acceptedAt, minMinutes: Math.round(config.minVisitMs / 60000) });
      store.save();
      return bad(res, 409, `Visit too short: at least ${Math.round(config.minVisitMs / 60000)} minutes must pass between acceptance and completion.`, { minMinutes: Math.round(config.minVisitMs / 60000) });
    }
  }
  // v2.1.0 — suture removal: the provider must confirm seeing the written
  // doctor order before completing the visit (also accepted at vitals).
  if (b.serviceCode === 'suture_removal' && !b.doctorOrderSeenByProvider) {
    if (req.body?.doctorOrderSeen === true) b.doctorOrderSeenByProvider = true;
    else return bad(res, 409, 'Suture removal: confirm you have seen the written doctor order before completing the visit (send doctorOrderSeen=true).');
  }
  // v2.1.16 (audit A2 + B2, step 3) — high-risk tier: the in-app safety
  // checklist must be completed before finishing the visit. All four
  // items are required, and the submitted checklist is stored VERBATIM
  // (never rewritten all-true): an incomplete checklist is stored
  // as-submitted AND the completion is rejected, so the record shows
  // what the provider actually attested. The provider must also confirm
  // against the STORED doctor-order document — the booking must
  // reference a document that still exists, and the completion must name
  // that same document (a bare doctorOrderSeen boolean with no document
  // on file is rejected). Wound-related visits additionally need a wound
  // photo uploaded by the provider (kind 'wound_photo') before completion.
  if (cat.isHighRiskService(b.serviceCode)) {
    const sc = req.body?.safetyChecklist || {};
    b.safetyChecklist = { orderSeen: sc.orderSeen === true, sterileTechnique: sc.sterileTechnique === true, identityConfirmed: sc.identityConfirmed === true, complicationCheck: sc.complicationCheck === true, at: nowIso() };
    const missing = cat.HIGH_RISK_CHECKLIST.filter((k) => sc[k] !== true);
    if (missing.length) {
      store.save();
      return bad(res, 409, `High-risk service: complete the safety checklist before finishing the visit (missing: ${missing.join(', ')}).`, { required: cat.HIGH_RISK_CHECKLIST, missing });
    }
    const storedDocId = b.doctorOrderDocumentId || null;
    if (!storedDocId || !findPatientDocument(b.patientPhone, storedDocId, 'doctor_order')) {
      store.save();
      return bad(res, 409, 'High-risk service: the doctor-order document for this booking is no longer on file — completion is blocked until a valid order document is on the booking.');
    }
    if (req.body?.doctorOrderSeen !== true || req.body?.doctorOrderDocumentId !== storedDocId) {
      store.save();
      return bad(res, 409, 'High-risk service: confirm you have seen the uploaded doctor-order document before completing the visit (send doctorOrderSeen=true with doctorOrderDocumentId matching the booking).');
    }
    b.doctorOrderSeenByProvider = true;
  }
  if (needsWoundPhotoAtCompletion(b)) {
    const photoId = String(req.body?.woundPhotoDocumentId || '').trim();
    const photo = photoId ? findProviderDocument(req.user.providerId, photoId, 'wound_photo') : null;
    if (!photo) {
      store.save();
      return bad(res, 409, 'A wound photo is required before completing this visit (upload a wound photo, kind wound_photo, and send woundPhotoDocumentId).');
    }
    b.woundPhotoDocumentId = photo.id;
    b.woundPhotoAt = nowIso();
  }
  // v2.1.1 (web contract): the completion response carries the
  // provider's points — earned = change in total points caused by THIS
  // completion (usually 0; positive when a cases-points threshold or a
  // weekly-double threshold is crossed), total/tier = current values
  // after recompute. Points are computed BEFORE the status change so
  // the delta is honest.
  const prov = store.data.providers[req.user.providerId];
  const pointsBefore = prov ? computePoints(prov, Object.values(store.data.bookings)).total : 0;
  b.status = 'provider_confirmed';
  b.providerConfirmedAt = nowIso();
  let pointsAfter = pointsBefore;
  let tierAfter = prov ? prov.tier : null;
  if (prov) {
    const pts = recomputeProviderPoints(prov);
    pointsAfter = pts ? pts.total : pointsBefore;
    tierAfter = pts ? pts.tier : tierAfter;
  }
  const pointsEarned = Math.max(0, pointsAfter - pointsBefore);
  store.audit('booking.provider_confirmed', req.user.phone, { bookingId: b.id, note: 'Provider confirmed completion before leaving; patient confirmation is separate.', pointsEarned, pointsTotal: pointsAfter });
  store.save();
  res.json({ ...pubBooking(req, b, { includePaymentNumber: true }), points: { earned: pointsEarned, total: pointsAfter, tier: tierAfter } });
});

// v2.1.16 (audit A14, step 7) — a permanent ban no longer FORFEITS
// pending settlement (terms §10). Pending earnings are HELD instead:
// direction 'held_pending_objection', amount kept, for the 7-day
// objection window from the ban (permanentBanAt). The provider may
// object from inside the app within those 7 days; after the window —
// or once an objection is decided — the admin resolves the hold with
// POST /admin/providers/:id/ban-hold-decision: 'release' (the held
// amount becomes payable again) or 'deduct' (confirmed deduction — the
// line becomes 'deducted' with amount 0). Until the admin decides, the
// amount stays held. Returns null when the provider is not banned.
// heldUntil is null for bans recorded before permanentBanAt existed —
// those hold with no expiry date until the admin decides.
const BAN_HOLD_MS = 7 * 24 * 60 * 60 * 1000;
function banHoldFor(p, nowMs) {
  if (!p || !p.permanentBan) return null;
  const banMs = p.permanentBanAt ? new Date(p.permanentBanAt).getTime() : NaN;
  const heldUntilMs = Number.isFinite(banMs) ? banMs + BAN_HOLD_MS : null;
  return {
    heldUntil: heldUntilMs != null ? new Date(heldUntilMs).toISOString() : null,
    holdExpired: heldUntilMs != null ? nowMs > heldUntilMs : false,
    decision: p.banHoldDecision || null,
    decidedAt: p.banHoldDecidedAt || null,
  };
}

router.get('/providers/wallet', requireAuth, requireRole('provider'), (req, res) => {
  const p = store.data.providers[req.user.providerId];
  if (!p) return res.status(404).json({ error: 'not_found', message: 'Provider record not found.' });
  // v2.1.3 — a package's SUBSTITUTE provider also sees the package's
  // money (their 4 extra days live on it).
  const mine = Object.values(store.data.bookings).filter((b) => b.providerId === p.id || (b.kind === 'package' && b.substituteProviderId === p.id));
  const nowMs = Date.now();
  const ledger = [];
  // v2.1.3 — package bookings: the money moves per completed day, not as
  // one lump at release (a package's providerShareEgp is the aggregate of
  // ALL day releases, which may span several weeks). So a package gets
  // one ledger line per day-release (for THIS provider — the substitute's
  // days belong to the substitute's wallet) plus one "remaining" line for
  // the unreleased estimate (main provider only). Only the FINAL release's
  // line is held by an open complaint, like a normal booking; weekly
  // releases already settled are never held back (terms §12).
  for (const b of mine) {
    if (b.kind !== 'package') continue;
    for (const rel of (b.packageDayReleases || [])) {
      if (rel.providerId !== p.id) continue;
      const holdOpen = b.complaintStatus === 'open' && rel.final;
      const windowOpen = rel.final && b.complaintDeadline && nowMs < new Date(b.complaintDeadline).getTime() && b.complaintStatus !== 'rejected';
      let direction, amountEgp;
      if (holdOpen || windowOpen) {
        direction = 'complaint_hold';
        amountEgp = isCashBooking(b) ? (rel.appShareEgp || 0) : (rel.providerShareEgp || 0);
      } else if (isCashBooking(b)) { direction = 'provider_owes_app'; amountEgp = rel.appShareEgp || 0; }
      else { direction = 'app_owes_provider'; amountEgp = rel.providerShareEgp || 0; }
      // v2.1.16 (audit A14, step 7) — a permanent ban HELD pending
      // settlement (terms §10): the amount stays held for the 7-day
      // objection window, then the admin decides release or deduction.
      // Money the provider already owes the app is NOT held.
      const banHold = ['app_owes_provider', 'complaint_hold'].includes(direction) ? banHoldFor(p, nowMs) : null;
      if (banHold) {
        if (banHold.decision === 'deduct') { direction = 'deducted'; amountEgp = 0; }
        else if (banHold.decision !== 'release') { direction = 'held_pending_objection'; }
      }
      ledger.push({
        bookingId: b.id, service: b.serviceName, status: b.status, kind: 'package-day',
        days: rel.days, weekKey: rel.weekKey, finalRelease: !!rel.final,
        totalEgp: b.amountEgp, appShareEgp: rel.appShareEgp, providerShareEgp: rel.providerShareEgp,
        commissionPct: b.commissionPct, cashCollectedByProvider: b.cashCollectedByProvider,
        direction, amountEgp, releasedAt: rel.releasedAt || null,
        heldUntil: banHold ? banHold.heldUntil : null, holdExpired: banHold ? banHold.holdExpired : false, holdDecision: banHold ? banHold.decision : null,
        complaintStatus: b.complaintStatus || null, complaintDeadline: b.complaintDeadline || null,
        settleableAt: rel.final ? (b.settleableAt || b.complaintDeadline || null) : null, refundEgp: b.refundEgp || null,
      });
    }
    if (b.providerId === p.id && ['held', 'accepted', 'provider_confirmed', 'patient_confirmed', 'reviewed'].includes(b.status)) {
      const releasedProv = (b.packageDayReleases || []).reduce((s, x) => s + (x.providerShareEgp || 0), 0);
      const remaining = Math.max(0, (b.estimatedProviderShareEgp || 0) - releasedProv);
      let direction = b.circumventionHold ? 'complaint_hold' : 'pending';
      let amountEgp = remaining;
      // v2.1.16 (audit A14, step 7) — permanent ban HELD, never forfeited
      // (terms §10): see the package-day branch above.
      const banHold = ['pending', 'complaint_hold'].includes(direction) ? banHoldFor(p, nowMs) : null;
      if (banHold) {
        if (banHold.decision === 'deduct') { direction = 'deducted'; amountEgp = 0; }
        else if (banHold.decision !== 'release') { direction = 'held_pending_objection'; }
      }
      ledger.push({
        bookingId: b.id, service: b.serviceName, status: b.status, kind: 'package-remaining',
        totalEgp: b.amountEgp, appShareEgp: b.appShareEgp, providerShareEgp: b.providerShareEgp,
        estimatedProviderShareEgp: b.estimatedProviderShareEgp ?? null,
        commissionPct: b.commissionPct, cashCollectedByProvider: b.cashCollectedByProvider,
        direction, amountEgp, releasedAt: b.releasedAt || null,
        heldUntil: banHold ? banHold.heldUntil : null, holdExpired: banHold ? banHold.holdExpired : false, holdDecision: banHold ? banHold.decision : null,
        complaintStatus: b.complaintStatus || null, complaintDeadline: b.complaintDeadline || null,
        settleableAt: b.settleableAt || b.complaintDeadline || null, refundEgp: b.refundEgp || null,
      });
    }
  }
  ledger.push(...mine.filter((b) => b.kind !== 'package').map((b) => {
    // v2.0.1 two-stage settlement: a released booking is only finally
    // settleable after the 24h complaint window ends with no open
    // complaint, or after an open complaint is rejected by admin.
    const released = ['released', 'auto_released'].includes(b.status);
    const pending = ['provider_confirmed', 'patient_confirmed', 'reviewed'].includes(b.status);
    let direction = 'pending';
    let amountEgp = 0;
    if (b.status === 'cancelled' || b.status === 'refunded') {
      direction = b.status; amountEgp = 0; // full refund — nothing to settle
    } else if (released) {
      const holdOpen = b.complaintStatus === 'open' || b.circumventionHold;
      // The window holds the money only while no complaint was resolved:
      // a REJECTED complaint makes the amount settleable at once, even
      // though the 24h deadline itself is still in the future.
      const windowOpen = b.complaintDeadline && nowMs < new Date(b.complaintDeadline).getTime() && b.complaintStatus !== 'rejected';
      if (holdOpen || windowOpen) {
        // Provisionally released, but held for the complaint window.
        // Cash: the recorded amount is the settlement NET (what will move
        // either way once the window closes).
        direction = 'complaint_hold';
        amountEgp = isCashBooking(b) ? Math.abs(cashNetEgp(b)) : (b.providerShareEgp || 0);
      } else if (isCashBooking(b)) {
        const net = cashNetEgp(b);
        if (net >= 0) { direction = 'provider_owes_app'; amountEgp = net; }
        else { direction = 'app_owes_provider'; amountEgp = -net; }
      } else { direction = 'app_owes_provider'; amountEgp = b.providerShareEgp || 0; }
    } else if (pending) {
      // v2.0.8 — a circumvention hold keeps the money in the hold bucket.
      // v2.1.1 (M7): pending lines show the ESTIMATED share computed at
      // accept time (release recomputes exactly).
      direction = b.circumventionHold ? 'complaint_hold' : 'pending';
      amountEgp = b.estimatedProviderShareEgp ?? b.providerShareEgp ?? 0;
    }
    // v2.1.16 (audit A14, step 7) — a permanent ban HELD pending
    // settlement (terms §10): the amount stays held for the 7-day
    // objection window, then the admin decides release or deduction.
    // Money the provider already owes the app (cash collected) is NOT
    // forgiven — only payable amounts are held.
    const banHold = ['app_owes_provider', 'complaint_hold', 'pending'].includes(direction) ? banHoldFor(p, nowMs) : null;
    if (banHold) {
      if (banHold.decision === 'deduct') { direction = 'deducted'; amountEgp = 0; }
      else if (banHold.decision !== 'release') { direction = 'held_pending_objection'; }
    }
    return {
      bookingId: b.id, service: b.serviceName, status: b.status,
      totalEgp: b.amountEgp, appShareEgp: b.appShareEgp, providerShareEgp: b.providerShareEgp,
      estimatedProviderShareEgp: b.estimatedProviderShareEgp ?? null,
      languageBonusEgp: b.languageBonusEgp || 0,
      commissionPct: b.commissionPct, cashCollectedByProvider: b.cashCollectedByProvider,
      direction, amountEgp, releasedAt: b.releasedAt || null,
      heldUntil: banHold ? banHold.heldUntil : null, holdExpired: banHold ? banHold.holdExpired : false, holdDecision: banHold ? banHold.decision : null,
      complaintStatus: b.complaintStatus || null, complaintDeadline: b.complaintDeadline || null,
      settleableAt: b.settleableAt || b.complaintDeadline || null, refundEgp: b.refundEgp || null,
    };
  }));
  const totals = {
    appOwesProviderEgp: ledger.filter((l) => l.direction === 'app_owes_provider').reduce((s, l) => s + l.amountEgp, 0),
    providerOwesAppEgp: ledger.filter((l) => l.direction === 'provider_owes_app').reduce((s, l) => s + l.amountEgp, 0),
    pendingEgp: ledger.filter((l) => l.direction === 'pending').reduce((s, l) => s + l.amountEgp, 0),
    complaintHoldEgp: ledger.filter((l) => l.direction === 'complaint_hold').reduce((s, l) => s + l.amountEgp, 0),
    heldPendingObjectionEgp: ledger.filter((l) => l.direction === 'held_pending_objection').reduce((s, l) => s + l.amountEgp, 0),
    deductedEgp: ledger.filter((l) => l.direction === 'deducted').reduce((s, l) => s + (l.providerShareEgp || 0), 0),
  };
  // v2.0.9 — monthly volume bonus: paid with the Thursday settlement, so
  // it is added to what the app owes the provider for this month.
  // During a 0%-commission promo month the cash bonus is PAUSED (titles
  // still awarded) — volumeBonus.paused says so, with bonusEgp 0.
  // v2.1.6 (C3): the bonus is paid ONCE per month — the wallet shows
  // only the INCREASE still due (volumeBonusDue), never the full amount
  // again. `volumeBonus` (the full object) is kept for the title and
  // the next target; `volumeBonusPaidEgp` shows what was already paid.
  const volumeBonus = volumeBonusFor(p.id, monthKey());
  const vbDue = volumeBonusDue(p, monthKey());
  // v2.1.16 (audit A14, step 7) — a permanent ban HELD the volume bonus
  // too (terms §10): the still-due amount joins the held total, the
  // earned amount stays visible with a hold note, nothing is paid now.
  if (p.permanentBan) {
    const heldBonus = vbDue.dueEgp || 0;
    if (heldBonus > 0) totals.heldPendingObjectionEgp += heldBonus;
    volumeBonus.heldEgp = heldBonus;
    volumeBonus.note = 'Volume bonus held pending objection (permanent ban).';
    vbDue.dueEgp = 0;
  }
  totals.volumeBonusEgp = vbDue.dueEgp;
  totals.appOwesProviderEgp += vbDue.dueEgp;
  const promoNow = activePromo();
  // v2.1.1 — points snapshot + 90-day stay bonus + buddy + days since join.
  const pts = recomputeProviderPoints(p, { auditTier: false });
  const stay = stayBonusState(p);
  // v2.1.13 (L19): the stay bonus shows as due only while it is neither
  // paid NOR already allocated in a generated settlement.
  const stayDue = stay.earned && !stay.paid && !stay.allocated ? cat.STAY_BONUS_EGP : 0;
  totals.stayBonusEgp = stayDue;
  if (stayDue > 0) totals.appOwesProviderEgp += stayDue;
  const buddy = p.buddyId ? store.data.providers[p.buddyId] : null;
  // v2.1.14 (item 5) — the provider sees their own weekly settlements
  // (newest first) with the bag lines, so a bag deduction is visible in
  // their own ledger, not only in the admin panel.
  const mySettlements = (store.data.settlements || []).filter((s) => s.providerId === p.id).slice().reverse().map((s) => ({ ...s, paid: !!s.paidAt }));
  res.json({
    providerId: p.id, tier: p.tier, commissionPct: effectiveCommissionPct(p.tier),
    commissionPctTier: cat.TIERS[p.tier].commission_pct,
    // v2.1.14 — volume-stepped commission, published from day one: the
    // full schedule + current band. Packages always pay the fixed tier
    // rate (packageCommissionPct), never the stepped rate.
    commission: commissionBandState(),
    packageCommissionPct: packageCommissionPct(p.tier),
    points: pts,
    stayBonus: stay,
    buddy: buddy ? { id: buddy.id, name: buddy.name } : null,
    daysSinceJoin: stay.daysSinceJoin,
    promo: promoNow ? { active: true, commissionPct: promoNow.commissionPct, until: promoNow.until || null } : { active: false, commissionPct: null, until: null },
    monthlyCases: volumeBonus.cases, volumeBonusEgp: vbDue.dueEgp,
    volumeBonusPaidEgp: vbDue.paidEgp || 0,
    nextBonusAt: volumeBonus.nextBonusAt,
    volumeBonus,
    nextSettlementThursday: nextThursday(),
    // v2.0.8 — discipline state, so the provider sees warnings/suspension
    // in their own wallet screen (and why their radar is closed).
    suspended: !!p.suspended, permanentBan: !!p.permanentBan,
    // v2.1.16 (audit A14, step 7) — ban-hold state for the wallet UI:
    // held-until (7 days from the ban), whether the window has expired,
    // and the admin decision once made (release | deduct).
    banHold: banHoldFor(p, nowMs),
    warnings: p.warnings || [],
    note: 'Weekly settlement every Thursday (Uber-style ledger). If you collected cash by hand, the app share shows as "you owe the app" and is due on Thursday.',
    ledger, totals, settlements: mySettlements,
  });
});

// ---------------------------------------------------------------- interview (v2.1.1)
// Expanded interview (owner-approved 26 Nov 2026, INTERVIEW-EXPANDED-
// PROPOSAL.md): 30 minutes. Pass: total >= 24 AND medical >= 5 AND
// ethics >= 5 AND safety >= 4 AND no red flag. Manual review: total
// 21–23, or a mandatory minimum missed by exactly 1, or any dimension
// 0–1. Fail: total < 21 or a minimum missed by > 1. Red flag: any of
// the 13 dangerous options -> instant fail ('red-flag') whatever the
// score. Retakes: normal fail -> +7 days, max 3 attempts then
// admin-only; red flag -> +14 days AND admin approval before a new
// attempt; 2nd red flag -> no retakes except by explicit admin decision.
// Interview points: total >= 30 -> 20, 24–29 -> 15, manual-review admin
// pass -> 10, else 0. English 0/3 -> englishBlocked (no tourist radar).
// The 90-question rotating bank (v2.1.13, H15): the bank holds 54
// common questions + 9 per role (assistant / nurse / doctor / physio),
// and each attempt SAMPLES 36 by dimension quota (medical 8 / ethics 7
// / safety 6 / communication 6 / resilience 5 / conduct 4) — so no two
// attempts are the same and no answer key can be memorised.
// v2.1.13 (M17): EXPIRED attempts do NOT count toward the 3-attempt
// limit — only attempts that were actually submitted do.
function countedAttempts(rec) {
  return (rec.attempts || []).filter((a) => a.result !== 'expired' && a.status !== 'expired');
}
function buildAttemptQuestions(providerType) {
  const role = (providerType === 'assistant' || providerType === 'nurse' || providerType === 'doctor' || providerType === 'physio') ? providerType : 'nurse';
  // Sample 36 by dimension quota from the pooled bank for this role
  // (common + role-specific), then shuffle question order AND option
  // order. The answer key + red-flag markers are POSITIONS (0–3) into
  // the published options, stored server-side ONLY (never sent to the
  // client); published options carry text only, like the language test.
  const pool = [...cat.INTERVIEW_COMMON, ...cat.INTERVIEW_ROLE_QUESTIONS[role]];
  const quota = { medical: 8, ethics: 7, safety: 6, communication: 6, resilience: 5, conduct: 4 };
  const sampled = [];
  for (const [dim, n] of Object.entries(quota)) {
    const ofDim = shuffle(pool.filter((q) => q.category === dim));
    sampled.push(...ofDim.slice(0, n));
  }
  const questions = shuffle(sampled);
  const answerKey = {};
  const redFlagKey = {};
  const pub = questions.map((q) => {
    const opts = shuffle(q.options);
    answerKey[q.id] = opts.findIndex((o) => o.key === q.correct);
    if (q.redFlagOption) redFlagKey[q.id] = opts.findIndex((o) => o.key === q.redFlagOption);
    return { id: q.id, category: q.category, text: q.text, options: opts.map((o) => ({ text: o.text })) };
  });
  const en = shuffle(cat.ENGLISH_CHECK);
  const enKey = {};
  const enPub = en.map((q) => {
    const opts = shuffle(q.options);
    enKey[q.id] = opts.findIndex((o) => o.key === q.correct);
    return { id: q.id, text: q.text, options: opts.map((o) => ({ text: o.text })) };
  });
  return { pub, answerKey, redFlagKey, enPub, enKey, role };
}
function interviewPassRuleText() {
  return `Pass needs ${config.interviewPassTotal}/36 total AND medical >= ${config.interviewPassMedical}/8 AND ethics >= ${config.interviewPassEthics}/7 AND safety >= ${config.interviewPassSafety}/6, with no red-flag answer. Manual review: 21–23 total, or a mandatory minimum missed by exactly 1, or any dimension 0–1.`;
}
function interviewResponse(active) {
  return {
    attemptId: active.attemptId, deadlineAt: active.deadlineAt, minutes: config.interviewMinutes,
    totalQuestions: 36,
    dimensions: cat.INTERVIEW_DIMENSIONS.map((d) => ({ key: d.key, nameAr: d.nameAr, nameEn: d.nameEn, questions: d.questions, min: d.min })),
    passRule: interviewPassRuleText(),
    questions: active.pub, // NO answers, NO red-flag markers
    englishCheck: { note: 'Separate, unscored English check (3 simple questions). No certificate needed for English.', questions: active.enPub },
  };
}
function interviewCooldown(p) {
  // Returns {blocked, canRetakeAt, reason} from the provider record.
  if (p.redFlagCount >= 2 && !p.redFlagRetakeAllowed) {
    return { blocked: true, canRetakeAt: null, reason: 'Two red-flag failures — retakes need an explicit admin decision.' };
  }
  if (p.redFlagApprovalRequired && !p.redFlagRetakeAllowed) {
    return { blocked: true, canRetakeAt: p.canRetakeAt || null, reason: 'A red-flag failure needs admin approval before a new attempt.' };
  }
  if (p.canRetakeAt && new Date(p.canRetakeAt).getTime() > Date.now()) {
    return { blocked: true, canRetakeAt: p.canRetakeAt, reason: 'Retake cooldown is still active.' };
  }
  return { blocked: false, canRetakeAt: null, reason: null };
}

router.post('/providers/interview/start', requireAuth, requireRole('provider'), (req, res) => {
  const p = store.data.providers[req.user.providerId];
  if (!p) return res.status(404).json({ error: 'not_found', message: 'Provider record not found.' });
  // v2.1.13 (M16): while the interview is in MANUAL REVIEW the provider
  // cannot start a new attempt — the admin must decide first.
  if (p.interviewStatus === 'manual-review') {
    return res.status(409).json({ error: 'manual_review', message: 'Your interview is under manual review — an admin must decide before you can start a new attempt.' });
  }
  const rec = store.data.interviews[p.id] || { attempts: [], active: null };
  if (rec.active && new Date(rec.active.deadlineAt).getTime() > Date.now()) {
    return res.status(409).json({ error: 'conflict', message: 'An interview attempt is already in progress.', deadlineAt: rec.active.deadlineAt });
  }
  const cd = interviewCooldown(p);
  if (cd.blocked) {
    return res.status(409).json({ error: 'retake_blocked', message: cd.reason, canRetakeAt: cd.canRetakeAt });
  }
  const attemptsUsed = countedAttempts(rec).length;
  if (attemptsUsed >= config.interviewMaxAttempts && p.interviewStatus !== 'passed') {
    return res.status(409).json({ error: 'attempts_exhausted', message: 'Maximum 3 interview attempts reached — further retakes need an admin decision.', attemptsUsed });
  }
  const { pub, answerKey, redFlagKey, enPub, enKey, role } = buildAttemptQuestions(p.providerType || p.role);
  const attemptId = newId('int');
  const deadlineAt = new Date(Date.now() + config.interviewMinutes * 60 * 1000).toISOString();
  rec.active = { attemptId, startedAt: nowIso(), deadlineAt, answerKey, redFlagKey, enKey, pub, enPub, role };
  store.data.interviews[p.id] = rec;
  store.audit('provider.interview_started', req.user.phone, { providerId: p.id, attemptId, role });
  store.save();
  res.json(interviewResponse(rec.active));
});

// GET questions: re-serve the active attempt's shuffled questions, or
// start a new attempt (same cooldown / attempt-cap rules as start).
router.get('/providers/interview/questions', requireAuth, requireRole('provider'), (req, res) => {
  const p = store.data.providers[req.user.providerId];
  if (!p) return res.status(404).json({ error: 'not_found', message: 'Provider record not found.' });
  // v2.1.13 (M16): manual review blocks a new attempt until the admin decides.
  if (p.interviewStatus === 'manual-review') {
    return res.status(409).json({ error: 'manual_review', message: 'Your interview is under manual review — an admin must decide before you can start a new attempt.' });
  }
  const rec = store.data.interviews[p.id] || { attempts: [], active: null };
  let active = rec.active;
  let previousAttemptExpired = false;
  if (!active || new Date(active.deadlineAt).getTime() <= Date.now()) {
    if (active) {
      // v2.1.13 (M17): an expired attempt is RECORDED (so the provider
      // sees it) but does NOT count toward the 3-attempt limit.
      rec.attempts.push({ attemptId: active.attemptId, startedAt: active.startedAt, submittedAt: nowIso(), result: 'expired', status: 'expired', scores: null, total: 0 });
      rec.active = null;
      previousAttemptExpired = true;
    }
    const cd = interviewCooldown(p);
    if (cd.blocked) {
      return res.status(409).json({ error: 'retake_blocked', message: cd.reason, canRetakeAt: cd.canRetakeAt, previousAttemptExpired });
    }
    const attemptsUsed = countedAttempts(rec).length;
    if (attemptsUsed >= config.interviewMaxAttempts && p.interviewStatus !== 'passed') {
      return res.status(409).json({ error: 'attempts_exhausted', message: 'Maximum 3 interview attempts reached — further retakes need an admin decision.', attemptsUsed, previousAttemptExpired });
    }
    const { pub, answerKey, redFlagKey, enPub, enKey, role } = buildAttemptQuestions(p.providerType || p.role);
    active = {
      attemptId: newId('int'), startedAt: nowIso(),
      deadlineAt: new Date(Date.now() + config.interviewMinutes * 60 * 1000).toISOString(),
      answerKey, redFlagKey, enKey, pub, enPub, role,
    };
    rec.active = active;
    store.data.interviews[p.id] = rec;
    store.audit('provider.interview_started', req.user.phone, { providerId: p.id, attemptId: active.attemptId, role });
    store.save();
  }
  res.json({ ...interviewResponse(active), previousAttemptExpired, previousAttemptExpiredMessage: previousAttemptExpired ? 'Your previous interview attempt expired without being submitted — it does not count toward your 3 attempts.' : null });
});

router.post('/providers/interview/submit', requireAuth, requireRole('provider'), (req, res) => {
  const p = store.data.providers[req.user.providerId];
  if (!p) return res.status(404).json({ error: 'not_found', message: 'Provider record not found.' });
  const rec = store.data.interviews[p.id];
  // The frontend does not always send attemptId — the single active
  // attempt per provider is authoritative. An explicit attemptId, if
  // sent, must match.
  const active = rec?.active;
  if (!active || (req.body?.attemptId && req.body.attemptId !== active.attemptId)) {
    return bad(res, 409, 'No active interview attempt. Start one first.');
  }
  if (new Date(active.deadlineAt).getTime() < Date.now()) {
    rec.active = null;
    rec.attempts.push({ attemptId: active.attemptId, startedAt: active.startedAt, submittedAt: nowIso(), result: 'expired', status: 'expired', scores: null, total: 0 });
    store.save();
    return res.status(410).json({ error: 'expired', message: 'The 30-minute interview deadline passed (server time). Start a new attempt — this expired attempt does not count toward your 3 attempts.' });
  }
  // v2.1.13 (H15): answers are POSITIONS (0-3) into the options the
  // start call published — scored against the position stored at start.
  // A raw key letter ("a"–"d"), a non-integer, an out-of-range index, or
  // an answer for a question that was not in this attempt is rejected
  // with 400 (it can only come from someone reading the bank, not the
  // app). A missing answer simply scores 0 for that question. Same
  // pattern as the language-test submit (v2.1.6 C5).
  const validateAnswers = (raw, pub) => {
    const sampledIds = new Set((pub || []).map((q) => q.id));
    const out = {};
    for (const [qid, v] of Object.entries(raw || {})) {
      if (!sampledIds.has(qid)) {
        return { error: `Answer for question ${qid} is not part of this attempt.`, questionId: qid };
      }
      const idx = Number(v);
      if (!Number.isInteger(idx) || idx < 0 || idx > 3) {
        return { error: 'Answers must be option positions (0-3) — key letters are not accepted.', questionId: qid };
      }
      out[qid] = idx;
    }
    return { answers: out };
  };
  const checked = validateAnswers(req.body?.answers, active.pub);
  if (checked.error) return bad(res, 400, checked.error, { questionId: checked.questionId });
  const enChecked = validateAnswers(req.body?.englishAnswers || req.body?.english, active.enPub);
  if (enChecked.error) return bad(res, 400, enChecked.error, { questionId: enChecked.questionId });
  const answers = checked.answers;
  const enAnswers = enChecked.answers;
  const scores = { medical: 0, ethics: 0, safety: 0, communication: 0, resilience: 0, conduct: 0 };
  let redFlag = false;
  const redFlagQuestions = [];
  // Score ONLY the sampled questions of this attempt (the sampled pub),
  // against the stored positions — never the full bank.
  for (const q of (active.pub || [])) {
    const a = answers[q.id];
    if (a != null && a === active.answerKey[q.id]) scores[q.category] += 1;
    if (active.redFlagKey[q.id] != null && a === active.redFlagKey[q.id]) {
      redFlag = true;
      redFlagQuestions.push(q.id);
    }
  }
  const total = Object.values(scores).reduce((a, b) => a + b, 0);
  let enCorrect = 0;
  for (const q of (active.enPub || [])) {
    if (enAnswers[q.id] != null && enAnswers[q.id] === active.enKey[q.id]) enCorrect += 1;
  }
  const english = { correct: enCorrect, total: 3, level: enCorrect >= 2 ? 'basic-ok' : enCorrect === 1 ? 'basic-weak' : 'needs-support', note: 'Unscored — reported separately; no certificate needed for English.' };
  // Pass / manual-review / fail (all three mandatory minima matter).
  const mins = [
    { key: 'medical', need: config.interviewPassMedical },
    { key: 'ethics', need: config.interviewPassEthics },
    { key: 'safety', need: config.interviewPassSafety },
  ];
  const missedBy = mins.map((m) => ({ key: m.key, miss: m.need - scores[m.key] }));
  const anyDimLow = Object.values(scores).some((v) => v <= 1);
  let status;
  if (redFlag) status = 'red-flag';
  else if (total >= config.interviewPassTotal && missedBy.every((m) => m.miss <= 0)) status = 'passed';
  // Fail wins over manual review: total < 21, or a mandatory minimum
  // missed by MORE than 1.
  else if (total < config.interviewManualReviewMin || missedBy.some((m) => m.miss > 1)) status = 'failed';
  else if ((total >= config.interviewManualReviewMin && total <= config.interviewPassTotal - 1)
    || missedBy.some((m) => m.miss === 1) || anyDimLow) status = 'manual-review';
  else status = 'failed';
  // Interview points (into the points system): >=30 -> 20, 24–29 -> 15,
  // manual-review admin pass -> 10 (set by the admin decision endpoint),
  // else 0.
  let interviewPoints = 0;
  if (status === 'passed') interviewPoints = total >= cat.POINTS.interview.excellentMin ? cat.POINTS.interview.excellentPts : cat.POINTS.interview.passPts;
  // v2.1.13 (M17): attemptsLeft counts only SUBMITTED attempts —
  // expired ones never consumed a slot.
  const attemptsLeft = Math.max(0, config.interviewMaxAttempts - (countedAttempts(rec).length + 1));
  let canRetakeAt = null;
  if (status === 'red-flag') {
    p.redFlagCount = (p.redFlagCount || 0) + 1;
    p.redFlagApprovalRequired = true;
    p.redFlagRetakeAllowed = false;
    canRetakeAt = new Date(Date.now() + config.interviewRedFlagRetakeDays * 24 * 60 * 60 * 1000).toISOString();
    p.canRetakeAt = canRetakeAt;
    p.interviewStatus = 'failed';
  } else if (status === 'failed') {
    canRetakeAt = new Date(Date.now() + config.interviewRetakeDays * 24 * 60 * 60 * 1000).toISOString();
    p.canRetakeAt = canRetakeAt;
    p.interviewStatus = 'failed';
  } else if (status === 'manual-review') {
    p.interviewStatus = 'manual-review';
    p.canRetakeAt = null;
  } else {
    p.interviewStatus = 'passed';
    p.canRetakeAt = null;
  }
  p.interviewPoints = interviewPoints;
  p.interviewScore = { scores, total };
  // v2.1.16 (audit B15, step 6): record that this interview was
  // UNPROCTORED, on the provider record and on the attempt itself.
  p.interviewProctored = false;
  p.interviewEnglishCorrect = enCorrect;
  p.interviewEnglishTotal = 3;
  const attempt = {
    attemptId: active.attemptId, startedAt: active.startedAt, submittedAt: nowIso(),
    scores, total, passed: status === 'passed', status, redFlag, redFlagQuestions: redFlag ? redFlagQuestions : [],
    canRetakeAt, attemptsLeft,
    // v2.1.16 (audit B15, step 6): unproctored in-app MCQ test — no
    // identity check, no proctor. The points still count toward tiers
    // only after the identity document is admin-verified (points.js).
    interviewProctored: false,
    english,
  };
  rec.attempts.push(attempt);
  rec.active = null;
  recomputeProviderPoints(p);
  store.audit('provider.interview_submitted', req.user.phone, { providerId: p.id, total, scores, status, redFlag, attemptsLeft });
  store.save();
  const message = status === 'passed'
    ? 'Passed. Awaiting admin document verification before activation.'
    : status === 'red-flag'
      ? 'An answer conflicts with patient safety — instant fail. A retake needs admin approval after 14 days.'
      : status === 'manual-review'
        ? 'Referred to manual review. Admin will decide: pass, fail, or allow a retake.'
        : 'Did not meet the pass rule. You may retake after 7 days.';
  // Back-compat aliases for the old response shape (result / ethics).
  res.json({ ...attempt, result: status, ethics: scores.ethics, message });
});

// ---------------------------------------------------------------- hotels
router.get('/hotels', requireAuth, (req, res) => {
  const zone = req.query.zone;
  const list = zone ? store.data.hotels.filter((h) => h.zone === zone) : store.data.hotels;
  res.json({ count: list.length, hotels: list });
});

router.get('/hotels/:id', requireAuth, (req, res) => {
  const h = store.data.hotels.find((x) => x.id === req.params.id);
  if (!h) return res.status(404).json({ error: 'not_found', message: 'Hotel not found.' });
  res.json(h);
});

// ---------------------------------------------------------------- v2.1.0 — Quseir doctors directory
// Seeded EMPTY on purpose — no fake doctors. The admin adds real doctors
// with their consent (name, specialty, phone, clinic/address, working
// hours, notes, active/inactive). Provider-side READ ONLY. Patients NEVER
// see doctors' numbers (anti-leakage: same rule as provider numbers) —
// there is NO patient-facing doctors endpoint at all. Referrals are
// audit-logged on the booking, with a snapshot of the doctor (so a later
// edit/delete never rewrites history).
function publicDoctor(d, { includePhone = false } = {}) {
  const out = {
    id: d.id, name: d.name, specialty: d.specialty,
    clinic: d.clinic || null, address: d.address || null,
    workingHours: d.workingHours || null, notes: d.notes || null,
    active: d.active !== false, createdAt: d.createdAt,
  };
  if (includePhone) out.phone = d.phone;
  return out;
}
function validateDoctorBody(body, { partial = false } = {}) {
  const v = {};
  if (body?.name !== undefined || !partial) {
    const name = String(body?.name || '').trim().slice(0, 120);
    if (!name) return { error: 'name required.' };
    v.name = name;
  }
  if (body?.specialty !== undefined || !partial) {
    const specialty = String(body?.specialty || '').trim().slice(0, 80);
    if (!specialty) return { error: 'specialty required.' };
    v.specialty = specialty;
  }
  if (body?.phone !== undefined || !partial) {
    const phone = normalizePhone(body?.phone);
    if (!phone) return { error: 'Valid Egyptian phone number required (01xxxxxxxxx).' };
    v.phone = phone;
  }
  if (body?.clinic !== undefined) v.clinic = String(body.clinic || '').slice(0, 200);
  if (body?.address !== undefined) v.address = String(body.address || '').slice(0, 300);
  if (body?.workingHours !== undefined) v.workingHours = String(body.workingHours || '').slice(0, 300);
  if (body?.notes !== undefined) v.notes = String(body.notes || '').slice(0, 1000);
  if (body?.active !== undefined) v.active = body.active !== false;
  return { value: v };
}

router.get('/admin/doctors', requireAdmin, (req, res) => {
  const list = (store.data.doctors || []).map((d) => publicDoctor(d, { includePhone: true }));
  res.json({ doctors: list, count: list.length });
});

router.post('/admin/doctors', requireAdmin, (req, res) => {
  const checked = validateDoctorBody(req.body);
  if (checked.error) return bad(res, 400, checked.error);
  const d = { id: newId('doc'), ...checked.value, active: checked.value.active !== false, createdAt: nowIso() };
  store.data.doctors.push(d);
  store.audit('admin.doctor_added', 'admin', { doctorId: d.id, name: d.name, specialty: d.specialty });
  store.save();
  res.status(201).json(publicDoctor(d, { includePhone: true }));
});

router.get('/admin/doctors/:id', requireAdmin, (req, res) => {
  const d = (store.data.doctors || []).find((x) => x.id === req.params.id);
  if (!d) return res.status(404).json({ error: 'not_found', message: 'Doctor not found.' });
  res.json(publicDoctor(d, { includePhone: true }));
});

router.put('/admin/doctors/:id', requireAdmin, (req, res) => {
  const d = (store.data.doctors || []).find((x) => x.id === req.params.id);
  if (!d) return res.status(404).json({ error: 'not_found', message: 'Doctor not found.' });
  const checked = validateDoctorBody(req.body, { partial: true });
  if (checked.error) return bad(res, 400, checked.error);
  Object.assign(d, checked.value);
  store.audit('admin.doctor_updated', 'admin', { doctorId: d.id, fields: Object.keys(checked.value) });
  store.save();
  res.json(publicDoctor(d, { includePhone: true }));
});

router.delete('/admin/doctors/:id', requireAdmin, (req, res) => {
  const list = store.data.doctors || [];
  const i = list.findIndex((x) => x.id === req.params.id);
  if (i < 0) return res.status(404).json({ error: 'not_found', message: 'Doctor not found.' });
  const [d] = list.splice(i, 1);
  // Referrals already recorded keep their snapshot (name/specialty/phone
  // stored on the referral), so deleting a doctor never rewrites history.
  store.audit('admin.doctor_deleted', 'admin', { doctorId: d.id, name: d.name });
  store.save();
  res.json({ ok: true, deletedId: d.id });
});

// Provider-side read only: ACTIVE doctors, phone included (the provider
// needs to call). ?specialty= filters (case-insensitive substring).
// Patients get 403 here — there is no patient-facing doctors endpoint.
router.get('/providers/doctors', requireAuth, requireRole('provider'), (req, res) => {
  const q = String(req.query.specialty || '').trim().toLowerCase();
  let list = (store.data.doctors || []).filter((d) => d.active !== false);
  if (q) list = list.filter((d) => String(d.specialty || '').toLowerCase().includes(q));
  list = list.map((d) => publicDoctor(d, { includePhone: true }));
  res.json({ doctors: list, count: list.length });
});

// "إحالة لطبيب" — the assigned provider refers a booking to a doctor.
// The referral (with a doctor snapshot) is stored on the booking and
// audit-logged. The doctor's phone is visible to the assigned provider
// and admin only — publicBooking strips it for patient viewers.
router.post('/bookings/:id/refer-doctor', requireAuth, requireRole('provider'), (req, res) => {
  const b = loadBooking(req, res);
  if (!b) return;
  if (b.providerId !== req.user.providerId) return res.status(403).json({ error: 'forbidden', message: 'Not your booking.' });
  if (!['accepted', 'provider_confirmed', 'patient_confirmed', 'reviewed'].includes(b.status)) {
    return bad(res, 409, `Cannot refer a doctor while status is ${b.status}.`);
  }
  const doctorId = String(req.body?.doctorId || '');
  const d = (store.data.doctors || []).find((x) => x.id === doctorId);
  if (!d) return res.status(404).json({ error: 'not_found', message: 'Doctor not found.' });
  if (d.active === false) return res.status(409).json({ error: 'doctor_inactive', message: 'This doctor is inactive.' });
  const referral = {
    id: newId('ref'), doctorId: d.id, doctorName: d.name, specialty: d.specialty,
    phone: d.phone, clinic: d.clinic || null,
    note: String(req.body?.note || '').slice(0, 500) || null,
    at: nowIso(), by: req.user.phone,
  };
  b.referrals = b.referrals || [];
  b.referrals.push(referral);
  store.audit('booking.doctor_referred', req.user.phone, { bookingId: b.id, doctorId: d.id, doctorName: d.name, specialty: d.specialty });
  store.save();
  res.status(201).json({ ok: true, referral, booking: pubBooking(req, b, { includePaymentNumber: true }) });
});

// ---------------------------------------------------------------- tourist bookings
router.post('/tourist-bookings', requireAuth, requireRole('patient'), (req, res) => {
  const b = normalizeBookingBody(req.body);
  if (b.respectCharterAccepted !== true) return bad(res, 400, 'Respect charter must be accepted (respectCharterAccepted=true).');
  // v2.0.8 — Terms & Conditions are mandatory for every booking type.
  if (!termsAccepted(req.body)) return termsError(res);
  const vErrT = validateBookingInput(b) || validatePreferredProvider(b);
  if (vErrT) return res.status(vErrT.status).json({ error: vErrT.error, message: vErrT.message });
  const svc = cat.TOURIST_SERVICES[b.serviceCode];
  if (!svc) return bad(res, 400, 'Valid tourist serviceCode required (tourist_doctor, tourist_iv, tourist_dressing, tourist_nurse).');
  if (isReservedId(b.serviceCode)) return bad(res, 400, 'Valid tourist serviceCode required.');
  // v2.1.16 (audit A12 + A2/B1, step 3) — tourist IV fluids are
  // high-risk: the same gates as the main booking path — explicit written
  // consent against the service risk text + an UPLOADED doctor-order
  // document that actually exists (with order date + ordering doctor's
  // licence). No order = no booking. requireHighRiskConsent covers
  // tourist_iv because it is in HIGH_RISK_SERVICES.
  if (requireHighRiskConsent(req, res, b.serviceCode)) return;
  const doctorOrder = b.doctorOrder && typeof b.doctorOrder === 'object' ? b.doctorOrder : null;
  const orderFreeText = doctorOrder && String(doctorOrder.doctorName || '').trim() && String(doctorOrder.orderNumber || '').trim()
    ? { doctorName: String(doctorOrder.doctorName).trim().slice(0, 120), orderNumber: String(doctorOrder.orderNumber).trim().slice(0, 80) }
    : null;
  let orderDoc = null;
  if (cat.isHighRiskService(b.serviceCode)) {
    orderDoc = validateDoctorOrder(req, res, req.user.phone);
    if (!orderDoc) return;
  }
  const currency = (b.currency || 'usd').toLowerCase();
  if (!['usd', 'eur'].includes(currency)) return bad(res, 400, 'currency must be usd or eur.');
  if (!['cash_receipt', 'instapay', 'card'].includes(b.paymentMethod)) return bad(res, 400, 'paymentMethod must be cash_receipt, instapay or card.');
  if (!b.patientName) return bad(res, 400, 'patientName required.');
  const triage = b.triage || {};
  const danger = Array.isArray(triage.dangerSigns) ? triage.dangerSigns.filter((x) => cat.DANGER_SIGNS.includes(x)) : [];
  if (triageRejects(triage)) {
    return res.status(422).json({ error: 'emergency_triage', message: 'Danger sign detected — call the ambulance now.', ambulance: '123', danger_signs: danger });
  }
  let distanceKm = b.distanceKm;
  let hotel = null;
  if (b.hotelId) {
    hotel = store.data.hotels.find((h) => h.id === b.hotelId);
    if (!hotel) return bad(res, 400, 'Unknown hotel id.');
    distanceKm = hotel.distance_km;
  }
  if (distanceKm == null) return bad(res, 400, 'distanceKm or hotelId required.');
  const fee = cat.distanceFee(distanceKm, b.transport);
  if (fee.error) return bad(res, 400, fee.error);
  if (fee.contract_required) {
    return res.status(422).json({ error: 'contract_required', distanceKm, message: 'Over 35 km: special contract only, no automatic pricing.' });
  }
  const fx = currency === 'usd' ? config.usdEgp : config.eurEgp;
  const base = svc[currency];
  const urgent = b.urgent === true ? cat.TOURIST_URGENT_EXTRA[currency] : 0;
  // v2.1.13 (L18): keep the distance fee in EGP and convert ONCE — the
  // old foreign→EGP→foreign round-trip drifted the total by a few EGP.
  const amountEgp = Math.round((base + urgent) * fx) + fee.fee_egp;
  const amountForeign = Math.round((amountEgp / fx) * 100) / 100;
  const language = b.language ? String(b.language).toLowerCase() : 'en';
  // v2.1.2 — receipt photo for online payment (InstaPay / card); cash
  // bookings reject a receipt image (receipt at the visit instead).
  const receiptParsedTourist = receiptFromBody(req.body, b.paymentMethod);
  if (receiptParsedTourist.error) return bad(res, 400, receiptParsedTourist.error);
  // v2.1.6 (C6): online payment without a receipt is rejected here.
  const receiptErrTourist = receiptRequiredError(b.paymentMethod, receiptParsedTourist);
  if (receiptErrTourist) return bad(res, 400, receiptErrTourist);
  const id = newId('bk');
  // v2.0.9 — loyalty voucher (50 EGP, converted at this booking's fx rate).
  // Provider share is computed on the FULL pre-discount price at release.
  // v2.1.13: the client may decline the voucher (useVoucher=false).
  const vou = b.useVoucher === false ? null : findVoucher(req.user.phone, amountEgp);
  const voucherDiscountForeign = vou ? Math.round((vou.amountEgp / fx) * 100) / 100 : 0;
  const booking = {
    id, kind: 'tourist', city: b.city || cat.DEFAULT_CITY, patientPhone: req.user.phone, patientName: capStr(b.patientName, 120),
    serviceCode: b.serviceCode, serviceName: svc.name_en, status: 'held',
    category: 'nursing', riskLevel: svc.riskLevel || 'standard',
    preferredProviderId: b.preferredProviderId || null,
    night: isNight(b.scheduledAt),
    amountEgp, baseEgp: Math.round(base * fx), distanceFeeEgp: fee.fee_egp,
    // v2.1.13 (M33): commission base = service only (base in EGP);
    // the distance fee is pass-through, kept in full by the provider.
    commissionBaseEgp: Math.round(base * fx), passThroughEgp: fee.fee_egp,
    voucherId: vou ? vou.id : null, voucherDiscountEgp: vou ? vou.amountEgp : 0,
    voucherDiscountForeign, amountPayableEgp: vou ? amountEgp - vou.amountEgp : amountEgp,
    distanceKm, distanceBand: fee.band, distanceEstimate: true,
    transport: b.transport || 'none', hotelId: b.hotelId || null,
    currency: currency.toUpperCase(),
    // amountForeign is what the patient actually pays (after any voucher).
    amountForeign: Math.round((amountForeign - voucherDiscountForeign) * 100) / 100,
    fxRate: fx, fxNote: 'Approximate rate — override via USD_EGP / EUR_EGP env.',
    urgent: b.urgent === true, language,
    languageBonus: language !== 'en'
      ? { amount: cat.EXTRA_LANGUAGE_BONUS[currency], currency: currency.toUpperCase(), appliesIf: 'Assigned provider holds a certificate for this language (non-English only). Added at release, not at booking.' }
      : null,
    paymentMethod: b.paymentMethod, respectCharterAccepted: true,
    payerRole: b.payerRole || null, // v2.1.13 (H6)
    termsAcceptedVersion: config.termsVersion, termsAcceptedAt: nowIso(),
    // v2.1.16 (audit A12 + A2/B1, step 3) — uploaded doctor-order
    // document + explicit consent against the service risk text for
    // high-risk tourist services (tourist_iv), mirroring POST /bookings.
    // The free-text doctorOrder is display info only when sent.
    doctorOrder: orderFreeText,
    doctorOrderDocumentId: orderDoc ? orderDoc.documentId : null,
    doctorOrderDate: orderDoc ? orderDoc.date : null,
    doctorOrderDoctorLicense: orderDoc ? orderDoc.license : null,
    doctorOrderConfirmed: cat.isHighRiskService(b.serviceCode) ? false : b.doctorOrderConfirmed === true,
    doctorOrderSeenByProvider: false,
    consent: cat.isHighRiskService(b.serviceCode) ? buildHighRiskConsent(b.serviceCode) : null,
    triage: { dangerSigns: danger, notes: triage.notes || null },
    insurer: b.insurer || null, policyNo: b.policyNo || null, passportNo: b.passportNo ? `****${String(b.passportNo).slice(-4)}` : null,
    nationality: b.nationality || null, diagnosis: b.diagnosis || null,
    address: b.address || null, scheduledAt: b.scheduledAt || null, notes: b.notes || null,
    providerId: null, commissionPct: null, providerShareEgp: null, appShareEgp: null, estimatedProviderShareEgp: null, languageBonusEgp: 0,
    receipt: null,
    vitals: null, review: null, providerReview: null, complaint: false,
    circumventionHold: false, circumventionReportId: null,
    complaintStatus: null, complaintDeadline: null, complaintAt: null, complaintResolvedAt: null,
    settleableAt: null, cancelledAt: null, refundedAt: null, refundEgp: null,
    cashCollectedByProvider: b.paymentMethod === 'cash_receipt', // v2.1.13 (B1)
    overdue: false,
    createdAt: nowIso(), acceptedAt: null, providerConfirmedAt: null,
    patientConfirmedAt: null, reviewedAt: null, releasedAt: null, releaseMode: null,
  };
  attachReceipt(booking, receiptParsedTourist);
  store.data.bookings[id] = booking;
  if (vou) { vou.status = 'used'; vou.usedAt = nowIso(); vou.usedBookingId = id; }
  store.audit('tourist_booking.created', req.user.phone, { bookingId: id, serviceCode: b.serviceCode, amountForeign: booking.amountForeign, currency, voucherId: booking.voucherId, voucherDiscountEgp: booking.voucherDiscountEgp });
  if (cat.isHighRiskService(b.serviceCode)) store.audit('booking.high_risk_consent', req.user.phone, { bookingId: id, serviceCode: b.serviceCode }); // v2.1.16 (audit A12)
  recordTermsAcceptance(req.user.phone);
  store.save();
  res.status(201).json(pubBooking(req, booking));
});

// Insurance report — Phase 1: app-generated VISIT SUMMARY only (EN/DE).
// NOT a medical certificate: no diagnosis, no stamp, no signature —
// nobody signs this summary, and the app has no doctor-signature
// process. The tourist submits it to their insurer themselves.
// No direct billing.
router.get('/bookings/:id/insurance-report', requireAuth, (req, res) => {
  const b = loadBooking(req, res);
  if (!b) return;
  if (!canSeeBooking(req, b)) return res.status(403).json({ error: 'forbidden', message: 'Not your booking.' });
  const lang = (req.query.lang || 'en').toLowerCase();
  if (!['en', 'de'].includes(lang)) return bad(res, 400, 'lang must be en or de (Phase 1).');
  const p = b.providerId ? store.data.providers[b.providerId] : null;
  const cur = b.currency || 'EGP';
  // v2.1.13 (M6): the line items must SUM to the stated total. The
  // service line is the BASE only (not the whole amount), then distance,
  // urgency and the voucher discount; the total is the sum of the lines
  // (foreign amounts rounded to 2dp, EGP integer).
  const toCur = (egp) => (b.currency === 'EGP' ? egp : Math.round((egp / (b.fxRate || 1)) * 100) / 100);
  const items = [
    { item: b.serviceName, amount: toCur(b.baseEgp), currency: cur },
    { item: lang === 'de' ? 'Entfernungspauschale' : 'Distance fee', amount: toCur(b.distanceFeeEgp), currency: cur },
  ];
  if (b.urgent) items.push({ item: lang === 'de' ? 'Dringlichkeitszuschlag' : 'Urgent surcharge', amount: cat.TOURIST_URGENT_EXTRA[cur.toLowerCase()] || 0, currency: cur });
  // v2.0.9 — loyalty-voucher discount (funded by the app; the provider's
  // share was computed on the full pre-discount price).
  if (b.voucherDiscountForeign) items.push({ item: lang === 'de' ? 'Treuegutschein' : 'Loyalty voucher discount', amount: -b.voucherDiscountForeign, currency: cur });
  else if (b.voucherDiscountEgp) items.push({ item: lang === 'de' ? 'Treuegutschein' : 'Loyalty voucher discount', amount: -b.voucherDiscountEgp, currency: cur });
  const invoiceTotal = b.currency === 'EGP'
    ? items.reduce((s, x) => s + x.amount, 0)
    : Math.round(items.reduce((s, x) => s + x.amount, 0) * 100) / 100;
  // v2.1.1 (M4): procedures/medications lines from booking data when
  // present (procedures[] / medications[] on the booking, or the single
  // service as a fallback).
  const procedures = Array.isArray(b.procedures) && b.procedures.length
    ? b.procedures.map((x) => ({ service: String(typeof x === 'string' ? x : x.service || x.name || '').slice(0, 200), at: (x && x.at) || b.providerConfirmedAt || b.createdAt }))
    : [{ service: b.serviceName, at: b.providerConfirmedAt || b.createdAt }];
  const medications = Array.isArray(b.medications)
    ? b.medications.map((x) => String(typeof x === 'string' ? x : x.name || '').slice(0, 200)).filter(Boolean)
    : (b.medicationNotes ? [String(b.medicationNotes).slice(0, 500)] : []);
  const report = {
    reportId: `INS-${b.id}`,
    reportType: 'visit_summary',
    title: lang === 'de' ? 'Besuchszusammenfassung / Rechnung' : 'Visit summary / Invoice',
    language: lang,
    issuedAt: nowIso(),
    patient: { name: b.patientName, nationality: b.nationality || null, passport: b.passportNo || null, insurer: b.insurer || null, policyNo: b.policyNo || null },
    // v2.1.16 (audit A9): NO diagnosis field in this report at all. A
    // diagnosis may only appear on a doctor-signed report, and the app
    // has no doctor-signature process — so the diagnosis is omitted
    // entirely, and the note below says so in plain words.
    diagnosisNote: lang === 'de'
      ? 'Keine Diagnose enthalten — dies ist eine von der App erstellte Besuchszusammenfassung, kein ärztliches Attest, und sie trägt keine Unterschrift.'
      : 'No diagnosis included — this is an app-generated visit summary, not a medical certificate, and it carries no signature.',
    procedures,
    medications,
    vitals: b.vitals || null,
    invoice: { items, total: invoiceTotal, currency: cur, totalEgp: b.amountPayableEgp ?? b.amountEgp },
    // v2.1.16 (audit A9): registrationStatus is ONLY the provider's
    // status as recorded in the app — it does not imply any registry or
    // licence check.
    provider: p ? { name: p.name, role: p.role, license: `****${p.licenseLast4}`, registrationStatus: p.status } : null,
    // v2.1.16 (audit A9): no stamp and no signature — nobody signs this
    // summary.
    signature: null,
    notice: lang === 'de'
      ? 'Von der App erstellte Besuchszusammenfassung — kein ärztliches Attest, keine Diagnose, keine Unterschrift. Der Gast reicht sie selbst bei seiner Versicherung ein. Keine Direktabrechnung.'
      : 'App-generated visit summary — not a medical certificate, no diagnosis, no signature. The tourist submits it to their insurer themselves. No direct billing.',
  };
  if (req.query.format === 'html' || (req.headers.accept || '').includes('text/html')) {
    const t = lang === 'de'
      ? { title: 'Besuchszusammenfassung / Rechnung', patient: 'Patient', procedures: 'Behandlungen', vitals: 'Vitalzeichen', invoice: 'Rechnung', total: 'Gesamt', provider: 'Behandler' }
      : { title: 'Visit summary / Invoice', patient: 'Patient', procedures: 'Procedures', vitals: 'Vital signs', invoice: 'Invoice', total: 'Total', provider: 'Provider' };
    // v2.1.1 (audit #13 / L2): EVERY interpolated field is HTML-escaped,
    // and the HTML is served with a strict CSP + nosniff.
    const esc = escapeHtml;
    const medsHtml = report.medications.length ? `<h2>${lang === 'de' ? 'Medikamente' : 'Medications'}</h2><ul>${report.medications.map((m) => `<li>${esc(m)}</li>`).join('')}</ul>` : '';
    // v2.1.16 (audit A9): the HTML shows the same visit summary — no
    // diagnosis section, no stamp/signature block, only the notice and
    // the provider's registration status as recorded in the app.
    const html = `<!DOCTYPE html><html lang="${lang}"><head><meta charset="utf-8"><title>${esc(t.title)} ${esc(report.reportId)}</title></head><body><h1>Shifa Care — ${esc(t.title)}</h1><p>${esc(report.reportId)} · ${esc(report.issuedAt)}</p><p><i>${esc(report.notice)}</i></p><h2>${esc(t.patient)}</h2><p>${esc(report.patient.name)}${report.patient.nationality ? ` · ${esc(report.patient.nationality)}` : ''}${report.patient.passport ? ` · Passport ${esc(report.patient.passport)}` : ''}</p><p><small>${esc(report.diagnosisNote)}</small></p><h2>${esc(t.procedures)}</h2><ul>${report.procedures.map((x) => `<li>${esc(x.service)}</li>`).join('')}</ul>${medsHtml}<h2>${esc(t.vitals)}</h2><p>${report.vitals ? esc(JSON.stringify(report.vitals)) : '—'}</p><h2>${esc(t.invoice)}</h2><table><tr><th>Item</th><th>Amount</th></tr>${report.invoice.items.map((i) => `<tr><td>${esc(i.item)}</td><td>${esc(i.amount)} ${esc(i.currency)}</td></tr>`).join('')}<tr><td><b>${esc(t.total)}</b></td><td><b>${esc(report.invoice.total)} ${esc(report.invoice.currency)} (${esc(report.invoice.totalEgp)} EGP)</b></td></tr></table><h2>${esc(t.provider)}</h2><p>${report.provider ? `${esc(report.provider.name)} (${esc(report.provider.role)}) — Licence ****${esc(p.licenseLast4)} · ${lang === 'de' ? 'Registrierungsstatus in der App' : 'Registration status in the app'}: ${esc(report.provider.registrationStatus)}` : '—'}</p></body></html>`;
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'");
    res.setHeader('X-Content-Type-Options', 'nosniff');
    return res.send(html);
  }
  res.json(report);
});

// ---------------------------------------------------------------- NPWT
// Shared calculator (SPEC §3 + §5): real NPWT device with true negative
// pressure ONLY. Dressing every 3 days; 5 dressings in a 14-day course.
// Device rental 750/week or 1,000/15 days; specialist dressing visit 600;
// kit (foam + dressing + tubes) 250–350 at invoice price, per dressing.
// Canister changed separately ONLY when full.
function calculateNpwt(body) {
  const days = Number(body?.days);
  if (!Number.isInteger(days) || days < 1 || days > 90) return { error: 'days must be an integer 1–90.' };
  const kitPrice = body?.kitPrice == null ? 300 : Number(body.kitPrice);
  if (!Number.isFinite(kitPrice) || kitPrice < 250 || kitPrice > 350) return { error: 'kitPrice must be 250–350 EGP (invoice price).' };
  const dressings = Math.ceil(days / 3);
  // v2.1.14 — NPWT dressing service price is phase-aware (650 launch,
  // then 600/600/550/550); the kit/canister/rental are equipment
  // pass-through at cost and never change with the phase.
  const visitUnitEgp = cat.priceForPhase('npwt', currentCommissionBand());
  const visitCost = dressings * visitUnitEgp; // specialist dressing visit
  const kitCost = dressings * kitPrice; // kit per dressing
  let rental;
  if (days <= 7) rental = 750;
  else if (days <= 15) rental = 1000;
  else rental = 1000 + 750 * Math.ceil((days - 15) / 7);
  const canisterFull = body?.canisterFull === true;
  const canisterPrice = canisterFull ? Number(body?.canisterPrice || 0) : 0;
  if (canisterFull && (!Number.isFinite(canisterPrice) || canisterPrice < 0)) return { error: 'canisterPrice must be a non-negative number when canisterFull=true.' };
  return {
    days, dressings, schedule: 'Dressing every 3 days',
    // v2.1.13 (L17): the split the commission needs — the SERVICE
    // portion (dressing visits, commissioned) vs the EQUIPMENT portion
    // (rental + kits + canister, pass-through at cost). Total unchanged.
    serviceEgp: visitCost, equipmentEgp: rental + kitCost + canisterPrice,
    breakdown: {
      deviceRentalEgp: rental, rentalRule: days <= 7 ? '750/week' : days <= 15 ? '1000/15 days' : '1000/15 days + 750 per extra week',
      visitsEgp: visitCost, visitUnitEgp: visitUnitEgp, visits: dressings,
      kitsEgp: kitCost, kitUnitEgp: kitPrice, kits: dressings,
      canisterEgp: canisterPrice, canisterNote: canisterFull ? 'Canister replaced because full — charged separately.' : 'Canister changed separately ONLY when full.',
    },
    totalEgp: rental + visitCost + kitCost + canisterPrice,
  };
}

router.post('/npwt/calculate', requireAuth, (req, res) => {
  const calc = calculateNpwt(req.body);
  if (calc.error) return bad(res, 400, calc.error);
  res.json({
    ...calc,
    reference: 'A single full dressing ≈ 1,150 EGP; a full 14-day course (5 dressings) ≈ 5,250–6,250 EGP.',
    requiresDoctorOrder: true,
    doctorOrderProvided: req.body?.doctorOrderProvided === true,
    warning: req.body?.doctorOrderProvided === true ? null : 'An uploaded doctor-order document (with order date and ordering doctor\u2019s licence number) is required before starting NPWT, plus the safety checklist (foam count in/out, bleeding check, canister status) and a wound photo at every visit. Real NPWT device with true negative pressure only.',
  });
});

// v2.1.0 — real NPWT booking (was calculator-only in the app).
// HIGH-risk service: an UPLOADED doctor-order document is REQUIRED (with
// order date + ordering doctor's licence), and the NPWT safety checklist
// must be attested at booking (foam count in/out, bleeding check,
// canister status — three items; the old wound-photo promise is gone,
// step 3: the photo is required at COMPLETION instead). The provider
// must ALSO complete the generic high-risk safety checklist before
// finishing the visit (see complete-provider) — the booking-time
// checklist is the NPWT-specific one, not a substitute.
// Pricing = NPWT total (calculator above) + the standard distance fee.
// The loyalty voucher applies like any other booking (amount >= 300).
router.post('/npwt/bookings', requireAuth, (req, res) => {
  const b = normalizeBookingBody(req.body);
  const vErrN = validateBookingInput(b) || validatePreferredProvider(b);
  if (vErrN) return res.status(vErrN.status).json({ error: vErrN.error, message: vErrN.message });
  if (b.respectCharterAccepted !== true) return bad(res, 400, 'Respect charter must be accepted (respectCharterAccepted=true).');
  // v2.0.8 — Terms & Conditions are mandatory for every booking type.
  if (!termsAccepted(req.body)) return termsError(res);
  if (!b.patientName || typeof b.patientName !== 'string') return bad(res, 400, 'patientName required.');
  if (!['cash_receipt', 'instapay'].includes(b.paymentMethod)) return bad(res, 400, 'paymentMethod must be cash_receipt or instapay.');
  const calc = calculateNpwt(req.body);
  if (calc.error) return bad(res, 400, calc.error);
  // v2.1.1 — explicit written consent (NPWT is high-risk; same gate,
  // same consent fields as POST /bookings).
  if (requireHighRiskConsent(req, res, 'npwt')) return;
  // v2.1.16 (audit A2, step 3) — Doctor's order: an UPLOADED document
  // that actually exists (with order date + ordering doctor's licence),
  // not a free-text name + number.
  const orderDoc = validateDoctorOrder(req, res, req.user.phone);
  if (!orderDoc) return;
  const doctorOrder = b.doctorOrder && typeof b.doctorOrder === 'object' ? b.doctorOrder : null;
  const orderFreeText = doctorOrder && String(doctorOrder.doctorName || '').trim() && String(doctorOrder.orderNumber || '').trim()
    ? { doctorName: String(doctorOrder.doctorName).trim().slice(0, 120), orderNumber: String(doctorOrder.orderNumber).trim().slice(0, 80) }
    : null;
  // NPWT safety checklist — three attestations required at booking,
  // stored VERBATIM as submitted. The old fourth item
  // (woundPhotoConfirmed — a photo "to be provided at the first visit")
  // is REMOVED (audit B2, step 3): a photo that does not exist yet cannot
  // be honestly attested. The wound photo is required at COMPLETION
  // instead (see complete-provider + needsWoundPhotoAtCompletion).
  const sc = req.body?.safetyChecklist || {};
  const npwtChecklist = ['foamCountConfirmed', 'bleedingChecked', 'canisterChecked'];
  const missing = npwtChecklist.filter((k) => sc[k] !== true);
  if (missing.length) {
    return bad(res, 400, `NPWT safety checklist incomplete (missing: ${missing.join(', ')}). Foam count in/out, bleeding check and canister status are all required.`, { required: npwtChecklist, missing });
  }
  const triage = b.triage || {};
  const danger = Array.isArray(triage.dangerSigns) ? triage.dangerSigns.filter((x) => cat.DANGER_SIGNS.includes(x)) : [];
  if (triageRejects(triage)) {
    store.audit('booking.triage_rejected', req.user.phone, { danger });
    return res.status(422).json({
      error: 'emergency_triage',
      message: 'Danger sign detected. Do NOT book a home visit — call the ambulance now.',
      ambulance: '123', danger_signs: danger,
    });
  }
  const priced = priceBooking({ serviceCode: 'standard', distanceKm: b.distanceKm, hotelId: b.hotelId, transport: b.transport });
  if (priced.error === 'distance_required') return res.status(400).json({ error: 'distance_required', message: 'distanceKm or hotelId is required — the distance cannot be assumed to be 0.' });
  if (priced.error) return bad(res, 400, priced.error);
  if (priced.contract_required) return res.status(422).json({ error: 'contract_required', ...priced });
  // priceBooking with 'standard' prices the DISTANCE FEE only here (its
  // base is discarded): NPWT total + distance fee.
  const distanceFeeEgp = priced.distanceFeeEgp;
  const totalEgp = calc.totalEgp + distanceFeeEgp;
  // v2.1.2 — receipt photo for online payment (InstaPay); cash rejects it.
  const receiptParsedNpwt = receiptFromBody(req.body, b.paymentMethod);
  if (receiptParsedNpwt.error) return bad(res, 400, receiptParsedNpwt.error);
  // v2.1.6 (C6): online payment without a receipt is rejected here.
  const receiptErrNpwt = receiptRequiredError(b.paymentMethod, receiptParsedNpwt);
  if (receiptErrNpwt) return bad(res, 400, receiptErrNpwt);
  const id = newId('bk');
  // v2.1.13: the client may decline the voucher (useVoucher=false).
  const vou = b.useVoucher === false ? null : findVoucher(req.user.phone, totalEgp);
  const booking = {
    id, kind: 'npwt', city: b.city || cat.DEFAULT_CITY, patientPhone: req.user.phone, patientName: capStr(b.patientName, 120),
    serviceCode: 'npwt', serviceName: 'NPWT — vacuum-assisted closure (real device only)', status: 'held',
    category: 'nursing', riskLevel: 'high',
    preferredProviderId: b.preferredProviderId || null,
    night: isNight(b.scheduledAt),
    amountEgp: totalEgp, baseEgp: calc.totalEgp, distanceFeeEgp,
    // v2.1.13 (M33/L17): commission base = the SERVICE portion only
    // (dressing visits); the equipment (rental + kits + canister) and
    // the distance fee are pass-through, kept in full by the provider.
    commissionBaseEgp: calc.serviceEgp, passThroughEgp: distanceFeeEgp + calc.equipmentEgp,
    npwtServiceEgp: calc.serviceEgp, npwtEquipmentEgp: calc.equipmentEgp,
    voucherId: vou ? vou.id : null, voucherDiscountEgp: vou ? vou.amountEgp : 0,
    amountPayableEgp: vou ? totalEgp - vou.amountEgp : totalEgp,
    distanceKm: priced.distanceKm, distanceBand: priced.band, distanceEstimate: true,
    transport: b.transport || 'none', hotelId: b.hotelId || null,
    currency: 'EGP', amountForeign: null, fxRate: null,
    paymentMethod: b.paymentMethod, respectCharterAccepted: true,
    payerRole: b.payerRole || null, // v2.1.13 (H6)
    termsAcceptedVersion: config.termsVersion, termsAcceptedAt: nowIso(),
    // v2.1.16 (audit A2/B1/B2, step 3) — uploaded order document (+ date
    // + licence) and consent against the NPWT risk text. The free-text
    // doctorOrder is display info only when sent. doctorOrderConfirmed
    // is false until the provider confirms against the stored document
    // at completion.
    doctorOrder: orderFreeText,
    doctorOrderDocumentId: orderDoc.documentId,
    doctorOrderDate: orderDoc.date,
    doctorOrderDoctorLicense: orderDoc.license,
    doctorOrderConfirmed: false, doctorOrderSeenByProvider: false,
    // v2.1.1 — explicit written consent (NPWT is high-risk).
    consent: buildHighRiskConsent('npwt'),
    npwt: {
      days: calc.days, dressings: calc.dressings,
      doctorOrder: orderFreeText,
      safetyChecklist: { foamCountConfirmed: sc.foamCountConfirmed === true, bleedingChecked: sc.bleedingChecked === true, canisterChecked: sc.canisterChecked === true },
      breakdown: calc.breakdown,
    },
    triage: { dangerSigns: danger, notes: triage.notes || null },
    address: b.address || null, scheduledAt: b.scheduledAt || null, notes: b.notes || null,
    alternateContact: b.alternateContact || null,
    providerId: null, commissionPct: null, providerShareEgp: null, appShareEgp: null,
    vitals: null, review: null, providerReview: null, complaint: false,
    circumventionHold: false, circumventionReportId: null,
    complaintStatus: null, complaintDeadline: null, complaintAt: null, complaintResolvedAt: null,
    settleableAt: null, cancelledAt: null, refundedAt: null, refundEgp: null,
    cashCollectedByProvider: b.paymentMethod === 'cash_receipt', // v2.1.13 (B1)
    overdue: false,
    createdAt: nowIso(), acceptedAt: null, providerConfirmedAt: null,
    patientConfirmedAt: null, reviewedAt: null, releasedAt: null, releaseMode: null,
  };
  attachReceipt(booking, receiptParsedNpwt);
  store.data.bookings[id] = booking;
  if (vou) { vou.status = 'used'; vou.usedAt = nowIso(); vou.usedBookingId = id; }
  store.audit('npwt_booking.created', req.user.phone, { bookingId: id, days: calc.days, dressings: calc.dressings, totalEgp, voucherId: booking.voucherId, voucherDiscountEgp: booking.voucherDiscountEgp });
  store.audit('booking.high_risk_consent', req.user.phone, { bookingId: id, serviceCode: 'npwt' });
  recordTermsAcceptance(req.user.phone);
  store.save();
  res.status(201).json(pubBooking(req, booking));
});

// ---------------------------------------------------------------- post-op
router.post('/postop', requireAuth, requireRole('patient'), (req, res) => {
  const b = normalizeBookingBody(req.body);
  const vErrP = validateBookingInput(b) || validatePreferredProvider(b);
  if (vErrP) return res.status(vErrP.status).json({ error: vErrP.error, message: vErrP.message });
  if (b.respectCharterAccepted !== true) return bad(res, 400, 'Respect charter must be accepted (respectCharterAccepted=true).');
  // v2.0.8 — Terms & Conditions are mandatory for every booking type.
  if (!termsAccepted(req.body)) return termsError(res);
  if (!b.patientName) return bad(res, 400, 'patientName required.');
  if (!b.surgeryType) return bad(res, 400, 'surgeryType required.');
  if (!['cash_receipt', 'instapay'].includes(b.paymentMethod)) return bad(res, 400, 'paymentMethod must be cash_receipt or instapay.');
  // v2.1.16 (audit A4 + A2/B1, step 3) — post-op care is HIGH-risk until
  // medically reviewed: the same triage rejection, explicit written
  // consent (against the postop risk text) and doctor-order gates as
  // every high-risk service. The order here is a surgeon
  // discharge/transfer order DOCUMENT that must actually exist on the
  // patient's record, with its date and the surgeon's licence number.
  if (requireHighRiskConsent(req, res, 'postop')) return;
  const orderDoc = validateDoctorOrder(req, res, req.user.phone);
  if (!orderDoc) return;
  const doctorOrderDocumentId = orderDoc.documentId;
  // Emergency triage — ANY danger sign rejects the booking, exactly
  // like the main booking path (422 emergency_triage).
  const triage = b.triage || {};
  const danger = Array.isArray(triage.dangerSigns) ? triage.dangerSigns.filter((x) => cat.DANGER_SIGNS.includes(x)) : [];
  if (triageRejects(triage)) {
    store.audit('postop.triage_rejected', req.user.phone, { danger });
    return res.status(422).json({
      error: 'emergency_triage',
      message: 'Danger sign detected. Do NOT book a home visit — call the ambulance now.',
      ambulance: '123', danger_signs: danger,
    });
  }
  const priced = priceBooking({ serviceCode: 'postop', distanceKm: b.distanceKm, hotelId: b.hotelId, transport: b.transport });
  if (priced.error === 'distance_required') return res.status(400).json({ error: 'distance_required', message: 'distanceKm or hotelId is required — the distance cannot be assumed to be 0.' });
  if (priced.error) return bad(res, 400, priced.error);
  if (priced.contract_required) return res.status(422).json({ error: 'contract_required', ...priced });
  // v2.1.2 — receipt photo for online payment (InstaPay); cash rejects it.
  const receiptParsedPostop = receiptFromBody(req.body, b.paymentMethod);
  if (receiptParsedPostop.error) return bad(res, 400, receiptParsedPostop.error);
  // v2.1.6 (C6): online payment without a receipt is rejected here.
  const receiptErrPostop = receiptRequiredError(b.paymentMethod, receiptParsedPostop);
  if (receiptErrPostop) return bad(res, 400, receiptErrPostop);
  const id = newId('bk');
  // v2.0.9 — loyalty voucher (same rule as standard bookings).
  // v2.1.13: the client may decline the voucher (useVoucher=false).
  const vou = b.useVoucher === false ? null : findVoucher(req.user.phone, priced.totalEgp);
  const booking = {
    id, kind: 'postop', city: b.city || cat.DEFAULT_CITY, patientPhone: req.user.phone, patientName: capStr(b.patientName, 120),
    serviceCode: 'postop', serviceName: cat.SERVICES.postop.name_en, status: 'held',
    category: 'nursing', riskLevel: cat.SERVICES.postop.riskLevel || 'standard',
    preferredProviderId: b.preferredProviderId || null,
    night: isNight(b.scheduledAt),
    amountEgp: priced.totalEgp, baseEgp: priced.baseEgp, distanceFeeEgp: priced.distanceFeeEgp,
    // v2.1.13 (M33): commission base = service only; the distance fee
    // is pass-through, kept in full by the provider.
    commissionBaseEgp: priced.baseEgp, passThroughEgp: priced.distanceFeeEgp,
    voucherId: vou ? vou.id : null, voucherDiscountEgp: vou ? vou.amountEgp : 0,
    amountPayableEgp: vou ? priced.totalEgp - vou.amountEgp : priced.totalEgp,
    distanceKm: priced.distanceKm, distanceBand: priced.band, distanceEstimate: true,
    transport: b.transport || 'none', hotelId: b.hotelId || null,
    currency: 'EGP', amountForeign: null, fxRate: null,
    paymentMethod: b.paymentMethod, respectCharterAccepted: true,
    payerRole: b.payerRole || null, // v2.1.13 (H6)
    termsAcceptedVersion: config.termsVersion, termsAcceptedAt: nowIso(),
    // v2.1.16 (audit A4 + A2/B1, step 3) — the real triage answers
    // (rejected above when they trip), the surgeon order document
    // reference (+ date + licence) and the recorded explicit consent
    // against the postop risk text. riskLevel comes from the catalog ('high').
    doctorOrderDocumentId,
    doctorOrderDate: orderDoc.date,
    doctorOrderDoctorLicense: orderDoc.license,
    consent: buildHighRiskConsent('postop'),
    triage: { dangerSigns: danger, notes: triage.notes ? capStr(triage.notes, 1000) : null },
    surgeryType: b.surgeryType, surgeonInstructions: b.surgeonInstructions || null,
    dressingSchedule: b.dressingSchedule || null, drainNotes: b.drainNotes || null,
    address: b.address || null, scheduledAt: b.scheduledAt || null, notes: b.notes || null,
    providerId: null, commissionPct: null, providerShareEgp: null, appShareEgp: null,
    vitals: null, review: null, providerReview: null, complaint: false,
    circumventionHold: false, circumventionReportId: null,
    complaintStatus: null, complaintDeadline: null, complaintAt: null, complaintResolvedAt: null,
    settleableAt: null, cancelledAt: null, refundedAt: null, refundEgp: null,
    cashCollectedByProvider: b.paymentMethod === 'cash_receipt', // v2.1.13 (B1)
    overdue: false,
    createdAt: nowIso(), acceptedAt: null, providerConfirmedAt: null,
    patientConfirmedAt: null, reviewedAt: null, releasedAt: null, releaseMode: null,
  };
  attachReceipt(booking, receiptParsedPostop);
  store.data.bookings[id] = booking;
  if (vou) { vou.status = 'used'; vou.usedAt = nowIso(); vou.usedBookingId = id; }
  store.audit('postop.created', req.user.phone, { bookingId: id, surgeryType: b.surgeryType, totalEgp: booking.amountEgp, voucherId: booking.voucherId, voucherDiscountEgp: booking.voucherDiscountEgp, doctorOrderDocumentId });
  recordTermsAcceptance(req.user.phone);
  store.save();
  res.status(201).json(pubBooking(req, booking));
});

// ---------------------------------------------------------------- admin
router.post('/admin/pin/verify', (req, res) => {
  const pin = String(req.body?.pin || '');
  const rec = store.data.adminPin;
  // v2.1.1 (audit #16): lockout is PER-IP (a global lockout let any IP
  // lock out the real admin). Errors are generic — no attemptsLeft or
  // lockedUntil in responses (M12).
  const ip = req.ip || 'unknown';
  const attempts = store.data.adminPinAttempts || (store.data.adminPinAttempts = {});
  const ipRec = attempts[ip] || (attempts[ip] = { failures: 0, lockedUntil: null });
  if (ipRec.lockedUntil && new Date(ipRec.lockedUntil).getTime() > Date.now()) {
    return res.status(423).json({ error: 'locked', message: 'Admin PIN is temporarily locked. Try again later.' });
  }
  if (!/^\d{6,}$/.test(pin) || !bcrypt.compareSync(pin, rec.hash)) {
    ipRec.failures = (ipRec.failures || 0) + 1;
    if (ipRec.failures >= config.adminPinMaxAttempts) {
      ipRec.lockedUntil = new Date(Date.now() + config.adminPinLockMinutes * 60 * 1000).toISOString();
      ipRec.failures = 0;
      store.audit('admin.pin_locked', ip, { attempts: config.adminPinMaxAttempts }, ip);
    } else {
      store.audit('admin.pin_failed', ip, { failures: ipRec.failures }, ip);
    }
    store.save();
    return res.status(401).json({ error: 'unauthorized', message: 'Wrong admin PIN.' });
  }
  ipRec.failures = 0;
  ipRec.lockedUntil = null;
  store.save();
  store.audit('admin.pin_verified', 'admin', {}, ip);
  // v2.1.13 (L15): the admin session is 12 hours (config.adminSessionTtl),
  // not 30 minutes — the old 30*60 here lied to the client.
  res.json({ ok: true, token: issueAdminToken(), expiresInSeconds: 12 * 60 * 60, role: 'admin' });
});

router.get('/admin/dashboard', requireAdmin, (req, res) => {
  // Aggregate view the web frontend expects, with its field names.
  const providers = Object.values(store.data.providers).map((p) => {
    const pub = store.publicProvider(p, { admin: true });
    return { ...pub, licenceLast4: pub.licenseLast4, rating: pub.ratingAvg, visits: pub.completedVisits };
  });
  // v2.1.13 (M24): the dashboard SOS list shows OPEN alerts by
  // default; ?sos=all returns resolved ones too.
  const sosFilter = String(req.query.sos || 'open');
  const sosAlerts = store.data.sos.slice().reverse()
    .filter((s) => sosFilter === 'all' || s.status !== 'resolved')
    .map((s) => ({ ...s, createdAt: s.at }));
  const overdue = Object.values(store.data.bookings)
    .filter((b) => b.overdue && ['accepted', 'provider_confirmed'].includes(b.status))
    .map((b) => ({ id: b.id, service: b.serviceName, startedAt: b.acceptedAt, providerId: b.providerId }));
  const bookings = Object.values(store.data.bookings).slice(-100).reverse().map((b) => ({
    id: b.id, service: b.serviceCode, serviceName: b.serviceName, total: b.amountEgp, status: b.status, createdAt: b.createdAt,
  }));
  const auditLog = store.data.audit.slice(-100).reverse().map((a) => ({
    createdAt: a.ts, action: a.action, actor: a.actor, detail: JSON.stringify(a.details || {}),
  }));
  // v2.0.8 — circumvention reports ("تقرير التفاف") + pattern flags,
  // shown in the admin dashboard next to SOS / complaints.
  const circumventionReports = (store.data.circumventionReports || []).slice().reverse().map((r) => ({ ...r, createdAt: r.at }));
  // v2.0.9 — active promo-month override + promo months used this year.
  const promoNow = activePromo();
  // v2.1.0 — Quseir doctors directory (admin sees phone numbers; the
  // provider list is read-only and patient-side never sees them).
  const doctors = (store.data.doctors || []).map((d) => publicDoctor(d, { includePhone: true }));
  res.json({ providers, sosAlerts, lateVisits: overdue, bookings, auditLog, circumventionReports, circumventionFlags: circumventionFlags(),
    promo: promoNow ? { active: true, commissionPct: promoNow.commissionPct, until: promoNow.until || null, source: promoNow.source } : { active: false, commissionPct: null, until: null },
    promoMonthsUsed: store.data.promoMonths || {},
    // v2.1.4 — launch-month shift offer state (default OFF until launch).
    // SUPERSEDED v2.1.14 — the offer is a no-op (reference == launch
    // prices); kept for the toggle UI only.
    launchOffer: (() => { const lo = activeLaunchOffer(); return lo ? { active: true, until: lo.until || null, setAt: lo.setAt || null } : { active: false, until: null }; })(),
    // v2.1.14 — first-visit discount + referral credit states.
    firstVisitOffer: (() => { const o = activeFirstVisitOffer(); return o ? { active: true, until: o.until || null, setAt: o.setAt || null } : { active: false, until: null }; })(),
    referralOffer: (() => { const o = activeReferralOffer(); return o ? { active: true, until: o.until || null, setAt: o.setAt || null } : { active: false, until: null }; })(),
    // v2.1.14 — volume-stepped commission: current band + full schedule
    // + the last two completed months' volumes + next band threshold.
    commission: (() => {
      const st = commissionBandState();
      const cur = monthKey();
      const m1 = prevMonthKey(cur);
      const m2 = prevMonthKey(m1);
      const next = cat.COMMISSION_SCHEDULE[st.index + 1] || null;
      return { ...st, months: [{ month: m1, volume: monthlyVolume(m1) }, { month: m2, volume: monthlyVolume(m2) }], nextBand: next ? { index: st.index + 1, name: next.name, nameAr: next.nameAr, minVolume: next.minVolume, rates: { ...next.rates } } : null };
    })(),
    doctors, doctorsCount: doctors.length,
    medicalFileInterestCount: (store.data.medicalFileInterest || {}).count || 0,
    settlementsCount: (store.data.settlements || []).length,
    // v2.1.2 — review queue + receipts awaiting review.
    pendingApplicationsCount: Object.values(store.data.providers).filter((p) => p.status === 'pending').length,
    pendingReceipts: Object.values(store.data.bookings).filter((b) => b.receipt && b.receipt.status === 'pending').map((b) => ({ id: b.id, status: b.status, serviceName: b.serviceName, amountEgp: b.amountEgp, createdAt: b.createdAt })),
    // v2.1.3 — monthly package requests (admin queue) + package bookings
    // + the launch-offer flag state. Requests carry the patient phone
    // (admin-only endpoint — the admin needs it to contact the patient).
    packageRequests: (store.data.packageRequests || []).slice().reverse(),
    packageBookings: Object.values(store.data.bookings).filter((b) => b.kind === 'package').slice().reverse().map((b) => ({
      id: b.id, packageType: b.packageType, level: b.level || null, currency: b.currency || 'EGP', status: b.status, total: b.amountEgp,
      amountForeign: b.amountForeign || null, totalEgp: b.amountEgp,
      startDate: b.startDate, endDate: b.endDate, daysCompleted: b.daysCompleted || 0,
      extraDaysCompleted: b.extraDaysCompleted || 0, providerId: b.providerId,
      substituteProviderId: b.substituteProviderId || null, createdAt: b.createdAt,
    })),
    packageOffer: store.data.packageOffer || null,
    packageOvertimePremiumWaived: packageOvertimePremiumWaived(),
    // v2.1.5 — broadcast audience: total registered FCM tokens, and how
    // many distinct phones have at least one device. No tokens or phone
    // numbers are ever returned.
    // v2.1.10 — broadcastUsers used to count ONLY phones with a registered
    // FCM device, so the tab showed 0/0 even when user accounts existed
    // (the send audience is accounts + devices). It now counts the true
    // audience — distinct phones with an account OR a device — the same
    // number the broadcast dry-run reports as `users`. broadcastAccounts
    // is the registered-account count, shown separately so the tab labels
    // all three numbers honestly.
    // v2.1.13 (L1): broadcast device counts reflect ACTIVE devices
    // only (a device with no successful send in 60 days is pruned).
    broadcastDevices: notify.totalActiveDevices(),
    broadcastAccounts: Object.keys(store.data.users || {}).length,
    broadcastUsers: new Set([...Object.keys(store.data.users || {}), ...Object.keys(store.data.devices || {})]).size,
    // v2.1.6 — C8 anomaly flags (fake-visit farming signals) + C7
    // package bulk-review queue + C1 new-device logins. Phones are
    // shown here (admin-only endpoint) so the admin can act on them.
    anomalyFlags: anomalyFlags(),
    packageReviewRequired: Object.values(store.data.bookings).filter((b) => b.kind === 'package' && b.packageReviewRequired).map((b) => ({
      id: b.id, providerId: b.providerId, status: b.status, reason: b.packageReviewReason || null,
      daysLogged: (b.daysLog || []).length, daysConfirmed: (b.daysLog || []).filter((d) => d.patientConfirmed).length,
      createdAt: b.createdAt,
    })),
    newDeviceLogins: (store.data.audit || []).filter((a) => a.action === 'auth.phone_login_new_device').slice(-20).reverse().map((a) => ({
      phone: a.actor, at: a.ts, deviceId: a.details?.deviceId || null, role: a.details?.role || null,
    })),
  });
});

// v2.1.5 — admin broadcast: one message to every user (in-app record +
// FCM push, never SMS — the notification is non-critical). dryRun=true
// only counts the audience: it sends nothing, stores nothing and
// audits nothing. FCM tokens and phone numbers are never returned.
router.post('/admin/broadcast', requireAdmin, async (req, res) => {
  const title = typeof req.body?.title === 'string' ? req.body.title.trim() : '';
  const body = typeof req.body?.body === 'string' ? req.body.body.trim() : '';
  if (!title || !body) return bad(res, 400, 'title and body are required.');
  if (title.length > 100) return bad(res, 400, 'title must be at most 100 characters.');
  if (body.length > 500) return bad(res, 400, 'body must be at most 500 characters.');
  const users = store.data.users || {};
  const devices = store.data.devices || {};
  const phones = new Set([...Object.keys(users), ...Object.keys(devices)]);
  const deviceCount = notify.totalActiveDevices();
  if (req.body?.dryRun === true) {
    return res.json({ ok: true, dryRun: true, devices: deviceCount, users: phones.size, delivered: 0, pushSent: 0, pushFailed: 0, sent: 0, failed: 0 });
  }
  // v2.1.13 (H9): split counters — delivered (in-app record written,
  // counted unless notifyUser throws), pushSent (FCM accepted),
  // pushFailed (FCM failed / no device). sent/failed are kept for
  // compatibility (sent = pushSent, failed = audience − pushSent).
  let delivered = 0, pushSent = 0, pushFailed = 0;
  for (const phone of phones) {
    let rec = null;
    try {
      rec = await notify.notifyUser(phone, {
        type: 'broadcast', titleAr: title, titleEn: title, bodyAr: body, bodyEn: body,
        data: { type: 'broadcast' }, critical: false,
      });
    } catch (e) {
      console.error('[broadcast] notify failed:', phone, e.message);
    }
    if (!rec) continue;
    delivered += 1;
    if (rec.pushStatus === 'sent') pushSent += 1; else pushFailed += 1;
  }
  const sent = pushSent;
  const failed = phones.size - pushSent;
  store.audit('admin.broadcast', 'admin', { title, devices: deviceCount, users: phones.size, delivered, pushSent, pushFailed, sent, failed });
  res.json({ ok: true, dryRun: false, devices: deviceCount, users: phones.size, delivered, pushSent, pushFailed, sent, failed });
});

// ---------------------------------------------------------------- v2.1.8
// POST /api/admin/password-reset { phone } — admin-only reset for users
// who forgot their password (no OTP channel exists yet, so there is no
// self-service reset). The admin tells the user the temporary password
// once (by phone/WhatsApp); the user MUST choose their own password on
// next login (mustChangePassword) and all of the account's live
// sessions are revoked. The temp password is returned ONLY in this one
// response — it is NEVER stored (only its bcrypt hash) and NEVER
// appears in the audit log (audit: admin.password_reset, phone only).
router.post('/admin/password-reset', requireAdmin, (req, res) => {
  const phone = normalizePhone(req.body?.phone);
  if (!phone) return bad(res, 400, 'Valid Egyptian phone number required (01xxxxxxxxx).');
  const userRec = store.data.users[phone];
  if (!userRec) return res.status(404).json({ error: 'not_found', message: 'No account with this phone number.' });
  const hadPassword = typeof userRec.passwordHash === 'string' && !!userRec.passwordHash;
  const tempPassword = generateTempPassword();
  userRec.passwordHash = hashPassword(tempPassword);
  userRec.passwordSetAt = nowIso();
  userRec.mustChangePassword = true;
  const sessionsRevoked = revokeUserRefreshTokens(phone);
  store.audit('admin.password_reset', 'admin', { phone, hadPassword, sessionsRevoked });
  store.save();
  res.json({ ok: true, phone, tempPassword, hadPassword, sessionsRevoked, mustChangePassword: true });
});

// v2.1.0 — persistence status (admin only): which backend holds the data
// and whether the Postgres fallback is active. No URLs or secrets here.
router.get('/admin/persistence', requireAdmin, (req, res) => {
  res.json({
    persistence: store.persistence,
    postgresConfigured: config.postgresConfigured(),
    postgresError: store.postgresError || null,
    note: store.persistence === 'postgres'
      ? 'Data lives in Postgres and survives redeploys.'
      : 'Data lives in the local data.json file and is WIPED on every redeploy. Add a Postgres service in Railway + DATABASE_URL to make it persistent.',
  });
});

router.get('/admin/settlements', requireAdmin, (req, res) => {
  const list = (store.data.settlements || []).slice().reverse();
  const providerId = req.query.providerId;
  // v2.1.13 (M31): each record exposes its paid state (paidAt null
  // until an admin marks it paid).
  const withPaid = (list.filter((x) => !providerId || x.providerId === providerId)).map((s) => ({ ...s, paid: !!s.paidAt }));
  res.json({ settlements: withPaid, count: withPaid.length });
});

// v2.1.13 (M31): mark a settlement PAID (money actually moved). The
// bonus paid flags (volumeBonusPaid / stayBonusPaid) are set ONLY here,
// never at generation (L19) — a generated-but-unpaid settlement must
// never mark a bonus as paid.
router.post('/admin/settlements/:id/mark-paid', requireAdmin, (req, res) => {
  const s = (store.data.settlements || []).find((x) => x.id === req.params.id);
  if (!s) return res.status(404).json({ error: 'not_found', message: 'Settlement not found.' });
  if (s.paidAt) return res.status(409).json({ error: 'already_paid', message: 'This settlement was already marked paid.', paidAt: s.paidAt });
  const paidRef = typeof req.body?.paidRef === 'string' ? req.body.paidRef.slice(0, 200) : null;
  s.paidAt = nowIso();
  s.paidBy = 'admin';
  s.paidRef = paidRef;
  const p = store.data.providers[s.providerId];
  if (p) {
    // Volume bonus: record the paid amount per month (current month +
    // any carryover month) so it is never paid twice.
    p.volumeBonusPaidByMonth = p.volumeBonusPaidByMonth || {};
    if ((s.totals?.volumeBonusEgp || 0) > 0 && s.totals?.volumeBonusMonth) {
      p.volumeBonusPaidByMonth[s.totals.volumeBonusMonth] = (p.volumeBonusPaidByMonth[s.totals.volumeBonusMonth] || 0) + s.totals.volumeBonusEgp;
      p.volumeBonusPaid = { month: s.totals.volumeBonusMonth, amountEgp: p.volumeBonusPaidByMonth[s.totals.volumeBonusMonth] };
    }
    if ((s.totals?.volumeBonusCarryoverEgp || 0) > 0 && s.totals?.volumeBonusCarryoverMonth) {
      p.volumeBonusPaidByMonth[s.totals.volumeBonusCarryoverMonth] = (p.volumeBonusPaidByMonth[s.totals.volumeBonusCarryoverMonth] || 0) + s.totals.volumeBonusCarryoverEgp;
    }
    if ((s.totals?.stayBonusEgp || 0) > 0) p.stayBonusPaid = true;
  }
  store.audit('settlement.marked_paid', 'admin', { settlementId: s.id, providerId: s.providerId, weekKey: s.weekKey, paidRef, volumeBonusEgp: s.totals?.volumeBonusEgp || 0, volumeBonusCarryoverEgp: s.totals?.volumeBonusCarryoverEgp || 0, stayBonusEgp: s.totals?.stayBonusEgp || 0 });
  store.save();
  res.json({ ...s, paid: true });
});

// v2.1.1 (audit #4): full data.json download for backup (admin JWT,
// rate-limited in app.js). Postgres stays disabled — this is the
// backup mitigation for the file store.
router.get('/admin/export', requireAdmin, (req, res) => {
  store.audit('admin.export', 'admin', {});
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Content-Disposition', 'attachment; filename="shifa-care-data.json"');
  res.send(JSON.stringify(store.data, null, 2));
});

router.get('/admin/providers', requireAdmin, (req, res) => {
  // v2.1.14 (item 11): optional ?city= filter (el-quseir | hurghada).
  const cityFilter = typeof req.query.city === 'string' && cat.isValidCity(req.query.city) ? req.query.city : null;
  res.json(Object.values(store.data.providers).filter((p) => !cityFilter || (p.city || 'el-quseir') === cityFilter).map((p) => ({
    ...store.publicProvider(p, { admin: true }),
    // v2.1.13 (M25): active bookings (accepted + provider_confirmed) —
    // the suspend warning the web UI shows before suspending.
    activeBookings: Object.values(store.data.bookings).filter((b) => b.providerId === p.id && ['accepted', 'provider_confirmed'].includes(b.status)).length,
  })));
});

router.post('/admin/providers/:id/tier', requireAdmin, (req, res) => {
  const p = store.data.providers[req.params.id];
  if (!p) return res.status(404).json({ error: 'not_found', message: 'Provider not found.' });
  const tier = req.body?.tier;
  if (typeof tier !== 'string' || !Object.hasOwn(cat.TIERS, tier)) return bad(res, 400, 'tier must be Starter, Pro or Elite.');
  const old = p.tier;
  p.tier = tier;
  store.audit('admin.tier_changed', 'admin', { providerId: p.id, from: old, to: tier });
  store.save();
  res.json(store.publicProvider(p, { admin: true }));
});

router.post('/admin/providers/:id/verify', requireAdmin, (req, res) => {
  const p = store.data.providers[req.params.id];
  if (!p) return res.status(404).json({ error: 'not_found', message: 'Provider not found.' });
  if (isReservedId(req.params.id)) return res.status(400).json({ error: 'validation_error', message: 'Invalid identifier.' });
  // v2.1.13 (H14): verification requires a PASSED interview (a logged
  // manual pass sets interviewStatus='passed' too) AND a licence on
  // file — a provider must never be activated on documents alone.
  if (p.interviewStatus !== 'passed') return res.status(409).json({ error: 'interview_required', message: 'Cannot verify: the provider has not passed the acceptance interview yet (interviewStatus must be passed).' });
  if (!p.licenseHash && !p.licenseLast4) return res.status(409).json({ error: 'license_required', message: 'Cannot verify: no licence on file for this provider.' });
  // v2.1.16 (audit A10, step 6): same activation gate as the
  // applications approve endpoint — admin-verified licence document
  // AND admin-verified identity document, for every active provider.
  if (!licenceDocumentVerified(p)) return res.status(409).json({ error: 'license_document_required', message: 'Cannot verify: no admin-verified licence document on file. The provider must upload a licence document (kind licence) and the admin must verify it first.' });
  if (!identityDocumentVerified(p)) return res.status(409).json({ error: 'identity_document_required', message: 'Cannot verify: no admin-verified identity document on file. The provider must upload an identity document (kind id) and the admin must verify it first.' });
  // v2.1.14 — ATS hard gates: approval is refused while any gate
  // fails (qualification / licence / national ID / >=1 certificate).
  const gates = atsGateCheck(p);
  if (!gates.passed) return res.status(409).json({ error: 'ats_gate_failed', message: 'Cannot verify: this application fails the automatic ATS screening.', failedGates: gates.failed });
  const verifiedCertificates = Number(req.body?.verifiedCertificates);
  if (Number.isFinite(verifiedCertificates)) {
    // v2.1.13 (L11): the legacy counter is unified with the new path —
    // +5 points each, cap 20 (4 certificates), same as catalog.js
    // POINTS.certificateMax.
    p.verifiedCertificates = Math.max(0, Math.min(4, Math.floor(verifiedCertificates))); // +5 pts each, max 20
  }
  // v2.1.1 (audit #29): the admin sets the VERIFIED role — the role is
  // no longer purely self-selected at registration.
  // v2.1.16 (audit B13, step 6): changing a role UP to doctor/physio
  // is now a TWO-STEP flow. A single admin request only RECORDS a
  // pending change (pendingRoleChange) and does NOT apply it; a second,
  // different admin must approve it (POST /admin/providers/:id/
  // verify-role, or this endpoint with confirmRoleChange:true and a
  // different approvedBy name). The upgrade also requires a VERIFIED
  // licence document for THAT profession. Role changes DOWNWARD or to
  // assistant/nurse keep the existing single-admin path and apply at
  // once. Every applied role change is audit-logged with the prior
  // role (admin.role_changed: from/to/requestedBy/approvedBy).
  const requestedRole = req.body?.role || req.body?.providerType || null;
  if (req.body?.role && req.body?.providerType && req.body.role !== req.body.providerType) {
    return bad(res, 400, 'role and providerType must agree.');
  }
  if (requestedRole && !['assistant', 'nurse', 'doctor', 'physio'].includes(requestedRole)) return bad(res, 400, 'role must be assistant, nurse, doctor or physio.');
  let pendingRoleChangeRecorded = null;
  // The confirm step below may only approve a pending change that
  // ALREADY existed when this request arrived — one request can never
  // both request and approve the same change.
  const hadPendingRoleChange = !!(p.pendingRoleChange && p.pendingRoleChange.to);
  if (requestedRole && requestedRole !== p.role && req.body?.confirmRoleChange !== true) {
    const adminName = adminLabel(req);
    if (requestedRole === 'doctor' || requestedRole === 'physio') {
      // (a) verified profession-matched licence document.
      if (!licenceDocumentVerified(p)) return res.status(409).json({ error: 'license_document_required', message: `Cannot change the role to ${requestedRole}: no admin-verified licence document on file for this provider.` });
      if (p.licenseVerifiedProfession && p.licenseVerifiedProfession !== requestedRole) {
        return res.status(409).json({ error: 'license_profession_mismatch', message: `Cannot change the role to ${requestedRole}: the verified licence document is for ${p.licenseVerifiedProfession}, not ${requestedRole}. Verify the ${requestedRole} licence document first.` });
      }
      // A supplied specialty is validated now (it is required at
      // approval time for doctors); an invalid one fails fast.
      let pendingSpecialty = null;
      if (req.body?.specialty != null) {
        pendingSpecialty = String(req.body.specialty).trim();
        if (!cat.DOCTOR_SPECIALTIES.includes(pendingSpecialty)) return bad(res, 400, `specialty must be one of: ${cat.DOCTOR_SPECIALTIES.join(', ')}.`);
      }
      // (b) two-step: record PENDING, do NOT apply the role.
      p.pendingRoleChange = {
        to: requestedRole,
        requestedBy: adminName,
        requestedAt: nowIso(),
        reason: String(req.body?.reason || '').slice(0, 500) || null,
        specialty: pendingSpecialty,
      };
      pendingRoleChangeRecorded = p.pendingRoleChange;
      store.audit('admin.role_change_requested', 'admin', { providerId: p.id, from: p.role, to: requestedRole, requestedBy: adminName, reason: p.pendingRoleChange.reason });
    } else {
      const from = p.role;
      p.role = requestedRole;
      p.providerType = requestedRole;
      store.audit('admin.role_changed', 'admin', { providerId: p.id, from, to: requestedRole, requestedBy: adminName, approvedBy: adminName });
    }
  }
  // Second step via this endpoint: confirmRoleChange:true with a
  // DIFFERENT admin name applies a pending doctor/physio change that
  // already existed before this request (see hadPendingRoleChange).
  if (req.body?.confirmRoleChange === true) {
    if (!hadPendingRoleChange) return res.status(409).json({ error: 'no_pending_role_change', message: 'No pending role change to confirm. Request one first (POST /api/admin/providers/:id/verify with role doctor or physio).' });
    const pending = p.pendingRoleChange;
    const approvedBy = String(req.body?.approvedBy || '').trim();
    if (!approvedBy || approvedBy.length < 2) return bad(res, 400, 'approvedBy (the approving admin name) is required and must differ from the requesting admin.');
    if (approvedBy === pending.requestedBy) return res.status(409).json({ error: 'same_admin', message: 'The approving admin must be different from the admin who requested the role change.' });
    if (!licenceDocumentVerified(p) || (p.licenseVerifiedProfession && p.licenseVerifiedProfession !== pending.to)) {
      return res.status(409).json({ error: 'license_document_required', message: `Cannot approve the role change to ${pending.to}: no admin-verified licence document for that profession.` });
    }
    let specialty = pending.specialty || null;
    if (req.body?.specialty != null) {
      specialty = String(req.body.specialty).trim();
      if (!cat.DOCTOR_SPECIALTIES.includes(specialty)) return bad(res, 400, `specialty must be one of: ${cat.DOCTOR_SPECIALTIES.join(', ')}.`);
    }
    if (pending.to === 'doctor') {
      specialty = specialty || p.specialty || (p.cv && p.cv.specialty) || null;
      if (!specialty || !cat.DOCTOR_SPECIALTIES.includes(specialty)) return res.status(409).json({ error: 'specialty_required', message: 'A doctor needs a confirmed specialty from the approved list before the role change can be approved.' });
    }
    applyPendingRoleChange(p, approvedBy, specialty);
  }
  // A doctor's specialty must be confirmed at verification time: the
  // admin may set/confirm it here (validated against the list); a
  // doctor record with no listed specialty is refused.
  if (req.body?.specialty != null && p.role === 'doctor') {
    const sp = String(req.body.specialty).trim();
    if (!cat.DOCTOR_SPECIALTIES.includes(sp)) return bad(res, 400, `specialty must be one of: ${cat.DOCTOR_SPECIALTIES.join(', ')}.`);
    p.specialty = sp;
    p.cv = { ...(p.cv || {}), specialty: sp };
  }
  if (p.role === 'doctor') {
    const sp = p.specialty || (p.cv && p.cv.specialty) || null;
    if (!sp || !cat.DOCTOR_SPECIALTIES.includes(sp)) return res.status(409).json({ error: 'specialty_required', message: 'A doctor needs a confirmed specialty from the approved list before verification.' });
  }
  p.status = 'verified';
  p.roleVerified = true;
  recomputeProviderPoints(p);
  refreshCvEvaluation(p);
  store.audit('admin.provider_verified', 'admin', { providerId: p.id, verifiedCertificates: p.verifiedCertificates, role: p.role, pendingRoleChange: pendingRoleChangeRecorded ? { to: pendingRoleChangeRecorded.to, requestedBy: pendingRoleChangeRecorded.requestedBy } : null });
  store.save();
  res.json(store.publicProvider(p, { admin: true, points: p.points }));
});

// v2.1.16 (audit B13, step 6) — second-admin approval of a pending
// doctor/physio role change (see the verify endpoint above). The
// approver is named in the body (approvedBy) and MUST differ from the
// admin who requested the change (pendingRoleChange.requestedBy).
// The app has one shared admin session (single ADMIN_PIN), so the two
// admins are distinguished by their declared names, recorded in the
// audit log — a procedural four-eyes check. The licence document is
// re-checked (still verified for the target profession), and a doctor
// change needs a confirmed specialty from the approved list.
router.post('/admin/providers/:id/verify-role', requireAdmin, (req, res) => {
  const p = store.data.providers[req.params.id];
  if (!p) return res.status(404).json({ error: 'not_found', message: 'Provider not found.' });
  const pending = p.pendingRoleChange;
  if (!pending || !pending.to) return res.status(409).json({ error: 'no_pending_role_change', message: 'No pending role change for this provider. Request one first (POST /api/admin/providers/:id/verify with role doctor or physio).' });
  if (!['doctor', 'physio'].includes(pending.to)) return res.status(409).json({ error: 'invalid_pending_role', message: 'Only doctor/physio role changes need a second approval.' });
  const approvedBy = String(req.body?.approvedBy || req.body?.adminName || '').trim();
  if (!approvedBy || approvedBy.length < 2) return bad(res, 400, 'approvedBy (the approving admin name) is required and must differ from the requesting admin.');
  if (approvedBy === pending.requestedBy) return res.status(409).json({ error: 'same_admin', message: 'The approving admin must be different from the admin who requested the role change.' });
  if (!licenceDocumentVerified(p)) return res.status(409).json({ error: 'license_document_required', message: `Cannot approve the role change to ${pending.to}: no admin-verified licence document on file.` });
  if (p.licenseVerifiedProfession && p.licenseVerifiedProfession !== pending.to) {
    return res.status(409).json({ error: 'license_profession_mismatch', message: `Cannot approve the role change to ${pending.to}: the verified licence document is for ${p.licenseVerifiedProfession}, not ${pending.to}.` });
  }
  let specialty = pending.specialty || null;
  if (req.body?.specialty != null) {
    specialty = String(req.body.specialty).trim();
    if (!cat.DOCTOR_SPECIALTIES.includes(specialty)) return bad(res, 400, `specialty must be one of: ${cat.DOCTOR_SPECIALTIES.join(', ')}.`);
  }
  if (pending.to === 'doctor') {
    specialty = specialty || p.specialty || (p.cv && p.cv.specialty) || null;
    if (!specialty || !cat.DOCTOR_SPECIALTIES.includes(specialty)) return res.status(409).json({ error: 'specialty_required', message: 'A doctor needs a confirmed specialty from the approved list before the role change can be approved.' });
  }
  const applied = applyPendingRoleChange(p, approvedBy, specialty);
  res.json({ ...store.publicProvider(p, { admin: true, points: p.points }), roleChanged: applied });
});

// v2.1.1 — admin interview decision (manual-review pass/fail, or allow a
// retake after a red-flag / exhausted attempts).
router.post('/admin/providers/:id/interview', requireAdmin, (req, res) => {
  const p = store.data.providers[req.params.id];
  if (!p) return res.status(404).json({ error: 'not_found', message: 'Provider not found.' });
  const decision = req.body?.decision;
  if (!['pass', 'fail', 'allow-retake'].includes(decision)) return bad(res, 400, "decision must be pass, fail or allow-retake.");
  if (decision === 'pass') {
    if (p.interviewStatus !== 'manual-review') return bad(res, 409, 'Only a manual-review interview can be passed by admin.');
    p.interviewStatus = 'passed';
    p.interviewPoints = cat.POINTS.interview.manualReviewPts; // 10
    p.canRetakeAt = null;
    recomputeProviderPoints(p);
    store.audit('admin.interview_passed', 'admin', { providerId: p.id, interviewPoints: p.interviewPoints, previousStatus: 'manual-review' });
  } else if (decision === 'fail') {
    // v2.1.13 (L13): fail is guarded to manual-review/failed states
    // only — an admin cannot fail a provider who already passed (or one
    // who never took the interview).
    if (!['manual-review', 'failed'].includes(p.interviewStatus)) return bad(res, 409, `Only a manual-review or failed interview can be failed by admin (status is ${p.interviewStatus}).`);
    const previousStatus = p.interviewStatus;
    p.interviewStatus = 'failed';
    p.interviewPoints = 0;
    p.canRetakeAt = new Date(Date.now() + config.interviewRetakeDays * 24 * 60 * 60 * 1000).toISOString();
    store.audit('admin.interview_failed', 'admin', { providerId: p.id, previousStatus });
  } else {
    // v2.1.13 (L14): allow-retake requires a red flag or a manual-review
    // decision — a plain fail goes through the normal 7-day cooldown.
    if (!(p.redFlagCount > 0 || p.interviewStatus === 'manual-review')) return bad(res, 409, 'A retake can only be allowed after a red-flag failure or a manual-review decision.');
    // allow-retake: clears the cooldown AND the red-flag approval gate.
    p.canRetakeAt = null;
    p.redFlagApprovalRequired = false;
    p.redFlagRetakeAllowed = true;
    store.audit('admin.interview_retake_allowed', 'admin', { providerId: p.id });
  }
  store.save();
  res.json(store.publicProvider(p, { admin: true, points: p.points }));
});

// v2.1.1 — admin credentials: append a certificate / course / language
// entry (unverified until verified below), and verify one by index.
router.post('/admin/providers/:id/credentials', requireAdmin, (req, res) => {
  const p = store.data.providers[req.params.id];
  if (!p) return res.status(404).json({ error: 'not_found', message: 'Provider not found.' });
  const kind = req.body?.kind;
  if (!['certificate', 'course', 'language'].includes(kind)) return bad(res, 400, "kind must be certificate, course or language.");
  const name = String(req.body?.name || '').trim().slice(0, 200);
  if (!name) return bad(res, 400, 'name required.');
  const verified = req.body?.verified === true;
  // v2.1.14 — optional expiry date for the credential (ISO date): an
  // expired credential stops counting toward points until renewed.
  // A verified credential added here is stamped verifiedAt = now.
  const expiresAt = req.body?.expiresAt && Number.isFinite(new Date(req.body.expiresAt).getTime())
    ? new Date(req.body.expiresAt).toISOString() : null;
  const verifiedAt = verified ? nowIso() : null;
  // v2.1.13 (M22): no duplicate names per kind (normalised: trim,
  // lowercase, collapse whitespace) — the same certificate must not be
  // added twice and scored twice.
  const normName = (s) => String(s || '').trim().toLowerCase().replace(/\s+/g, ' ');
  const listForKind = kind === 'certificate' ? (p.certificates || []) : kind === 'course' ? (p.courses || []) : (p.languageCertificates || []);
  if (listForKind.some((e) => normName(e.name || e.certificateName) === normName(name))) {
    return res.status(409).json({ error: 'conflict', message: `A ${kind} with this name already exists for this provider.` });
  }
  // v2.1.13 (M22): linking an uploaded document requires verified:true
  // AND the document id to exist in the provider's documents.
  let documentId = null;
  if (req.body?.documentId) {
    if (!verified) return bad(res, 400, 'Linking an uploaded document requires verified:true.');
    documentId = String(req.body.documentId);
    if (!(p.documents || []).some((d) => d.id === documentId)) return bad(res, 400, 'documentId does not match any uploaded document for this provider.');
  }
  if (kind === 'certificate') {
    p.certificates = p.certificates || [];
    p.certificates.push({ name, verified, documentId, ...(verifiedAt ? { verifiedAt } : {}), ...(expiresAt ? { expiresAt } : {}) });
  } else if (kind === 'course') {
    p.courses = p.courses || [];
    p.courses.push({ name, verified, documentId, ...(verifiedAt ? { verifiedAt } : {}), ...(expiresAt ? { expiresAt } : {}) });
  } else {
    const language = String(req.body?.language || '').trim().toLowerCase().slice(0, 10);
    if (!language) return bad(res, 400, 'language required for a language certificate.');
    p.languageCertificates = p.languageCertificates || [];
    p.languageCertificates.push({ language, certificateName: name, verified, documentId });
  }
  recomputeProviderPoints(p);
  refreshCvEvaluation(p);
  store.audit('admin.credential_added', 'admin', { providerId: p.id, kind, name, verified, documentId });
  store.save();
  res.status(201).json(store.publicProvider(p, { admin: true, points: p.points }));
});

router.post('/admin/providers/:id/credentials/:index/verify', requireAdmin, (req, res) => {
  const p = store.data.providers[req.params.id];
  if (!p) return res.status(404).json({ error: 'not_found', message: 'Provider not found.' });
  const idx = Number(req.params.index);
  if (!Number.isInteger(idx) || idx < 0) return bad(res, 400, 'index must be a non-negative integer.');
  // The kind is inferred from the index across the three arrays in
  // order: certificates, then courses, then languageCertificates — OR
  // pass ?kind=certificate|course|language to target one array.
  const kind = req.query.kind || req.body?.kind;
  let arr;
  if (kind === 'certificate') arr = p.certificates || [];
  else if (kind === 'course') arr = p.courses || [];
  else if (kind === 'language') arr = p.languageCertificates || [];
  else arr = [...(p.certificates || []), ...(p.courses || []), ...(p.languageCertificates || [])];
  const entry = arr[idx];
  if (!entry) return res.status(404).json({ error: 'not_found', message: 'Credential not found at that index.' });
  entry.verified = req.body?.verified !== false;
  // v2.1.14 — verification timestamp (re-evaluation cycle): the admin
  // may backdate it (verifiedAt) for a verification done earlier.
  // Un-verifying clears the stamp; the entry stops counting at once.
  if (entry.verified) {
    const vat = req.body?.verifiedAt ? new Date(req.body.verifiedAt).getTime() : NaN;
    entry.verifiedAt = Number.isFinite(vat) ? new Date(vat).toISOString() : nowIso();
  } else delete entry.verifiedAt;
  recomputeProviderPoints(p);
  refreshCvEvaluation(p);
  store.audit('admin.credential_verified', 'admin', { providerId: p.id, kind: kind || 'any', index: idx, verified: entry.verified });
  store.save();
  res.json(store.publicProvider(p, { admin: true, points: p.points }));
});

// v2.1.1 — buddy: a new provider is paired with an ELITE provider
// (90-day program: the buddy supports the newcomer; the stay bonus is
// the retention reward).
router.post('/admin/providers/:id/buddy', requireAdmin, (req, res) => {
  const p = store.data.providers[req.params.id];
  if (!p) return res.status(404).json({ error: 'not_found', message: 'Provider not found.' });
  const buddyId = String(req.body?.buddyProviderId || '');
  if (isReservedId(buddyId)) return bad(res, 400, 'Invalid buddyProviderId.');
  const buddy = store.data.providers[buddyId];
  if (!buddy) return res.status(404).json({ error: 'not_found', message: 'Buddy provider not found.' });
  if (buddy.tier !== 'Elite') return bad(res, 400, 'The buddy must be an Elite provider.');
  if (buddyId === p.id) return bad(res, 400, 'A provider cannot be their own buddy.');
  p.buddyId = buddyId;
  store.audit('admin.buddy_assigned', 'admin', { providerId: p.id, buddyProviderId: buddyId });
  store.save();
  res.json(store.publicProvider(p, { admin: true }));
});

// ---------------------------------------------------------------- v2.0.9 — promo months (admin)
// Promo months (owner decision 26 Nov 2026): at most 2 months per
// calendar year, announced in advance; the admin may lower the app
// commission for new bookings or set it to 0% for a month. The override
// applies ONLY to bookings accepted while it is active — already-accepted
// bookings keep their locked commissionPct. While a 0% promo is active,
// the cash volume bonus is PAUSED (titles still awarded).
// Set:  POST /api/admin/promo { commissionPct: 0–100, until?: ISO date }
// Clear: POST /api/admin/promo { commissionPct: null }
router.post('/admin/promo', requireAdmin, (req, res) => {
  const pct = req.body?.commissionPct;
  // Clear the live override — tier rates resume immediately.
  if (pct === null || pct === undefined) {
    const was = store.data.promo;
    store.data.promo = null;
    store.audit('admin.promo_cleared', 'admin', { was: was ? { commissionPct: was.commissionPct, until: was.until } : null });
    store.save();
    return res.json({ ok: true, promo: { active: false, commissionPct: null, until: null } });
  }
  const n = Number(pct);
  if (!Number.isInteger(n) || n < 0 || n > 100) return bad(res, 400, 'commissionPct must be an integer 0–100, or null to clear the promo.');
  let until = null;
  if (req.body?.until != null) {
    const t = new Date(req.body.until).getTime();
    if (!Number.isFinite(t) || t <= Date.now()) return bad(res, 400, 'until must be a future ISO date.');
    until = new Date(t).toISOString();
  }
  // Promo-month cap (SPEC §4): at most 2 promo months per calendar year.
  const start = new Date();
  const end = until ? new Date(until) : start;
  const covered = [];
  const cur = new Date(start.getFullYear(), start.getMonth(), 1);
  const last = new Date(end.getFullYear(), end.getMonth(), 1);
  while (cur <= last) {
    covered.push(`${cur.getFullYear()}-${String(cur.getMonth() + 1).padStart(2, '0')}`);
    cur.setMonth(cur.getMonth() + 1);
  }
  const used = store.data.promoMonths || {};
  for (const y of [...new Set(covered.map((m) => m.slice(0, 4)))]) {
    const already = Object.keys(used).filter((m) => m.startsWith(y + '-')).length;
    const fresh = covered.filter((m) => m.startsWith(y + '-') && !used[m]).length;
    if (already + fresh > 2) {
      return res.status(409).json({ error: 'promo_months_exceeded', message: `Promo months are capped at 2 per calendar year (year ${y} already uses ${already}).`, year: y, usedMonths: already });
    }
  }
  for (const m of covered) used[m] = true;
  store.data.promoMonths = used;
  store.data.promo = { commissionPct: n, until, setAt: nowIso(), setBy: 'admin' };
  store.audit('admin.promo_set', 'admin', { commissionPct: n, until, monthsCovered: covered });
  store.save();
  res.json({ ok: true, promo: { active: true, commissionPct: n, until, monthsCovered: covered } });
});

// ---------------------------------------------------------------- v2.1.4 — launch-month shift offer
// (owner-approved 26 Nov 2026, «أيوه، اعتمدها كده»): while active, single
// shift12/shift24 bookings are offered at 500 / 850 but the provider is
// paid on the 700 / 1,200 reference — the app funds the difference.
// Default OFF (no launch date is set yet — the owner enables it at
// launch). Applies ONLY to shifts accepted while active; packages,
// elderly shifts and all other services are unaffected. `until` is
// optional; an expired offer stops applying on its own (sweep).
router.post('/admin/launch-offer', requireAdmin, (req, res) => {
  const active = req.body?.active;
  if (typeof active !== 'boolean') return bad(res, 400, 'active must be true or false.');
  if (active === false) {
    const was = store.data.launchOffer;
    store.data.launchOffer = null;
    store.audit('admin.launch_offer_cleared', 'admin', { was: was ? { active: was.active, until: was.until || null } : null });
    store.save();
    return res.json({ ok: true, launchOffer: { active: false, until: null } });
  }
  let until = null;
  if (req.body?.until != null) {
    const t = new Date(req.body.until).getTime();
    if (!Number.isFinite(t) || t <= Date.now()) return bad(res, 400, 'until must be a future ISO date.');
    until = new Date(t).toISOString();
  }
  store.data.launchOffer = { active: true, until, setAt: nowIso(), setBy: 'admin' };
  store.audit('admin.launch_offer_set', 'admin', { active: true, until });
  store.save();
  res.json({ ok: true, launchOffer: { active: true, until } });
});

// ---------------------------------------------------------------- v2.1.14 — admin: provider bag
// issue: sell the 4,000 EGP bag to the provider (one active bag at a
// time); return: the provider gave the bag back — installments stop,
// no further deduction; forfeit: the provider left WITHOUT returning
// it — the remainder becomes a one-time debt at the next settlement
// with activity (see generateSettlements).
router.post('/admin/providers/:id/bag', requireAdmin, (req, res) => {
  const p = store.data.providers[req.params.id];
  if (!p) return res.status(404).json({ error: 'not_found', message: 'Provider not found.' });
  const action = req.body?.action;
  if (!['issue', 'return', 'forfeit'].includes(action)) return bad(res, 400, 'action must be issue, return or forfeit.');
  store.data.bags = store.data.bags || [];
  if (action === 'issue') {
    if (activeBagFor(p.id)) return res.status(409).json({ error: 'conflict', message: 'This provider already has an active bag.' });
    const bag = { id: newId('bag'), providerId: p.id, priceEgp: cat.BAG_PRICE_EGP, paidEgp: 0, status: 'active', installments: [], issuedAt: nowIso(), issuedBy: 'admin' };
    store.data.bags.push(bag);
    store.audit('admin.bag_issued', 'admin', { providerId: p.id, bagId: bag.id, priceEgp: bag.priceEgp });
    store.save();
    return res.status(201).json(publicBag(bag));
  }
  const bag = activeBagFor(p.id);
  if (!bag) return res.status(404).json({ error: 'not_found', message: 'This provider has no active bag.' });
  if (action === 'return') {
    bag.status = 'returned'; bag.closedAt = nowIso(); bag.closeReason = 'returned';
    store.audit('admin.bag_returned', 'admin', { providerId: p.id, bagId: bag.id, paidEgp: bag.paidEgp, remainingEgp: bagRemaining(bag) });
  } else {
    bag.status = 'forfeit'; bag.closedAt = nowIso(); bag.closeReason = 'not_returned';
    store.audit('admin.bag_forfeited', 'admin', { providerId: p.id, bagId: bag.id, paidEgp: bag.paidEgp, remainingEgp: bagRemaining(bag) });
  }
  store.save();
  return res.json(publicBag(bag));
});

// v2.1.14 — admin: all bags with their provider (settlement ledger view).
router.get('/admin/bags', requireAdmin, (req, res) => {
  const list = (store.data.bags || []).slice().reverse().map((b) => {
    const p = store.data.providers[b.providerId];
    return { ...publicBag(b), providerName: p ? p.name : null, providerPhone: p ? p.phone : null, providerTier: p ? p.tier : null, providerStatus: p ? p.status : null };
  });
  res.json({ bags: list });
});

// ---------------------------------------------------------------- v2.1.14 — admin: first-visit + referral offer toggles
// Same shape as the launch-month shift offer (default OFF until the
// admin enables it at launch; optional `until` expiry).
function offerToggleHandler(key, auditName) {
  return (req, res) => {
    const active = req.body?.active;
    if (typeof active !== 'boolean') return bad(res, 400, 'active must be true or false.');
    if (active === false) {
      const was = store.data[key];
      store.data[key] = null;
      store.audit('admin.' + auditName + '_cleared', 'admin', { was: was ? { active: was.active, until: was.until || null } : null });
      store.save();
      return res.json({ ok: true, [key]: { active: false, until: null } });
    }
    let until = null;
    if (req.body?.until != null) {
      const t = new Date(req.body.until).getTime();
      if (!Number.isFinite(t) || t <= Date.now()) return bad(res, 400, 'until must be a future ISO date.');
      until = new Date(t).toISOString();
    }
    store.data[key] = { active: true, until, setAt: nowIso(), setBy: 'admin' };
    store.audit('admin.' + auditName + '_set', 'admin', { active: true, until });
    store.save();
    res.json({ ok: true, [key]: { active: true, until } });
  };
}
router.post('/admin/first-visit-offer', requireAdmin, offerToggleHandler('firstVisitOffer', 'first_visit_offer'));
router.post('/admin/referral-offer', requireAdmin, offerToggleHandler('referralOffer', 'referral_offer'));

// ---------------------------------------------------------------- v2.1.14 (item 11) — city interest list
// A patient in a not-yet-open city (Hurghada: coming soon) registers
// their interest so the admin can notify them at launch. Public — no
// login needed (the person may not have an account yet). A repeat
// registration of the same phone + city within 24h is an idempotent
// 200 (same record back), not a duplicate. Only "coming soon" cities
// accept interest; El Quseir is live, so interest there is a 400.
router.post('/city-interest', (req, res) => {
  const b = req.body || {};
  const city = validCityInput(b.city);
  if (!city) return bad(res, 400, "city must be 'el-quseir' or 'hurghada'.");
  const cityRec = cat.cityById(city);
  if (cityRec.available) return bad(res, 400, `${cityRec.nameEn} is already open — book a service instead of registering interest.`);
  const phone = String(b.phone || '').replace(/\D/g, '');
  const name = String(b.name || '').trim().slice(0, 120);
  if (phone && !/^01\d{9}$/.test(phone)) return bad(res, 400, 'phone must be an Egyptian mobile number (01xxxxxxxxx).');
  const list = store.data.cityInterest || (store.data.cityInterest = []);
  const since = Date.now() - 24 * 60 * 60 * 1000;
  const dup = phone ? list.find((x) => x.city === city && x.phone === phone && new Date(x.createdAt).getTime() >= since) : null;
  if (dup) return res.json({ ok: true, alreadyRegistered: true, interest: dup });
  const rec = { id: newId('ci'), city, phone: phone || null, name: name || null, createdAt: nowIso() };
  list.push(rec);
  store.audit('city_interest.registered', phone || 'anonymous', { city, name: rec.name });
  store.save();
  res.status(201).json({ ok: true, alreadyRegistered: false, interest: rec });
});

// Admin: the full interest list (newest first), optionally ?city=.
router.get('/admin/city-interest', requireAdmin, (req, res) => {
  const cityFilter = typeof req.query.city === 'string' && cat.isValidCity(req.query.city) ? req.query.city : null;
  const list = [...(store.data.cityInterest || [])].reverse();
  res.json({ interest: cityFilter ? list.filter((x) => x.city === cityFilter) : list });
});

// ---------------------------------------------------------------- v2.1.14 — admin: re-evaluate one provider
// Recomputes points + tier (freshness-aware) and ATS gates on demand.
// NEVER suspends or bans anyone; a tier drop notifies the admin + the
// provider and applies to NEW bookings only.
router.post('/admin/providers/:id/reevaluate', requireAdmin, (req, res) => {
  const p = store.data.providers[req.params.id];
  if (!p) return res.status(404).json({ error: 'not_found', message: 'Provider not found.' });
  const result = reevaluateProvider(p, { source: 'admin' });
  store.save();
  res.json({ ...result, provider: store.publicProvider(p, { admin: true, points: p.points }) });
});

// ---------------------------------------------------------------- v2.0.8 — graduated discipline (warn / suspend / unsuspend)
// Warning → temporary suspension (radar + accept + wallet actions
// blocked) → permanent ban + HOLD of pending settlement (terms §10:
// held for the 7-day objection window, never forfeited).
// Warnings are visible to the provider in their own wallet screen.
router.post('/admin/providers/:id/warn', requireAdmin, (req, res) => {
  const p = store.data.providers[req.params.id];
  if (!p) return res.status(404).json({ error: 'not_found', message: 'Provider not found.' });
  const reason = String(req.body?.reason || 'Violation of the Terms & Conditions (non-circumvention / respect charter).').slice(0, 500);
  p.warnings = p.warnings || [];
  p.warnings.push({ at: nowIso(), reason, by: 'admin' });
  store.audit('admin.provider_warned', 'admin', { providerId: p.id, reason, warningCount: p.warnings.length });
  store.save();
  res.json(store.publicProvider(p, { admin: true }));
});

router.post('/admin/providers/:id/suspend', requireAdmin, (req, res) => {
  const p = store.data.providers[req.params.id];
  if (!p) return res.status(404).json({ error: 'not_found', message: 'Provider not found.' });
  const permanent = req.body?.permanent === true;
  const reason = String(req.body?.reason || (permanent ? 'Permanent ban: repeated or grave violation of the Terms & Conditions.' : 'Temporary suspension by admin.')).slice(0, 500);
  p.suspended = true;
  p.suspendedReason = reason;
  p.suspendedUntil = permanent ? null : (req.body?.until || new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString());
  p.permanentBan = permanent;
  // v2.1.16 (audit A14, step 7) — the 7-day objection window runs from
  // the ban: stamp permanentBanAt and clear any prior hold decision so
  // a fresh ban starts a fresh hold. A temporary suspension clears both.
  p.permanentBanAt = permanent ? nowIso() : null;
  p.banHoldDecision = null;
  p.banHoldDecidedAt = null;
  store.audit(permanent ? 'admin.provider_banned' : 'admin.provider_suspended', 'admin', { providerId: p.id, reason, until: p.suspendedUntil });
  store.save();
  // v2.1.13 (M25): the response includes how many active bookings the
  // suspension strands (accepted + provider_confirmed) so the admin
  // sees the impact before suspending.
  const activeBookings = Object.values(store.data.bookings).filter((x) => x.providerId === p.id && ['accepted', 'provider_confirmed'].includes(x.status)).length;
  res.json({ ...store.publicProvider(p, { admin: true }), activeBookings });
});

router.post('/admin/providers/:id/unsuspend', requireAdmin, (req, res) => {
  const p = store.data.providers[req.params.id];
  if (!p) return res.status(404).json({ error: 'not_found', message: 'Provider not found.' });
  p.suspended = false;
  p.suspendedUntil = null;
  p.suspendedReason = null;
  p.permanentBan = false;
  // v2.1.16 (audit A14, step 7) — lifting the ban lifts the hold too:
  // the held amounts compute normally again (no decision needed).
  p.permanentBanAt = null;
  p.banHoldDecision = null;
  p.banHoldDecidedAt = null;
  store.audit('admin.provider_unsuspended', 'admin', { providerId: p.id });
  store.save();
  res.json(store.publicProvider(p, { admin: true }));
});

// v2.1.16 (audit A14, step 7) — admin resolves a permanent-ban hold
// (terms §10): 'release' pays the held pending settlement out again,
// 'deduct' confirms the deduction (the held lines become 'deducted').
// One decision per ban; a second decision is a 409. The objection
// itself reaches the admin as an in-app message (terms §10); the admin
// records the outcome here, after the 7-day window or once an
// objection is decided. The wallet reads this record on every load.
router.post('/admin/providers/:id/ban-hold-decision', requireAdmin, (req, res) => {
  const p = store.data.providers[req.params.id];
  if (!p) return res.status(404).json({ error: 'not_found', message: 'Provider not found.' });
  if (!p.permanentBan) return bad(res, 409, 'Provider is not permanently banned — there is no ban hold to decide.');
  const decision = req.body?.decision;
  if (!['release', 'deduct'].includes(decision)) return bad(res, 400, "decision must be 'release' or 'deduct'.");
  if (p.banHoldDecision) return bad(res, 409, `Ban hold already decided: ${p.banHoldDecision}.`);
  p.banHoldDecision = decision;
  p.banHoldDecidedAt = nowIso();
  store.audit('admin.ban_hold_decided', 'admin', { providerId: p.id, decision, heldUntil: banHoldFor(p, Date.now())?.heldUntil || null });
  store.save();
  res.json(store.publicProvider(p, { admin: true }));
});

// v2.1.13 (M25): admin cancels a booking — full refund + audit +
// patient notification. 409 if already cancelled/refunded. For a
// package only the unreleased remainder is refunded (the released days
// were worked); the refund becomes a reversing adjustment (B2) and any
// loyalty voucher is restored (M30).
router.post('/admin/bookings/:id/cancel', requireAdmin, (req, res) => {
  const b = store.data.bookings[req.params.id];
  if (!b) return res.status(404).json({ error: 'not_found', message: 'Booking not found.' });
  if (['cancelled', 'refunded'].includes(b.status)) return bad(res, 409, `Booking is already ${b.status}.`);
  if (b.kind === 'package') {
    b.refundEgp = packageRefundRemaining(b);
    if (b.providerId) createSettlementAdjustment(b.providerId, b, 'admin_cancel', { providerShareEgp: 0, appShareEgp: 0, refundEgp: b.refundEgp, settledProviderShareEgp: 0 });
  } else {
    // v2.1.13 (B2): a CASH booking collects money only at the visit —
    // cancelling before the visit means nothing was paid, so there is
    // no refund and no reversing adjustment (the provider holds no
    // cash to return). Online payments are prepaid at booking, so the
    // refund is real at any status.
    const moneyMoved = b.paymentMethod !== 'cash_receipt' || ['provider_confirmed', 'patient_confirmed', 'reviewed', 'released', 'auto_released'].includes(b.status);
    b.refundEgp = moneyMoved ? refundAmount(b) : 0;
    if (b.providerId && moneyMoved) createSettlementAdjustment(b.providerId, b, 'admin_cancel', { providerShareEgp: b.providerShareEgp || 0, appShareEgp: b.appShareEgp || 0, refundEgp: b.refundEgp });
  }
  b.status = 'cancelled';
  b.cancelledAt = nowIso();
  b.refundedAt = nowIso();
  restoreVoucher(b);
  store.audit('admin.booking_cancelled', 'admin', { bookingId: b.id, providerId: b.providerId || null, refundEgp: b.refundEgp, reason: String(req.body?.reason || '').slice(0, 500) || null });
  store.save();
  notify.notifyUser(b.patientPhone, {
    type: 'booking_cancelled', critical: true,
    titleAr: 'تم إلغاء حجزك', titleEn: 'Your booking was cancelled',
    bodyAr: b.refundEgp > 0 ? 'ألغت الإدارة حجزك وسيتم رد المبلغ كاملًا.' : 'ألغت الإدارة حجزك — لم يكن قد تم دفع أي مبلغ بعد.',
    bodyEn: b.refundEgp > 0 ? 'Admin cancelled your booking — a full refund is on its way.' : 'Admin cancelled your booking — no payment had been made yet.',
    data: { bookingId: b.id },
  }).catch((e) => console.error('[notify] admin.cancel:', e.message));
  res.json(pubBooking(req, b, { includePaymentNumber: false }));
});

// Circumvention reports (from patient reviews) + computed pattern flags.
router.get('/admin/circumvention', requireAdmin, (req, res) => {
  const openOnly = req.query.open !== 'false';
  const list = (store.data.circumventionReports || []).slice().reverse();
  res.json({
    reports: openOnly ? list.filter((r) => r.status === 'open') : list,
    flags: circumventionFlags(),
  });
});

// Resolve a circumvention report. Confirmed => the patient is refunded
// in full (the visit was taken off-platform) and the provider's pending
// settlement for that visit is reversed as part of the refund (this is a
// refund of one visit, NOT the §10 ban forfeiture — forfeiture no longer
// exists). Rejected => the held release proceeds.
router.post('/admin/circumvention/:reportId/resolve', requireAdmin, (req, res) => {
  const report = (store.data.circumventionReports || []).find((r) => r.id === req.params.reportId);
  if (!report) return res.status(404).json({ error: 'not_found', message: 'Circumvention report not found.' });
  if (report.status !== 'open') return bad(res, 409, `Circumvention report already ${report.status}.`);
  const decision = req.body?.decision;
  if (!['confirmed', 'rejected'].includes(decision)) {
    return bad(res, 400, 'decision must be confirmed or rejected.');
  }
  const b = store.data.bookings[report.bookingId];
  report.status = decision === 'confirmed' ? 'resolved_confirmed' : 'resolved_rejected';
  report.resolvedAt = nowIso();
  report.resolution = decision;
  if (b && b.circumventionReportId === report.id) {
    b.circumventionHold = false;
    if (decision === 'confirmed') {
      if (b.kind === 'package') {
        // v2.1.13 (B2): circumvention on a package refunds the FULL
        // amount — the released days (the visit was taken off-platform)
        // PLUS the unreleased remainder (packageRefundRemaining). The
        // adjustment is linked to the daily release entries (never
        // b.settledWeekKey — packages never set it): only the provider
        // share inside ALREADY-SETTLED releases is clawed back.
        const releasedTotals = packageDayTotals(b);
        const releasedGross = releasedTotals.providerShareEgp + releasedTotals.appShareEgp;
        const settledProv = (b.packageDayReleases || []).filter((r) => r.settledWeekKey).reduce((s, r) => s + (r.providerShareEgp || 0), 0);
        b.refundEgp = packageRefundRemaining(b) + releasedGross;
        b.refundedShares = { appShareEgp: releasedTotals.appShareEgp, providerShareEgp: releasedTotals.providerShareEgp };
        b.appShareEgp = releasedTotals.appShareEgp;
        b.providerShareEgp = releasedTotals.providerShareEgp;
        b.refundedAt = nowIso();
        b.status = 'refunded';
        if (b.providerId) createSettlementAdjustment(b.providerId, b, 'circumvention_confirmed', { providerShareEgp: releasedTotals.providerShareEgp, appShareEgp: releasedTotals.appShareEgp, refundEgp: b.refundEgp, settledProviderShareEgp: settledProv });
      } else {
        b.refundEgp = refundAmount(b); // what the patient actually paid (after any voucher discount)
        b.refundedAt = nowIso();
        b.refundedShares = { appShareEgp: b.appShareEgp || 0, providerShareEgp: b.providerShareEgp || 0 };
        b.appShareEgp = 0;
        b.providerShareEgp = 0;
        b.status = 'refunded';
        // v2.1.13 (B2): the reversing adjustment is created ALWAYS on
        // refund (before or after settlement) — the old code only
        // created it when the booking was already settled.
        if (b.providerId) createSettlementAdjustment(b.providerId, b, 'circumvention_confirmed');
      }
      restoreVoucher(b); // v2.1.13 (M30)
      store.audit('circumvention.resolved_confirmed', 'admin', { bookingId: b.id, reportId: report.id, refundEgp: b.refundEgp });
    } else {
      store.audit('circumvention.resolved_rejected', 'admin', { bookingId: b.id, reportId: report.id });
      if (b.status === 'reviewed') releaseBooking(b, 'reviewed');
    }
  } else {
    store.audit(decision === 'confirmed' ? 'circumvention.resolved_confirmed' : 'circumvention.resolved_rejected', 'admin', { reportId: report.id, bookingId: report.bookingId });
  }
  store.save();
  res.json({ ok: true, report, booking: b ? pubBooking(req, b, { includePaymentNumber: false }) : null });
});

// v2.0.1 — admin resolves a complaint. Accepted => full refund to the
// patient (booking becomes 'refunded', provider/app shares removed from
// the wallet; a cash refund is deducted from the provider's settleable
// balance at Thursday settlement). Rejected => the recorded amount
// becomes finally settleable at once (and a paused 'reviewed' release
// proceeds).
router.post('/admin/complaints/:reportId/resolve', requireAdmin, (req, res) => {
  const report = store.data.safetyReports.find((r) => r.id === req.params.reportId);
  if (!report) return res.status(404).json({ error: 'not_found', message: 'Complaint report not found.' });
  if (report.type !== 'complaint') return bad(res, 400, 'Only complaint reports can be resolved here.');
  if (report.status !== 'open') return bad(res, 409, `Complaint already ${report.status}.`);
  const decision = req.body?.decision;
  if (!['accepted_refund', 'rejected'].includes(decision)) {
    return bad(res, 400, 'decision must be accepted_refund or rejected.');
  }
  const b = store.data.bookings[report.bookingId];
  if (!b) return res.status(404).json({ error: 'not_found', message: 'Booking for this complaint not found.' });
  report.status = decision === 'accepted_refund' ? 'resolved_refunded' : 'resolved_rejected';
  report.resolvedAt = nowIso();
  report.resolution = decision;
  if (decision === 'accepted_refund') {
    b.complaintStatus = 'accepted_refund';
    b.complaintResolvedAt = nowIso();
    b.complaint = false;
    if (b.kind === 'package') {
      // v2.1.3 — only the UNRELEASED remainder is refunded (terms §12):
      // days already released weekly stay with the provider/app.
      const releasedTotals = packageDayTotals(b);
      b.refundEgp = packageRefundRemaining(b);
      b.refundedShares = { appShareEgp: releasedTotals.appShareEgp, providerShareEgp: releasedTotals.providerShareEgp };
      b.appShareEgp = releasedTotals.appShareEgp;
      b.providerShareEgp = releasedTotals.providerShareEgp;
      // v2.1.13 (B2): the unreleased refunded amount becomes a
      // reversing adjustment (for a cash package the provider holds the
      // cash, so the full refund is owed back to the app).
      if (b.providerId) createSettlementAdjustment(b.providerId, b, 'complaint_accepted_refund', { providerShareEgp: 0, appShareEgp: 0, refundEgp: b.refundEgp, settledProviderShareEgp: 0 });
    } else {
      b.refundEgp = refundAmount(b); // full refund of what the patient actually paid (after any voucher discount)
      b.refundedShares = { appShareEgp: b.appShareEgp || 0, providerShareEgp: b.providerShareEgp || 0 };
      b.appShareEgp = 0;
      b.providerShareEgp = 0;
      // v2.1.13 (B2): the reversing adjustment is created ALWAYS on
      // refund (before or after settlement) — the old code only created
      // it when the booking was already settled.
      if (b.providerId) createSettlementAdjustment(b.providerId, b, 'complaint_accepted_refund');
    }
    b.refundedAt = nowIso();
    b.status = 'refunded';
    restoreVoucher(b); // v2.1.13 (M30)
    store.audit('complaint.resolved_refund', 'admin', { bookingId: b.id, reportId: report.id, refundEgp: b.refundEgp });
  } else {
    b.complaintStatus = 'rejected';
    b.complaintResolvedAt = nowIso();
    b.complaint = false;
    b.settleableAt = nowIso(); // finally settleable at once
    store.audit('complaint.resolved_rejected', 'admin', { bookingId: b.id, reportId: report.id });
    // If the release was paused in 'reviewed' by this complaint, release now —
    // unless a circumvention hold is still open on the same booking (v2.0.8).
    if (b.status === 'reviewed' && !b.circumventionHold) {
      if (b.kind === 'package') releasePackageBooking(b, 'reviewed'); else releaseBooking(b, 'reviewed');
    } else if (b.status === 'patient_confirmed' && !b.circumventionHold && b.patientConfirmedAt
      && Date.now() - new Date(b.patientConfirmedAt).getTime() >= config.autoReleaseAfterMs) {
      if (b.kind === 'package') releasePackageBooking(b, 'auto'); else releaseBooking(b, 'auto');
    }
  }
  store.save();
  res.json({ ok: true, report, booking: pubBooking(req, b, { includePaymentNumber: false }) });
});

router.get('/admin/sos', requireAdmin, (req, res) => {
  // v2.1.16 (audit B6, step 7) — overdue complaints surface as escalated
  // on read, not only after a sweep.
  escalateOverdueComplaints();
  const open = req.query.open === 'true';
  const list = open ? store.data.sos.filter((s) => s.status === 'open') : store.data.sos;
  const overdue = Object.values(store.data.bookings)
    .filter((b) => b.overdue && ['accepted', 'provider_confirmed'].includes(b.status))
    .map((b) => ({ bookingId: b.id, providerId: b.providerId, acceptedAt: b.acceptedAt, note: 'Visit open >120 minutes without closure.' }));
  res.json({ sos: list.slice().reverse(), overdue, safetyReports: store.data.safetyReports.slice().reverse() });
});

// v2.1.13 (M24): admin resolves an SOS alert.
router.post('/admin/sos/:id/resolve', requireAdmin, (req, res) => {
  const alert = store.data.sos.find((s) => s.id === req.params.id);
  if (!alert) return res.status(404).json({ error: 'not_found', message: 'SOS alert not found.' });
  if (alert.status === 'resolved') return bad(res, 409, 'This SOS alert is already resolved.');
  alert.status = 'resolved';
  alert.resolvedAt = nowIso();
  store.audit('admin.sos_resolved', 'admin', { sosId: alert.id, bookingId: alert.bookingId });
  store.save();
  res.json({ ok: true, sos: alert });
});

router.get('/admin/audit', requireAdmin, (req, res) => {
  const limit = Math.min(200, Number(req.query.limit) || 100);
  res.json(store.data.audit.slice(-limit).reverse());
});

// Dev only: shows last OTP codes for testing. Gated by MOCK_OTP=true.
// Default OFF in production — never enable there.
router.get('/admin/mock-otp', requireAdmin, (req, res) => {
  if (!config.mockOtp) {
    return res.status(404).json({ error: 'not_found', message: 'Mock OTP endpoint is disabled (MOCK_OTP is not true).' });
  }
  // v2.1.1: pending codes are returned here (admin-only, mock mode
  // only) because OTP codes are NEVER logged anywhere (audit #15).
  // Tests read the code from this endpoint after an admin login.
  const codes = Object.entries(store.data.otps).map(([phone, r]) => ({
    phone, channel: r.channel, expiresAt: r.expiresAt, attempts: r.attempts,
    note: 'DEV ONLY — mock mode; the code is available to admin here, never in logs.',
  }));
  const qPhone = normalizePhone(req.query.phone || '');
  const demo = [{ phone: '01000000001', code: DEMO_OTP }, { phone: '01000000002', code: DEMO_OTP }];
  // v2.1.1: in mock mode the admin-only endpoint returns the pending code
  // for the queried phone (from process memory — never logged, never in
  // data.json). Demo phones use the documented demo code.
  const pendingCode = qPhone ? getMockCode(qPhone) : null;
  const demoCode = qPhone ? (demo.find((d) => d.phone === qPhone) || {}).code || null : null;
  res.json({
    mockOtp: true,
    demoPhones: demo,
    code: demoCode || pendingCode || null,
    otp: demoCode || pendingCode || null,
    pending: codes.map((c) => ({ ...c, code: getMockCode(c.phone) })),
  });
});

module.exports = { router, sweepAutoRelease };
