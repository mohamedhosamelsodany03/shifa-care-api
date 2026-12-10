// Points system (owner-approved 26 Nov 2026, v2.1.1) — 0–100 points.
//   interview: total>=30 -> 20, 24–29 -> 15, manual-review admin pass -> 10
//   verified certificates: +5 each, max 20
//   verified courses: +5 each, max 15
//   CV completeness: +1 per checklist item, max 10 (v2.1.14 ATS)
//   completed cases: +1 per 10 cases, max 25 — a week with >=5 cases
//     counts DOUBLE (cases + extraWeekly, where extraWeekly = sum of case
//     counts of ISO weeks with >=5 cases)
//   client rating: average x4, max 20 — the average is computed over ALL
//     released bookings' reviews INCLUDING the current visit (L4 fix:
//     the old ratingAvg update never counted the current visit).
//   Component maxima sum to 110; the TOTAL is capped at 100 (the cap
//     only binds for a provider maxing every component) so the 0–100
//     scale and the 40/70 tier thresholds never move.
//   v2.1.14 — verification freshness: a certificate/course counts only
//     while its verification is FRESH — verified === true AND no expiry
//     date in the past AND verifiedAt within the re-evaluation cycle
//     (default 6 months). Entries without verifiedAt are grandfathered
//     (they count, and the first re-evaluation stamps them). Stale or
//     expired entries stop counting until the admin re-verifies them.
// Tiers: 0–39 Starter (15%), 40–69 Pro (12%), 70+ Elite (8%).
// Auto-promotion happens on interview submit, admin credential verify
// and booking release (see routes.js — recomputeProviderPoints).
const cat = require('./catalog');
const config = require('./config');

function isoWeekKey(d) {
  const date = new Date(Date.UTC(d.getFullYear(), d.getMonth(), d.getDate()));
  const dayNum = (date.getUTCDay() + 6) % 7; // Mon=0
  date.setUTCDate(date.getUTCDate() - dayNum + 3); // Thursday of this week
  const firstThursday = new Date(Date.UTC(date.getUTCFullYear(), 0, 4));
  const fDay = (firstThursday.getUTCDay() + 6) % 7;
  firstThursday.setUTCDate(firstThursday.getUTCDate() - fDay + 3);
  const week = 1 + Math.round((date - firstThursday) / (7 * 24 * 60 * 60 * 1000));
  return `${date.getUTCFullYear()}-W${String(week).padStart(2, '0')}`;
}
function currentWeekKey() { return isoWeekKey(new Date()); }

// v2.1.14 — is one verified credential still FRESH? An entry counts
// only while verified === true AND (no expiry date OR expiry in the
// future) AND (no verifiedAt OR verified within the re-evaluation
// cycle). A missing verifiedAt is grandfathered: it counts, and the
// first re-evaluation stamps it with the current time.
function isVerificationFresh(entry, nowMs) {
  if (!entry || typeof entry !== 'object' || entry.verified !== true) return false;
  if (entry.expiresAt) {
    const exp = new Date(entry.expiresAt).getTime();
    if (Number.isFinite(exp) && exp <= nowMs) return false;
  }
  if (entry.verifiedAt) {
    const v = new Date(entry.verifiedAt).getTime();
    if (Number.isFinite(v) && nowMs - v > config.reevaluationIntervalMs) return false;
  }
  return true;
}
// Fresh-verified count of an array of {verified, verifiedAt, expiresAt}
// entries. Legacy plain strings fall back to the provider's verified
// counter, as countVerified does.
function countFreshVerified(arr, legacyCount, nowMs) {
  if (!Array.isArray(arr)) return 0;
  const objects = arr.filter((x) => x && typeof x === 'object');
  if (objects.length) return objects.filter((x) => isVerificationFresh(x, nowMs == null ? Date.now() : nowMs)).length;
  if (arr.length) return Math.min(legacyCount || 0, arr.length);
  return 0;
}

// v2.1.14 — ATS CV completeness: 10 one-point checklist items — the
// STRUCTURED CV fields only (documents have their own points, so
// uploading a certificate/course never moves completeness). The CV is
// the provider record's structured `cv` object (see
// POST /api/providers/me/cv) plus the registration fields.
function computeCompleteness(provider) {
  const cv = (provider && provider.cv) || {};
  const docs = Array.isArray(provider.documents) ? provider.documents : [];
  const items = {
    name: !!(provider.name && String(provider.name).trim().length >= 2),
    phone: !!provider.phone,
    qualification: !!(cv.qualification || provider.qualification),
    licence: !!(provider.licenseHash || provider.licenseLast4),
    nationalId: !!(provider.nationalIdLast4 && /^\d{4}$/.test(String(provider.nationalIdLast4))),
    experience: cv.experienceYears != null && Number.isFinite(Number(cv.experienceYears)) && Number(cv.experienceYears) >= 0,
    languages: (Array.isArray(cv.languages) && cv.languages.length >= 1) || (Array.isArray(provider.claimedLanguages) && provider.claimedLanguages.length >= 1),
    workplace: !!(cv.workplace && String(cv.workplace).trim().length >= 2),
    summary: !!(cv.summary && String(cv.summary).trim().length >= 10),
    cvFile: docs.some((d) => d && d.kind === 'cv'),
  };
  const points = Object.values(items).filter(Boolean).length;
  return { points: Math.min(cat.POINTS.completenessMax, points), items };
}

// Verified entries in an array that may hold objects {name, verified} or
// legacy plain strings (strings count via the provider's verifiedCertificates
// counter only when the array holds strings — see countVerified).
function countVerified(arr, legacyCount) {
  if (!Array.isArray(arr)) return 0;
  const objects = arr.filter((x) => x && typeof x === 'object');
  if (objects.length) return objects.filter((x) => x.verified === true).length;
  if (arr.length) return Math.min(legacyCount || 0, arr.length);
  return 0;
}

function computePoints(provider, bookings) {
  const P = cat.POINTS;
  const list = Array.isArray(bookings) ? bookings : [];
  const mine = list.filter((b) => b.providerId === provider.id);
  // v2.1.1 (complete-provider points contract): a case counts once the
  // provider COMPLETES the visit (provider_confirmed and later states),
  // not only once the settlement ledger releases it — so completing a visit can
  // cross a cases-points / weekly-double threshold and the completion
  // response can report the points earned. Release does not count it
  // again (same booking, counted once). Cancelled/refunded never count.
  const COUNTED_STATUSES = ['released', 'auto_released', 'provider_confirmed', 'patient_confirmed', 'reviewed'];
  const released = mine.filter((b) => b.status === 'released' || b.status === 'auto_released');
  const counted = mine.filter((b) => COUNTED_STATUSES.includes(b.status));
  const totalCases = counted.length;

  // Cases by ISO week (release date, else completion date). Weekly-double:
  // weeks with >=5 cases add their count again (extraWeekly). Tracked on
  // the provider record as p.casesByWeek {'YYYY-Www': n} at release time;
  // recomputed here from bookings so a stale record can never drift.
  const casesByWeek = {};
  for (const b of counted) {
    const at = b.releasedAt || b.providerConfirmedAt || b.patientConfirmedAt;
    if (!at) continue;
    const k = isoWeekKey(new Date(at));
    casesByWeek[k] = (casesByWeek[k] || 0) + 1;
  }
  let extraWeekly = 0;
  for (const n of Object.values(casesByWeek)) if (n >= cat.WEEKLY_DOUBLE_THRESHOLD) extraWeekly += n;
  const weekKey = currentWeekKey();
  const weeklyCases = casesByWeek[weekKey] || 0;

  // Rating average over released bookings' reviews, INCLUDING the current
  // visit (a review exists on the booking before release completes).
  const rated = released.filter((b) => b.review && Number.isFinite(Number(b.review.rating)));
  const ratingAvg = rated.length
    ? Math.round((rated.reduce((s, b) => s + Number(b.review.rating), 0) / rated.length) * 10) / 10
    : null;
  // v2.1.6 (C8): ONE 5-star review must not grant the full 20 rating
  // points (fake-visit farming: one fake visit + one fake review = a
  // Pro tier). Rating points count only with >=5 rated visits; the
  // average is still shown (ratingAvg) so the provider sees it.
  const ratingCounted = rated.length >= 5;

  // v2.1.16 (audit B15, step 6): the acceptance interview is an
  // UNPROCTORED in-app multiple-choice test (see routes.js — every
  // interview record carries interviewProctored: false). A pass is not
  // trusted as a competence signal on its own: the earned interview
  // points count ONLY once the provider's identity document (kind 'id')
  // has been admin-verified (provider.identityVerified === true).
  // Until then the points are HELD at 0 — the raw earned value stays
  // on provider.interviewPoints and is released by the next points
  // recompute after the admin verifies the identity document (the
  // admin document-verify endpoint recomputes). interviewHeld +
  // interviewHeldReason surface the hold to the admin / provider.
  const interviewEarned = Math.max(0, Math.min(P.interview.excellentPts, provider.interviewPoints || 0));
  const interviewHeld = interviewEarned > 0 && provider.identityVerified !== true;
  const interview = interviewHeld ? 0 : interviewEarned;
  // v2.1.14 — certificates/courses count only while their verification
  // is FRESH (not expired, not stale past the 6-month cycle).
  const nowMs = Date.now();
  const certificates = Math.min(P.certificateMax, countFreshVerified(provider.certificates, provider.verifiedCertificates, nowMs) * P.certificateEach);
  const courses = Math.min(P.courseMax, countFreshVerified(provider.courses, 0, nowMs) * P.courseEach);
  const completeness = computeCompleteness(provider);
  const cases = Math.min(P.casesMax, Math.floor((totalCases + extraWeekly) / 10) * P.casesPer10);
  const rating = (ratingAvg == null || !ratingCounted) ? 0 : Math.min(P.ratingMax, Math.round(ratingAvg * P.ratingMultiplier * 10) / 10);
  // v2.1.14 — component maxima sum to 110; the TOTAL is capped at 100
  // so the scale and tier thresholds never move. rawTotal is kept for
  // transparency (the provider sees the cap in the breakdown).
  const rawTotal = interview + certificates + courses + completeness.points + cases + rating;
  const total = Math.min(100, rawTotal);
  const tier = total >= 70 ? 'Elite' : total >= 40 ? 'Pro' : 'Starter';
  const nextTier = tier === 'Elite' ? null : tier === 'Pro' ? 'Elite' : 'Pro';
  const nextMin = tier === 'Elite' ? null : tier === 'Pro' ? 70 : 40;
  return {
    total, rawTotal, capped: rawTotal > 100, interview, interviewEarned, interviewHeld,
    interviewHeldReason: interviewHeld ? 'Interview points are held until the identity document (kind id) is admin-verified.' : null,
    certificates, courses, completeness: completeness.points, completenessItems: completeness.items, cases, rating,
    tier, nextTier, pointsToNextTier: nextMin == null ? null : Math.max(0, nextMin - total),
    weeklyDoubleActive: weeklyCases >= cat.WEEKLY_DOUBLE_THRESHOLD,
    weeklyCases, totalCases, extraWeekly, ratingAvg,
    ratedCount: rated.length, ratingCounted,
    casesByWeek,
  };
}

// v2.1.2 — tourist badge by IN-APP TEST (owner decision 26 Nov 2026,
// supersedes the v2.1.1 certificate rule): the general «متوافق مع
// السياح» badge needs the expanded interview PASSED *and* the in-app
// English test PASSED. A certificate NEVER grants the badge and never
// exempts anyone from a test — certificates still count toward points
// (+5 each, max 20) and the $15/€15 extra-language bonus still
// requires a VERIFIED certificate for that non-English language
// (unchanged rule, see releaseBooking in routes.js).
function hasLanguageBadge(provider, lang) {
  const b = provider.languageBadges && provider.languageBadges[String(lang || 'en').toLowerCase()];
  return !!(b && b.passed === true);
}
// General tourist badge: interview passed + English test passed.
function touristCompatible(provider) {
  return provider.interviewStatus === 'passed' && hasLanguageBadge(provider, 'en');
}
// Per-language tourist eligibility: interview passed + that
// language's test passed. A tourist booking in language X may only be
// shown to / accepted by a provider who passed X's test (English
// bookings need the English badge).
function touristCompatibleFor(provider, lang) {
  return provider.interviewStatus === 'passed' && hasLanguageBadge(provider, lang || 'en');
}
// English 0/3 in the interview blocks tourist radar (owner decision).
function englishBlocked(provider) {
  return provider.interviewEnglishCorrect === 0
    && provider.interviewEnglishTotal === 3;
}

module.exports = { computePoints, computeCompleteness, isVerificationFresh, countFreshVerified, isoWeekKey, currentWeekKey, countVerified, touristCompatible, touristCompatibleFor, hasLanguageBadge, englishBlocked };
