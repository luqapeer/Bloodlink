const express = require('express');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');
const sqlite3 = require('sqlite3').verbose();

const app = express();
const PORT = process.env.PORT || 3000;
const DB_PATH = path.join(__dirname, 'data', 'bloodlink.db');

if (!fs.existsSync(path.dirname(DB_PATH))) {
  fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
}

const db = new sqlite3.Database(DB_PATH);

const KEY = crypto
  .createHash('sha256')
  .update(process.env.BLOODLINK_ENCRYPTION_KEY || 'bloodlink-dev-key-change-me')
  .digest();
const PAKISTAN_PHONE_LENGTH = 11;
const ADMIN_EMAIL = process.env.BLOODLINK_ADMIN_EMAIL || 'luqmanalikhan887@gmail.com';
const ADMIN_PASSWORD = process.env.BLOODLINK_ADMIN_PASSWORD || 'Luqman@162';
if (process.env.NODE_ENV === 'production' && !process.env.BLOODLINK_ENCRYPTION_KEY) {
  throw new Error('BLOODLINK_ENCRYPTION_KEY must be set in production.');
}

const CAPTCHA_TTL_MS = 5 * 60 * 1000;
const captchaStore = new Map();
const requestRateStore = new Map();
const authRateStore = new Map();
const sensitiveActionRateStore = new Map();

app.use(express.json({ limit: '1mb' }));
app.use(express.static(path.join(__dirname, 'public')));

const run = (sql, params = []) =>
  new Promise((resolve, reject) => {
    db.run(sql, params, function cb(err) {
      if (err) return reject(err);
      resolve(this);
    });
  });

const get = (sql, params = []) =>
  new Promise((resolve, reject) => {
    db.get(sql, params, (err, row) => {
      if (err) return reject(err);
      resolve(row);
    });
  });

const all = (sql, params = []) =>
  new Promise((resolve, reject) => {
    db.all(sql, params, (err, rows) => {
      if (err) return reject(err);
      resolve(rows);
    });
  });

function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const hash = crypto.pbkdf2Sync(password, salt, 120000, 64, 'sha512').toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  const [salt, hash] = String(stored || '').split(':');
  if (!salt || !hash) return false;
  const test = crypto.pbkdf2Sync(password, salt, 120000, 64, 'sha512').toString('hex');
  return crypto.timingSafeEqual(Buffer.from(hash, 'hex'), Buffer.from(test, 'hex'));
}

function encryptText(plain = '') {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', KEY, iv);
  const encrypted = Buffer.concat([cipher.update(String(plain), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString('hex')}:${tag.toString('hex')}:${encrypted.toString('hex')}`;
}

function decryptText(payload = '') {
  if (!payload) return '';
  const [ivHex, tagHex, dataHex] = String(payload).split(':');
  if (!ivHex || !tagHex || !dataHex) return '';
  const decipher = crypto.createDecipheriv('aes-256-gcm', KEY, Buffer.from(ivHex, 'hex'));
  decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
  const decrypted = Buffer.concat([decipher.update(Buffer.from(dataHex, 'hex')), decipher.final()]);
  return decrypted.toString('utf8');
}

function normalizePhone(phone) {
  const cleaned = String(phone || '').replace(/\s+/g, '').replace(/-/g, '');
  if (!/^03\d{9}$/.test(cleaned)) return null;
  return `${cleaned.slice(0, 4)}-${cleaned.slice(4)}`;
}

function calculateAge(dateOfBirth) {
  const dob = new Date(dateOfBirth);
  if (Number.isNaN(dob.getTime())) return null;
  const now = new Date();
  let age = now.getFullYear() - dob.getFullYear();
  const m = now.getMonth() - dob.getMonth();
  if (m < 0 || (m === 0 && now.getDate() < dob.getDate())) age -= 1;
  return age;
}

function isEligibleLastDonation(lastDonationDate) {
  if (!lastDonationDate) return true;
  const date = new Date(lastDonationDate);
  if (Number.isNaN(date.getTime())) return false;
  const threshold = new Date();
  threshold.setDate(threshold.getDate() - 90);
  return date <= threshold;
}

function maskPhone(phone) {
  const normalized = normalizePhone(phone) || phone;
  const digits = normalized.replace(/-/g, '');
  if (digits.length < PAKISTAN_PHONE_LENGTH) return '03XX-XXX***';
  return `${digits.slice(0, 4)}-XXX${digits.slice(-3)}`;
}

function createRequestId() {
  const d = new Date();
  const ymd = `${d.getFullYear()}${String(d.getMonth() + 1).padStart(2, '0')}${String(d.getDate()).padStart(2, '0')}`;
  const rand = String(Math.floor(Math.random() * 10000)).padStart(4, '0');
  return `BL-${ymd}-${rand}`;
}

function createCaptcha() {
  const a = Math.floor(Math.random() * 9) + 1;
  const b = Math.floor(Math.random() * 9) + 1;
  const id = crypto.randomUUID();
  captchaStore.set(id, { answer: String(a + b), expiresAt: Date.now() + CAPTCHA_TTL_MS });
  return { captchaId: id, question: `${a} + ${b} = ?` };
}

function verifyCaptcha(captchaId, captchaAnswer) {
  const item = captchaStore.get(captchaId);
  if (!item || item.expiresAt < Date.now()) return false;
  captchaStore.delete(captchaId);
  return String(captchaAnswer).trim() === item.answer;
}

function checkRequestRateLimit(ip) {
  const now = Date.now();
  const oneHourAgo = now - 60 * 60 * 1000;
  const key = ip || 'unknown';
  const entries = (requestRateStore.get(key) || []).filter((t) => t > oneHourAgo);
  if (entries.length >= 5) return false;
  entries.push(now);
  requestRateStore.set(key, entries);
  return true;
}

function checkRateLimit(store, key, max, windowMs) {
  const now = Date.now();
  const cutoff = now - windowMs;
  const entries = (store.get(key) || []).filter((t) => t > cutoff);
  if (entries.length >= max) return false;
  entries.push(now);
  store.set(key, entries);
  return true;
}

function limitAuth(req, res, next) {
  if (!checkRateLimit(authRateStore, req.ip || 'unknown', 15, 15 * 60 * 1000)) {
    return res.status(429).json({ error: 'Too many authentication attempts. Please try later.' });
  }
  return next();
}

function limitSensitive(req, res, next) {
  const key = `${req.ip || 'unknown'}:${req.path}`;
  if (!checkRateLimit(sensitiveActionRateStore, key, 30, 60 * 60 * 1000)) {
    return res.status(429).json({ error: 'Too many requests. Please try later.' });
  }
  return next();
}

async function auth(req, res, next) {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Unauthorized' });

  const session = await get('SELECT * FROM sessions WHERE token = ? AND expires_at > CURRENT_TIMESTAMP', [token]);
  if (!session) return res.status(401).json({ error: 'Session expired' });

  const user = await get('SELECT id, full_name, email, role FROM users WHERE id = ?', [session.user_id]);
  if (!user) return res.status(401).json({ error: 'Invalid user' });
  req.user = user;
  req.token = token;
  return next();
}

function requireRole(...roles) {
  return (req, res, next) => {
    if (!req.user || !roles.includes(req.user.role)) {
      return res.status(403).json({ error: 'Forbidden' });
    }
    return next();
  };
}

async function sendNotification({ recipientType, recipientId, message, channel }) {
  await run(
    'INSERT INTO notifications_log (recipient_type, recipient_id, message_content, channel, sent_timestamp, delivery_status) VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP, ?)',
    [recipientType, recipientId, message, channel, 'sent']
  );
}

async function initDb() {
  await run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    phone_encrypted TEXT,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('donor', 'requester', 'admin')),
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);

  await run(`CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    token TEXT UNIQUE NOT NULL,
    expires_at DATETIME NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(user_id) REFERENCES users(id)
  )`);

  await run(`CREATE TABLE IF NOT EXISTS donors_table (
    donor_id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER UNIQUE,
    full_name TEXT NOT NULL,
    phone TEXT NOT NULL,
    whatsapp_number TEXT,
    email TEXT,
    city TEXT NOT NULL,
    area_locality TEXT NOT NULL,
    blood_group TEXT NOT NULL,
    date_of_birth TEXT NOT NULL,
    gender TEXT,
    last_donation_date TEXT,
    health_conditions TEXT NOT NULL,
    is_available INTEGER NOT NULL DEFAULT 1,
    emergency_available INTEGER NOT NULL DEFAULT 0,
    preferred_contact_time TEXT DEFAULT 'Anytime',
    away_mode INTEGER DEFAULT 0,
    registration_date DATETIME DEFAULT CURRENT_TIMESTAMP,
    last_updated DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);

  await run(`CREATE TABLE IF NOT EXISTS requests_table (
    request_id TEXT PRIMARY KEY,
    requester_user_id INTEGER,
    requester_name TEXT NOT NULL,
    requester_phone TEXT NOT NULL,
    patient_name TEXT NOT NULL,
    patient_blood_group TEXT NOT NULL,
    units_needed INTEGER NOT NULL,
    hospital_name TEXT NOT NULL,
    hospital_address TEXT NOT NULL,
    city TEXT NOT NULL,
    urgency_level TEXT NOT NULL,
    attendant_name TEXT,
    attendant_phone TEXT,
    room_number TEXT,
    notes TEXT,
    request_timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
    status TEXT DEFAULT 'active',
    preferred_donor_gender TEXT DEFAULT 'Any',
    flagged_spam INTEGER DEFAULT 0,
    matched_donor_id INTEGER,
    FOREIGN KEY(matched_donor_id) REFERENCES donors_table(donor_id)
  )`);

  await run(`CREATE TABLE IF NOT EXISTS matches_table (
    match_id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id TEXT NOT NULL,
    donor_id INTEGER NOT NULL,
    match_timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
    donor_response TEXT DEFAULT 'pending',
    response_timestamp DATETIME,
    donation_completed INTEGER DEFAULT 0,
    feedback_rating INTEGER,
    FOREIGN KEY(request_id) REFERENCES requests_table(request_id),
    FOREIGN KEY(donor_id) REFERENCES donors_table(donor_id)
  )`);

  await run(`CREATE TABLE IF NOT EXISTS notifications_log (
    notification_id INTEGER PRIMARY KEY AUTOINCREMENT,
    recipient_type TEXT NOT NULL,
    recipient_id TEXT NOT NULL,
    message_content TEXT NOT NULL,
    channel TEXT NOT NULL,
    sent_timestamp DATETIME NOT NULL,
    delivery_status TEXT DEFAULT 'sent'
  )`);

  const existing = await get('SELECT id FROM users WHERE email = ?', [ADMIN_EMAIL]);
  if (!existing) {
    await run(
      'INSERT INTO users (full_name, email, phone_encrypted, password_hash, role) VALUES (?, ?, ?, ?, ?)',
      ['BloodLink Admin', ADMIN_EMAIL, encryptText('0300-0000000'), hashPassword(ADMIN_PASSWORD), 'admin']
    );
  }
}

app.get('/api/health', (_req, res) => res.json({ ok: true, service: 'BloodLink Pakistan API' }));

app.get('/api/captcha', (_req, res) => res.json(createCaptcha()));

app.post('/api/auth/signup', limitAuth, async (req, res) => {
  try {
    const { fullName, email, phone, password, role, captchaId, captchaAnswer } = req.body;
    if (!verifyCaptcha(captchaId, captchaAnswer)) return res.status(400).json({ error: 'Invalid CAPTCHA' });
    if (!fullName || !email || !password || !['donor', 'requester'].includes(role)) return res.status(400).json({ error: 'Invalid payload' });
    const normalizedPhone = normalizePhone(phone);
    if (!normalizedPhone) return res.status(400).json({ error: 'Invalid Pakistani phone format' });
    const existing = await get('SELECT id FROM users WHERE email = ?', [String(email).toLowerCase()]);
    if (existing) return res.status(409).json({ error: 'Email already exists' });

    await run(
      'INSERT INTO users (full_name, email, phone_encrypted, password_hash, role) VALUES (?, ?, ?, ?, ?)',
      [fullName, String(email).toLowerCase(), encryptText(normalizedPhone), hashPassword(password), role]
    );
    return res.status(201).json({ message: 'Signup successful' });
  } catch (error) {
    return res.status(500).json({ error: 'Internal server error' });
  }
});

app.post('/api/auth/signin', limitAuth, async (req, res) => {
  try {
    const { email, password } = req.body;
    const user = await get('SELECT * FROM users WHERE email = ?', [String(email || '').toLowerCase()]);
    if (!user || !verifyPassword(password, user.password_hash)) return res.status(401).json({ error: 'Invalid credentials' });

    const token = crypto.randomBytes(32).toString('hex');
    await run(
      "INSERT INTO sessions (user_id, token, expires_at) VALUES (?, ?, datetime('now', '+7 days'))",
      [user.id, token]
    );

    return res.json({
      token,
      user: { id: user.id, fullName: user.full_name, email: user.email, role: user.role }
    });
  } catch (error) {
    return res.status(500).json({ error: 'Internal server error' });
  }
});

app.get('/api/auth/me', auth, async (req, res) => {
  res.json({ user: req.user });
});

app.post('/api/donors/register', auth, requireRole('donor'), async (req, res) => {
  try {
    const {
      whatsappNumber,
      city,
      areaLocality,
      bloodGroup,
      dateOfBirth,
      gender,
      lastDonationDate,
      firstTimeDonor,
      healthStatus,
      isAvailable,
      emergencyAvailable,
      preferredContactTime
    } = req.body;

    const validGroups = ['A+', 'A-', 'B+', 'B-', 'O+', 'O-', 'AB+', 'AB-'];
    if (!city || !areaLocality || !validGroups.includes(bloodGroup)) return res.status(400).json({ error: 'Missing required donor fields' });
    const age = calculateAge(dateOfBirth);
    if (age === null || age < 18 || age > 60) return res.status(400).json({ error: 'Age must be between 18 and 60' });

    const checks = {
      noChronicDisease: !!healthStatus?.noChronicDisease,
      noRecentSurgery: !!healthStatus?.noRecentSurgery,
      notPregnant: !!healthStatus?.notPregnant,
      noInfectiousDisease: !!healthStatus?.noInfectiousDisease
    };
    if (!checks.noChronicDisease || !checks.noRecentSurgery || !checks.notPregnant || !checks.noInfectiousDisease) {
      return res.status(400).json({ error: 'All health confirmations are required' });
    }

    const normalizedWhatsapp = whatsappNumber ? normalizePhone(whatsappNumber) : null;
    if (whatsappNumber && !normalizedWhatsapp) return res.status(400).json({ error: 'Invalid WhatsApp phone format' });

    const donationDate = firstTimeDonor ? null : lastDonationDate;
    if (!isEligibleLastDonation(donationDate)) return res.status(400).json({ error: 'Last donation must be more than 3 months ago' });

    const user = await get('SELECT * FROM users WHERE id = ?', [req.user.id]);
    const userPhone = decryptText(user.phone_encrypted);

    await run(
      `INSERT INTO donors_table (user_id, full_name, phone, whatsapp_number, email, city, area_locality, blood_group, date_of_birth, gender, last_donation_date, health_conditions, is_available, emergency_available, preferred_contact_time, last_updated)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
       ON CONFLICT(user_id) DO UPDATE SET
        full_name=excluded.full_name,
        phone=excluded.phone,
        whatsapp_number=excluded.whatsapp_number,
        email=excluded.email,
        city=excluded.city,
        area_locality=excluded.area_locality,
        blood_group=excluded.blood_group,
        date_of_birth=excluded.date_of_birth,
        gender=excluded.gender,
        last_donation_date=excluded.last_donation_date,
        health_conditions=excluded.health_conditions,
        is_available=excluded.is_available,
        emergency_available=excluded.emergency_available,
        preferred_contact_time=excluded.preferred_contact_time,
        last_updated=CURRENT_TIMESTAMP`,
      [
        req.user.id,
        req.user.full_name,
        encryptText(userPhone),
        normalizedWhatsapp ? encryptText(normalizedWhatsapp) : null,
        req.user.email,
        city,
        areaLocality,
        bloodGroup,
        dateOfBirth,
        gender || 'Other',
        donationDate,
        JSON.stringify(checks),
        isAvailable ? 1 : 0,
        emergencyAvailable ? 1 : 0,
        preferredContactTime || 'Anytime'
      ]
    );

    return res.status(201).json({ message: 'Donor profile saved' });
  } catch (error) {
    return res.status(500).json({ error: 'Internal server error' });
  }
});

app.get('/api/donor/dashboard', auth, requireRole('donor'), async (req, res) => {
  const donor = await get('SELECT * FROM donors_table WHERE user_id = ?', [req.user.id]);
  if (!donor) return res.status(404).json({ error: 'Donor profile not found' });

  const impact = await get(
    "SELECT COUNT(*) as totalDonations FROM matches_table WHERE donor_id = ? AND donation_completed = 1",
    [donor.donor_id]
  );

  const nextEligibility = donor.last_donation_date
    ? new Date(new Date(donor.last_donation_date).getTime() + 90 * 24 * 60 * 60 * 1000)
    : new Date();

  return res.json({
    donor: {
      donorId: donor.donor_id,
      fullName: donor.full_name,
      city: donor.city,
      areaLocality: donor.area_locality,
      bloodGroup: donor.blood_group,
      isAvailable: !!donor.is_available,
      awayMode: !!donor.away_mode,
      emergencyAvailable: !!donor.emergency_available,
      preferredContactTime: donor.preferred_contact_time,
      lastDonationDate: donor.last_donation_date
    },
    impact: {
      livesSaved: impact.totalDonations || 0,
      nextEligibilityDate: nextEligibility.toISOString().slice(0, 10)
    }
  });
});

app.patch('/api/donor/availability', auth, requireRole('donor'), async (req, res) => {
  const { isAvailable, awayMode } = req.body;
  await run('UPDATE donors_table SET is_available = ?, away_mode = ?, last_updated=CURRENT_TIMESTAMP WHERE user_id = ?', [
    isAvailable ? 1 : 0,
    awayMode ? 1 : 0,
    req.user.id
  ]);
  return res.json({ message: 'Availability updated' });
});

async function findMatchingDonors(requestId) {
  const request = await get('SELECT * FROM requests_table WHERE request_id = ?', [requestId]);
  if (!request) return [];

  const declinedRows = await all("SELECT donor_id FROM matches_table WHERE request_id = ? AND donor_response = 'no'", [requestId]);
  const declinedSet = new Set(declinedRows.map((r) => r.donor_id));

  const donors = await all(
    `SELECT donor_id, full_name, phone, city, area_locality, blood_group, last_donation_date, emergency_available, preferred_contact_time
     FROM donors_table
     WHERE city = ? AND blood_group = ? AND is_available = 1 AND away_mode = 0`,
    [request.city, request.patient_blood_group]
  );

  return donors
    .filter((d) => !declinedSet.has(d.donor_id) && isEligibleLastDonation(d.last_donation_date))
    .sort((a, b) => {
      if (b.emergency_available !== a.emergency_available) return b.emergency_available - a.emergency_available;
      const da = a.last_donation_date ? new Date(a.last_donation_date).getTime() : 0;
      const dbt = b.last_donation_date ? new Date(b.last_donation_date).getTime() : 0;
      return da - dbt;
    })
    .slice(0, 10);
}

async function notifyMatchingDonors(requestId) {
  const request = await get('SELECT * FROM requests_table WHERE request_id = ?', [requestId]);
  if (!request) return;
  const donors = await findMatchingDonors(requestId);

  for (const donor of donors) {
    await run('INSERT INTO matches_table (request_id, donor_id) VALUES (?, ?)', [requestId, donor.donor_id]);

    const message = `🚨 BLOODLINK EMERGENCY ALERT 🚨 Urgent need: ${request.patient_blood_group} in ${request.city}. Hospital: ${request.hospital_name}. Patient: ${request.patient_name}. Reply YES/NO.`;
    await sendNotification({ recipientType: 'donor', recipientId: String(donor.donor_id), message, channel: 'whatsapp' });
    if (request.urgency_level !== 'Normal') {
      await sendNotification({ recipientType: 'donor', recipientId: String(donor.donor_id), message: `SMS backup: ${message}`, channel: 'sms' });
    }
    await sendNotification({ recipientType: 'donor', recipientId: String(donor.donor_id), message, channel: 'email' });
  }
}

app.post('/api/requests', auth, requireRole('requester', 'admin'), async (req, res) => {
  try {
    if (!checkRequestRateLimit(req.ip)) {
      return res.status(429).json({ error: 'Rate limit exceeded. Max 5 requests per hour per IP.' });
    }

    const {
      requesterName,
      requesterPhone,
      patientName,
      patientBloodGroup,
      unitsNeeded,
      hospitalName,
      hospitalAddress,
      city,
      urgencyLevel,
      attendantName,
      attendantPhone,
      roomNumber,
      notes,
      preferredDonorGender,
      captchaId,
      captchaAnswer
    } = req.body;

    if (!verifyCaptcha(captchaId, captchaAnswer)) return res.status(400).json({ error: 'Invalid CAPTCHA' });

    const phone = normalizePhone(requesterPhone);
    if (!phone) return res.status(400).json({ error: 'Invalid requester phone format' });
    const attendant = attendantPhone ? normalizePhone(attendantPhone) : null;
    if (attendantPhone && !attendant) return res.status(400).json({ error: 'Invalid attendant phone format' });

    if (!patientName || !patientBloodGroup || !hospitalName || !hospitalAddress || !city || !urgencyLevel) {
      return res.status(400).json({ error: 'Missing required request fields' });
    }
    if (Number(unitsNeeded) < 1 || Number(unitsNeeded) > 10) {
      return res.status(400).json({ error: 'Units needed must be between 1 and 10' });
    }

    const requestId = createRequestId();

    await run(
      `INSERT INTO requests_table (request_id, requester_user_id, requester_name, requester_phone, patient_name, patient_blood_group, units_needed, hospital_name, hospital_address, city, urgency_level, attendant_name, attendant_phone, room_number, notes, status, preferred_donor_gender)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?)`,
      [
        requestId,
        req.user.id,
        requesterName || req.user.full_name,
        encryptText(phone),
        patientName,
        patientBloodGroup,
        unitsNeeded,
        hospitalName,
        hospitalAddress,
        city,
        urgencyLevel,
        attendantName || '',
        attendant ? encryptText(attendant) : null,
        roomNumber || '',
        notes || '',
        preferredDonorGender || 'Any'
      ]
    );

    await notifyMatchingDonors(requestId);

    return res.status(201).json({ message: 'Request created', requestId, status: 'active' });
  } catch (error) {
    return res.status(500).json({ error: 'Internal server error' });
  }
});

app.get('/api/requests/:requestId/matches', auth, requireRole('requester', 'admin'), async (req, res) => {
  const { requestId } = req.params;
  const matches = await findMatchingDonors(requestId);
  const result = matches.slice(0, 10).map((d) => ({
    donorId: d.donor_id,
    name: (() => {
      const parts = String(d.full_name || '')
        .trim()
        .split(/\s+/)
        .filter(Boolean);
      if (parts.length === 0) return 'Donor';
      if (parts.length === 1) return parts[0];
      return `${parts[0]} ${parts[1][0]}.`;
    })(),
    area: d.area_locality,
    city: d.city,
    bloodGroup: d.blood_group,
    lastDonationDate: d.last_donation_date || 'First Time Donor',
    maskedPhone: maskPhone(decryptText(d.phone))
  }));
  res.json({ requestId, donors: result });
});

app.post('/api/requests/:requestId/contact/:donorId', auth, requireRole('requester', 'admin'), limitSensitive, async (req, res) => {
  const donor = await get('SELECT donor_id, full_name, phone, area_locality FROM donors_table WHERE donor_id = ?', [req.params.donorId]);
  if (!donor) return res.status(404).json({ error: 'Donor not found' });
  const fullPhone = decryptText(donor.phone);
  await sendNotification({
    recipientType: 'requester',
    recipientId: String(req.user.id),
    message: `Donor ${donor.full_name} (${donor.area_locality}) available. Phone: ${fullPhone}`,
    channel: 'in-app'
  });
  res.json({ donorName: donor.full_name, donorPhone: fullPhone });
});

app.patch('/api/matches/:matchId/respond', auth, requireRole('donor'), async (req, res) => {
  const { response } = req.body;
  if (!['yes', 'no'].includes(String(response).toLowerCase())) return res.status(400).json({ error: 'Invalid response' });

  const donor = await get('SELECT donor_id FROM donors_table WHERE user_id = ?', [req.user.id]);
  if (!donor) return res.status(404).json({ error: 'Donor profile not found' });

  const match = await get('SELECT * FROM matches_table WHERE match_id = ? AND donor_id = ?', [req.params.matchId, donor.donor_id]);
  if (!match) return res.status(404).json({ error: 'Match not found' });

  const value = String(response).toLowerCase();
  await run(
    'UPDATE matches_table SET donor_response = ?, response_timestamp = CURRENT_TIMESTAMP WHERE match_id = ?',
    [value, req.params.matchId]
  );

  if (value === 'yes') {
    await run('UPDATE donors_table SET is_available = 0 WHERE donor_id = ?', [donor.donor_id]);
    await sendNotification({
      recipientType: 'requester',
      recipientId: String(match.request_id),
      message: `Donor responded YES for request ${match.request_id}.`,
      channel: 'whatsapp'
    });
  }

  res.json({ message: 'Response saved' });
});

app.get('/api/requests', auth, requireRole('requester', 'admin'), async (req, res) => {
  const where = req.user.role === 'admin' ? '' : 'WHERE requester_user_id = ?';
  const rows = await all(
    `SELECT request_id, requester_name, patient_name, patient_blood_group, units_needed, hospital_name, city, urgency_level, status, request_timestamp, flagged_spam
     FROM requests_table ${where} ORDER BY request_timestamp DESC`,
    req.user.role === 'admin' ? [] : [req.user.id]
  );
  res.json({ requests: rows });
});

app.patch('/api/requests/:requestId/status', auth, requireRole('requester', 'admin'), async (req, res) => {
  const { status } = req.body;
  if (!['active', 'fulfilled', 'closed'].includes(status)) return res.status(400).json({ error: 'Invalid status' });
  await run('UPDATE requests_table SET status = ? WHERE request_id = ?', [status, req.params.requestId]);
  res.json({ message: 'Status updated' });
});

app.get('/api/admin/overview', auth, requireRole('admin'), async (_req, res) => {
  const [donorsCount, requestsCount, successCount, urgentCount, notifications] = await Promise.all([
    get('SELECT COUNT(*) as count FROM donors_table'),
    get('SELECT COUNT(*) as count FROM requests_table'),
    get("SELECT COUNT(*) as count FROM requests_table WHERE status = 'fulfilled'"),
    get("SELECT COUNT(*) as count FROM requests_table WHERE urgency_level IN ('Critical', 'High') AND status = 'active'"),
    get('SELECT COUNT(*) as count FROM notifications_log')
  ]);

  const requests = await all(
    'SELECT request_id, patient_name, patient_blood_group, city, urgency_level, status, flagged_spam, request_timestamp FROM requests_table ORDER BY request_timestamp DESC LIMIT 50'
  );

  res.json({
    stats: {
      donors: donorsCount.count,
      totalRequests: requestsCount.count,
      fulfilled: successCount.count,
      activeUrgent: urgentCount.count,
      notificationsSent: notifications.count,
      successRate: requestsCount.count ? Number(((successCount.count / requestsCount.count) * 100).toFixed(2)) : 0
    },
    requests
  });
});

app.patch('/api/admin/requests/:requestId/flag', auth, requireRole('admin'), async (req, res) => {
  const { flagged } = req.body;
  await run('UPDATE requests_table SET flagged_spam = ? WHERE request_id = ?', [flagged ? 1 : 0, req.params.requestId]);
  res.json({ message: 'Spam flag updated' });
});

app.post('/api/admin/broadcast', auth, requireRole('admin'), async (req, res) => {
  const { message } = req.body;
  if (!message) return res.status(400).json({ error: 'Message required' });
  const donors = await all('SELECT donor_id FROM donors_table WHERE is_available = 1');
  for (const donor of donors) {
    await sendNotification({ recipientType: 'donor', recipientId: String(donor.donor_id), message, channel: 'whatsapp' });
  }
  res.json({ message: 'Broadcast sent', recipients: donors.length });
});

app.get('/api/admin/export.csv', auth, requireRole('admin'), limitSensitive, async (_req, res) => {
  const rows = await all('SELECT request_id, patient_name, patient_blood_group, city, urgency_level, status, request_timestamp FROM requests_table');
  const csvEscape = (value) => `"${String(value ?? '').replace(/"/g, '""')}"`;
  const csv = ['request_id,patient_name,patient_blood_group,city,urgency_level,status,request_timestamp']
    .concat(
      rows.map((r) =>
        [r.request_id, r.patient_name, r.patient_blood_group, r.city, r.urgency_level, r.status, r.request_timestamp]
          .map(csvEscape)
          .join(',')
      )
    )
    .join('\n');
  res.setHeader('Content-Type', 'text/csv');
  res.send(csv);
});

app.get('/api/compatibility/:bloodGroup', (req, res) => {
  const chart = {
    'O-': ['O-'],
    'O+': ['O+', 'O-'],
    'A-': ['A-', 'O-'],
    'A+': ['A+', 'A-', 'O+', 'O-'],
    'B-': ['B-', 'O-'],
    'B+': ['B+', 'B-', 'O+', 'O-'],
    'AB-': ['AB-', 'A-', 'B-', 'O-'],
    'AB+': ['AB+', 'AB-', 'A+', 'A-', 'B+', 'B-', 'O+', 'O-']
  };
  const bloodGroup = String(req.params.bloodGroup || '').toUpperCase();
  res.json({ bloodGroup, compatibleDonors: chart[bloodGroup] || [] });
});

app.use((_req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

initDb()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`BloodLink Pakistan server running on http://localhost:${PORT}`);
    });
  })
  .catch((error) => {
    console.error('Failed to initialize DB:', error);
    process.exit(1);
  });
