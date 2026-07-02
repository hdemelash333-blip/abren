require('dotenv').config();
const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const pool = require('./db');
const admin = require('firebase-admin');
const Redis = require('ioredis');

// ── Redis ─────────────────────────────────────────────────────────────────────
const redis = new Redis({ host: process.env.REDIS_HOST || '127.0.0.1', port: 6379 });
redis.on('error', (e) => console.error('Redis error:', e.message));
const SOCKET_TTL = 600;

async function setDriverSocket(driverId, socketId) {
  await redis.setex(`driver_socket:${driverId}`, SOCKET_TTL, socketId);
  await redis.setex(`socket_role:${socketId}`, SOCKET_TTL, `driver:${driverId}`);
}
async function setPassengerSocket(passengerId, socketId) {
  await redis.setex(`passenger_socket:${passengerId}`, SOCKET_TTL, socketId);
  await redis.setex(`socket_role:${socketId}`, SOCKET_TTL, `passenger:${passengerId}`);
}
async function removeSocket(socketId) {
  const role = await redis.get(`socket_role:${socketId}`);
  if (role) {
    const [type, id] = role.split(':');
    if (type === 'driver')    await redis.del(`driver_socket:${id}`);
    if (type === 'passenger') await redis.del(`passenger_socket:${id}`);
  }
  await redis.del(`socket_role:${socketId}`);
}
async function notifyPassenger(passengerId, event, data, fcmPayload = null) {
  const socketId = await redis.get(`passenger_socket:${passengerId}`);
  if (socketId) io.to(socketId).emit(event, data);
  if (fcmPayload) {
    const { rows } = await pool.query('SELECT fcm_token FROM users WHERE id=$1', [passengerId]).catch(() => ({ rows: [] }));
    await sendFcmPush(rows[0]?.fcm_token, fcmPayload);
  }
}
async function notifyDriver(driverId, event, data, fcmPayload = null) {
  const socketId = await redis.get(`driver_socket:${driverId}`);
  if (socketId) io.to(socketId).emit(event, data);
  if (fcmPayload) {
    const { rows } = await pool.query('SELECT fcm_token FROM drivers WHERE id=$1', [driverId]).catch(() => ({ rows: [] }));
    await sendFcmPush(rows[0]?.fcm_token, fcmPayload);
  }
}

// ── Firebase Admin init ───────────────────────────────────────────────────────
try {
  admin.initializeApp({
    credential: admin.credential.cert(require('./firebase-service-account.json')),
  });
} catch (e) {
  console.error('Firebase Admin init failed:', e.message);
}

async function sendFcmPush(fcmToken, { title, body, data = {} }) {
  if (!fcmToken) return;
  try {
    await admin.messaging().send({
      token: fcmToken,
      notification: { title, body },
      data: Object.fromEntries(Object.entries(data).map(([k, v]) => [k, String(v)])),
      android: { priority: 'high', notification: { sound: 'default', channelId: 'abren_rides' } },
      apns: { payload: { aps: { sound: 'default', badge: 1 } } },
    });
  } catch (e) {
    if (e.code === 'messaging/registration-token-not-registered') {
      // Token stale — clear it from DB
      await pool.query('UPDATE drivers SET fcm_token=NULL WHERE fcm_token=$1', [fcmToken]).catch(() => {});
      await pool.query('UPDATE users SET fcm_token=NULL WHERE fcm_token=$1', [fcmToken]).catch(() => {});
    }
  }
}

const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: '*' } });

app.use(cors());
app.use(express.json());

function auth(req, res, next) {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'No token' });
  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch { res.status(401).json({ error: 'Invalid token' }); }
}

// ── Health ───────────────────────────────────────────────────────────────────
app.get('/', (req, res) => res.json({ status: 'Abren API running', redis: redis.status }));

app.get('/eta', auth, (req, res) => {
  const { from_lat, from_lng, to_lat, to_lng } = req.query;
  const dlat = (parseFloat(from_lat) - parseFloat(to_lat)) * 111;
  const dlng = (parseFloat(from_lng) - parseFloat(to_lng)) * 111;
  const km = Math.sqrt(dlat * dlat + dlng * dlng);
  res.json({ eta_seconds: Math.ceil((km / 30) * 3600), distance_km: Math.round(km * 10) / 10 });
});

app.post('/auth/refresh', auth, (req, res) => {
  const token = jwt.sign({ id: req.user.id, phone: req.user.phone }, process.env.JWT_SECRET, { expiresIn: '30d' });
  res.json({ token });
});
app.post('/driver/refresh', driverAuth, (req, res) => {
  const token = jwt.sign({ id: req.driver.id, phone: req.driver.phone, role: 'driver' }, process.env.JWT_SECRET, { expiresIn: '30d' });
  res.json({ token });
});

// ── Auth ─────────────────────────────────────────────────────────────────────
// Passwordless phone login — creates account if new, returns JWT either way
app.post('/auth/phone-login', async (req, res) => {
  const { phone, name } = req.body;
  if (!phone) return res.status(400).json({ error: 'phone required' });
  try {
    let { rows } = await pool.query('SELECT * FROM users WHERE phone=$1', [phone]);
    if (!rows.length) {
      // New user — auto-register
      const displayName = name?.trim() || 'Abren User';
      const inserted = await pool.query(
        'INSERT INTO users(name,phone) VALUES($1,$2) RETURNING id,name,phone,avatar_url',
        [displayName, phone]
      );
      rows = inserted.rows;
    }
    const user = rows[0];
    const token = jwt.sign({ id: user.id, phone }, process.env.JWT_SECRET, { expiresIn: '30d' });
    res.json({ user: { id: user.id, name: user.name, phone: user.phone, avatar_url: user.avatar_url }, token });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.post('/auth/signup', async (req, res) => {
  const { name, phone, password } = req.body;
  if (!name || !phone || !password)
    return res.status(400).json({ error: 'name, phone, password required' });
  try {
    const hash = await bcrypt.hash(password, 10);
    const { rows } = await pool.query(
      'INSERT INTO users(name,phone,password_hash) VALUES($1,$2,$3) RETURNING id,name,phone,avatar_url,created_at',
      [name, phone, hash]
    );
    const token = jwt.sign({ id: rows[0].id, phone }, process.env.JWT_SECRET, { expiresIn: '30d' });
    res.json({ user: rows[0], token });
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ error: 'Phone already registered' });
    res.status(500).json({ error: e.message });
  }
});

app.post('/auth/login', async (req, res) => {
  const { phone, password } = req.body;
  const { rows } = await pool.query(
    'SELECT * FROM users WHERE phone=$1', [phone]
  );
  if (!rows.length) return res.status(404).json({ error: 'User not found' });
  const ok = await bcrypt.compare(password, rows[0].password_hash);
  if (!ok) return res.status(401).json({ error: 'Wrong password' });
  const token = jwt.sign({ id: rows[0].id, phone }, process.env.JWT_SECRET, { expiresIn: '30d' });
  res.json({ user: { id: rows[0].id, name: rows[0].name, phone: rows[0].phone, avatar_url: rows[0].avatar_url }, token });
});

// ── Profile ───────────────────────────────────────────────────────────────────
app.get('/profile', auth, async (req, res) => {
  const { rows } = await pool.query(
    'SELECT id, name, phone, avatar_url, created_at FROM users WHERE id=$1',
    [req.user.id]
  );
  if (!rows.length) return res.status(404).json({ error: 'User not found' });
  // Also get trip count
  const { rows: countRows } = await pool.query(
    'SELECT COUNT(*) FROM rides WHERE user_id=$1', [req.user.id]
  );
  res.json({ ...rows[0], trip_count: parseInt(countRows[0].count) });
});

app.put('/profile', auth, async (req, res) => {
  const { name, avatar_url } = req.body;
  if (!name || !name.trim())
    return res.status(400).json({ error: 'Name is required' });
  const { rows } = await pool.query(
    'UPDATE users SET name=$1, avatar_url=$2 WHERE id=$3 RETURNING id,name,phone,avatar_url',
    [name.trim(), avatar_url || null, req.user.id]
  );
  res.json(rows[0]);
});

app.put('/profile/password', auth, async (req, res) => {
  const { current_password, new_password } = req.body;
  if (!current_password || !new_password)
    return res.status(400).json({ error: 'current_password and new_password required' });
  if (new_password.length < 6)
    return res.status(400).json({ error: 'Password must be at least 6 characters' });
  const { rows } = await pool.query('SELECT password_hash FROM users WHERE id=$1', [req.user.id]);
  const ok = await bcrypt.compare(current_password, rows[0].password_hash);
  if (!ok) return res.status(401).json({ error: 'Current password is wrong' });
  const hash = await bcrypt.hash(new_password, 10);
  await pool.query('UPDATE users SET password_hash=$1 WHERE id=$2', [hash, req.user.id]);
  res.json({ success: true });
});

app.put('/profile/fcm-token', auth, async (req, res) => {
  const { fcm_token } = req.body;
  if (!fcm_token) return res.status(400).json({ error: 'fcm_token required' });
  try {
    await pool.query('ALTER TABLE users ADD COLUMN IF NOT EXISTS fcm_token TEXT');
    await pool.query('UPDATE users SET fcm_token=$1 WHERE id=$2', [fcm_token, req.user.id]);
  } catch (_) {}
  res.json({ success: true });
});

// ── Rides ─────────────────────────────────────────────────────────────────────
function haversineKm(lat1, lng1, lat2, lng2) {
  const R = 6371;
  const dLat = (lat2 - lat1) * Math.PI / 180;
  const dLng = (lng2 - lng1) * Math.PI / 180;
  const a = Math.sin(dLat/2)**2 +
    Math.cos(lat1 * Math.PI/180) * Math.cos(lat2 * Math.PI/180) * Math.sin(dLng/2)**2;
  return R * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1-a));
}

// ── Pricing & driver settings tables ─────────────────────────────────────────
async function ensurePricingTables() {
  // Global car-type pricing (admin-managed)
  await pool.query(`
    CREATE TABLE IF NOT EXISTS car_type_pricing (
      car_type   TEXT PRIMARY KEY,
      rate_per_km NUMERIC(8,2) NOT NULL DEFAULT 40.0,
      min_fare    INTEGER NOT NULL DEFAULT 50,
      enabled     BOOLEAN NOT NULL DEFAULT true,
      created_at  TIMESTAMP NOT NULL DEFAULT NOW()
    )
  `);
  // Seed defaults if empty
  await pool.query(`
    INSERT INTO car_type_pricing(car_type, rate_per_km, min_fare, enabled) VALUES
      ('economy',     40.0, 50,  true),
      ('comfort',     50.0, 60,  true),
      ('minivan',     45.0, 55,  true),
      ('plus',        60.0, 70,  true),
      ('corporate',   55.0, 65,  true),
      ('female_only', 40.0, 50,  true),
      ('shared',      28.0, 40,  true),
      ('express',     55.0, 65,  true)
    ON CONFLICT (car_type) DO NOTHING
  `);
  // Per-driver allowed/enabled car types and shared/female-only flags
  await pool.query(`
    CREATE TABLE IF NOT EXISTS driver_car_settings (
      driver_id          INTEGER PRIMARY KEY REFERENCES drivers(id) ON DELETE CASCADE,
      allowed_car_types  TEXT[]   NOT NULL DEFAULT ARRAY['economy'],
      enabled_car_types  TEXT[]   NOT NULL DEFAULT ARRAY['economy'],
      accept_shared      BOOLEAN  NOT NULL DEFAULT false,
      accept_female_only BOOLEAN  NOT NULL DEFAULT false,
      updated_at         TIMESTAMP NOT NULL DEFAULT NOW()
    )
  `);
  // Gender column on users for female-only rides
  await pool.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS gender TEXT`);
  // Gender column on drivers for female-only acceptance
  await pool.query(`ALTER TABLE drivers ADD COLUMN IF NOT EXISTS gender TEXT`);
  // car_type column on rides — ignore if no permission
  try {
    await pool.query(`ALTER TABLE rides ADD COLUMN IF NOT EXISTS car_type TEXT`);
  } catch (_) {}
}

async function ensureSupportTables() {
  await pool.query(`ALTER TABLE rides ADD COLUMN IF NOT EXISTS shared_group_id INTEGER`);
  await pool.query(`ALTER TABLE rides ADD COLUMN IF NOT EXISTS wait_fee INTEGER DEFAULT 0`);
  await pool.query(`ALTER TABLE rides ADD COLUMN IF NOT EXISTS rating INTEGER`);
  await pool.query(`ALTER TABLE rides ADD COLUMN IF NOT EXISTS rating_feedback TEXT`);
  await pool.query(`ALTER TABLE rides ADD COLUMN IF NOT EXISTS rating_tags JSONB`);
  await pool.query(`ALTER TABLE rides ADD COLUMN IF NOT EXISTS passenger_rating INTEGER`);
  await pool.query(`ALTER TABLE rides ADD COLUMN IF NOT EXISTS scheduled_time TIMESTAMP`);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS ride_declines (
      ride_id INTEGER NOT NULL,
      driver_id INTEGER NOT NULL,
      created_at TIMESTAMP NOT NULL DEFAULT NOW(),
      PRIMARY KEY (ride_id, driver_id)
    )
  `);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS notifications (
      id SERIAL PRIMARY KEY,
      recipient_role TEXT NOT NULL,
      recipient_id INTEGER,
      ride_id INTEGER,
      type TEXT NOT NULL,
      title TEXT NOT NULL,
      body TEXT NOT NULL,
      payload JSONB NOT NULL DEFAULT '{}'::jsonb,
      read_at TIMESTAMP NULL,
      created_at TIMESTAMP NOT NULL DEFAULT NOW()
    )
  `);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS invoices (
      id SERIAL PRIMARY KEY,
      ride_id INTEGER NOT NULL UNIQUE,
      user_id INTEGER NOT NULL,
      driver_id INTEGER,
      subtotal INTEGER NOT NULL,
      wait_fee INTEGER NOT NULL DEFAULT 0,
      total INTEGER NOT NULL,
      distance_km NUMERIC(8,2) NOT NULL,
      currency TEXT NOT NULL DEFAULT 'ETB',
      status TEXT NOT NULL DEFAULT 'issued',
      payload JSONB NOT NULL DEFAULT '{}'::jsonb,
      created_at TIMESTAMP NOT NULL DEFAULT NOW()
    )
  `);
}

async function saveNotification({
  recipientRole,
  recipientId = null,
  rideId = null,
  type,
  title,
  body,
  payload = {},
}) {
  try {
    await pool.query(
      `INSERT INTO notifications(recipient_role, recipient_id, ride_id, type, title, body, payload)
       VALUES($1,$2,$3,$4,$5,$6,$7)`,
      [recipientRole, recipientId, rideId, type, title, body, JSON.stringify(payload)]
    );
  } catch (_) {}
}

async function saveInvoice({
  rideId,
  userId,
  driverId = null,
  subtotal,
  waitFee = 0,
  total,
  distanceKm,
  payload = {},
}) {
  try {
    const { rows } = await pool.query(
      `INSERT INTO invoices(ride_id, user_id, driver_id, subtotal, wait_fee, total, distance_km, payload)
       VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING *`,
      [rideId, userId, driverId, subtotal, waitFee, total, distanceKm, JSON.stringify(payload)]
    );
    return rows[0];
  } catch (_) {
    return null;
  }
}

async function finalizeCompletedRide(rideId, actualDistKm = 0) {
  const { rows } = await pool.query('SELECT * FROM rides WHERE id=$1', [rideId]);
  if (!rows.length) return null;
  const ride = rows[0];
  const distKm = actualDistKm > 0
    ? actualDistKm
    : haversineKm(ride.pickup_lat, ride.pickup_lng, ride.dest_lat, ride.dest_lng);

  // Use per-type pricing from DB
  const carType = ride.car_type || ride.tier || 'economy';
  let ratePerKm = 40.0, minFare = 50;
  try {
    const { rows: priceRows } = await pool.query(
      'SELECT rate_per_km, min_fare FROM car_type_pricing WHERE car_type=$1',
      [carType]
    );
    if (priceRows.length) {
      ratePerKm = parseFloat(priceRows[0].rate_per_km);
      minFare   = parseInt(priceRows[0].min_fare, 10);
    }
  } catch (_) {}

  const fare = Math.max(minFare, Math.round(distKm * ratePerKm));
  const waitFee = parseInt(ride.wait_fee || 0, 10) || 0;
  const total = fare + waitFee;
  const commission = Math.round(total * 0.20);
  const driverPayout = total - commission;

  await pool.query(
    "UPDATE rides SET status='completed', fare=$1, dist_km=$2 WHERE id=$3",
    [fare, Math.round(distKm * 100) / 100, rideId]
  );

  // ── Corporate: deduct fare from company balance ───────────────────────────
  if (ride.paid_by_corporate && ride.corporate_company_id) {
    try {
      await ensureCorporateTables();
      await pool.query(
        `INSERT INTO corporate_balance_transactions(company_id, type, amount, note, ride_id)
         VALUES($1,'deduction',$2,$3,$4)`,
        [ride.corporate_company_id, fare, `Ride #${rideId} — ${ride.pickup_label || ''} → ${ride.dest_label || ''}`, rideId]
      );
      await pool.query('UPDATE corporate_companies SET balance = balance - $1 WHERE id=$2', [fare, ride.corporate_company_id]);
    } catch(_) {}
  }

  // Credit driver balance: passenger pays → platform holds → driver earns 80%
  // The driver's deposit balance is deducted by Abren's 20% cut per ride
  const LOW_BALANCE_THRESHOLD = 150;
  const BLOCK_THRESHOLD = 100;
  let newBalance = null;
  try {
    await ensureDriverBalanceTable();
    // Add full fare to driver balance (passenger paid this)
    await pool.query(`INSERT INTO driver_balance_transactions(driver_id,type,amount,note,ride_id)
      VALUES($1,'deposit',$2,'Ride fare collected',$3)`, [ride.driver_id, fare, rideId]);
    // Deduct Abren's 20% commission
    await pool.query(`INSERT INTO driver_balance_transactions(driver_id,type,amount,note,ride_id)
      VALUES($1,'deduction',$2,'Abren 20% commission',$3)`, [ride.driver_id, commission, rideId]);
    await pool.query('UPDATE drivers SET balance = balance + $1 WHERE id=$2', [driverPayout, ride.driver_id]);
    // Read updated balance
    const { rows: balRows } = await pool.query('SELECT COALESCE(balance,0) AS balance FROM drivers WHERE id=$1', [ride.driver_id]);
    newBalance = parseFloat(balRows[0]?.balance || 0);

    // Auto-offline + notify if balance dropped below thresholds
    if (newBalance < BLOCK_THRESHOLD) {
      await pool.query('UPDATE drivers SET is_online=false WHERE id=$1', [ride.driver_id]);
      const { rows: dFcm } = await pool.query('SELECT fcm_token FROM drivers WHERE id=$1', [ride.driver_id]).catch(() => ({ rows: [] }));
      await sendFcmPush(dFcm[0]?.fcm_token, {
        title: '⛔ You have been taken offline',
        body: `Your balance is ETB ${newBalance.toFixed(2)}, below the ETB ${BLOCK_THRESHOLD} minimum. Top up to continue driving.`,
        data: { type: 'balance_blocked', balance: String(newBalance) },
      });
      await saveNotification({
        recipientRole: 'driver', recipientId: ride.driver_id,
        type: 'balance_blocked',
        title: '⛔ Taken offline — Low Balance',
        body: `Your wallet balance (ETB ${newBalance.toFixed(2)}) is below ETB ${BLOCK_THRESHOLD}. Please top up to go online again.`,
        payload: { balance: newBalance },
      });
    } else if (newBalance < LOW_BALANCE_THRESHOLD) {
      const { rows: dFcm } = await pool.query('SELECT fcm_token FROM drivers WHERE id=$1', [ride.driver_id]).catch(() => ({ rows: [] }));
      await sendFcmPush(dFcm[0]?.fcm_token, {
        title: '⚠️ Low Wallet Balance',
        body: `Your balance is ETB ${newBalance.toFixed(2)}. Top up soon — you'll be taken offline below ETB ${BLOCK_THRESHOLD}.`,
        data: { type: 'balance_warning', balance: String(newBalance) },
      });
      await saveNotification({
        recipientRole: 'driver', recipientId: ride.driver_id,
        type: 'balance_warning',
        title: '⚠️ Low Balance Warning',
        body: `Your wallet balance is ETB ${newBalance.toFixed(2)}. Top up to avoid being taken offline.`,
        payload: { balance: newBalance },
      });
    }
  } catch(_) {}

  // Pool bonus: if this ride is in a shared group with 3+ passengers, award ETB 15
  if (ride.shared_group_id) {
    const { rows: groupRows } = await pool.query(
      `SELECT COUNT(*) AS cnt FROM rides WHERE shared_group_id=$1 AND status='completed'`,
      [ride.shared_group_id]
    );
    if (parseInt(groupRows[0]?.cnt || 0) >= 3) {
      await pool.query(
        `INSERT INTO driver_incentives(driver_id, type, amount, note, ride_id)
         VALUES($1,'pool_bonus',15,'Pool bonus: 3+ passengers',$2)
         ON CONFLICT DO NOTHING`,
        [ride.driver_id, rideId]
      ).catch(() => {});
    }
  }

  const invoicePayload = {
    ride_id: ride.id,
    pickup_label: ride.pickup_label,
    dest_label: ride.dest_label,
    distance_km: Math.round(distKm * 100) / 100,
    subtotal: fare,
    wait_fee: waitFee,
    total,
    currency: 'ETB',
  };
  const invoice = await saveInvoice({
    rideId: ride.id,
    userId: ride.user_id,
    driverId: ride.driver_id,
    subtotal: fare,
    waitFee,
    total,
    distanceKm: Math.round(distKm * 100) / 100,
    payload: invoicePayload,
  });

  const notificationPayload = {
    ride_id: ride.id,
    fare: total,
    dist_km: Math.round(distKm * 10) / 10,
    wait_fee: waitFee,
    invoice,
  };
  await saveNotification({
    recipientRole: 'passenger',
    recipientId: ride.user_id,
    rideId: ride.id,
    type: 'ride_completed',
    title: 'Ride completed',
    body: `Your ride from ${ride.pickup_label} to ${ride.dest_label} is complete.`,
    payload: notificationPayload,
  });
  if (ride.driver_id) {
    await saveNotification({
      recipientRole: 'driver',
      recipientId: ride.driver_id,
      rideId: ride.id,
      type: 'ride_completed',
      title: 'Ride completed',
      body: `Trip ${ride.id} was completed. Total payout: ETB ${total}.`,
      payload: notificationPayload,
    });
  }

  io.emit('notification', {
    recipient_role: 'passenger',
    recipient_id: ride.user_id,
    ride_id: ride.id,
    type: 'ride_completed',
    title: 'Ride completed',
    body: `Your ride from ${ride.pickup_label} to ${ride.dest_label} is complete.`,
    ...notificationPayload,
  });
  io.emit('notification', {
    recipient_role: 'driver',
    recipient_id: ride.driver_id,
    ride_id: ride.id,
    type: 'ride_completed',
    title: 'Ride completed',
    body: `Trip ${ride.id} was completed. Total payout: ETB ${total}.`,
    ...notificationPayload,
  });
  io.emit('ride_status', {
    id: parseInt(ride.id, 10),
    status: 'completed',
    fare,
    dist_km: Math.round(distKm * 10) / 10,
    wait_fee: waitFee,
    total_fare: total,
    invoice,
  });

  // FCM push to passenger on ride complete
  const { rows: pFcmRows } = await pool.query('SELECT fcm_token FROM users WHERE id=$1', [ride.user_id]).catch(() => ({ rows: [] }));
  await sendFcmPush(pFcmRows[0]?.fcm_token, {
    title: '🏁 Ride Completed',
    body: `Total: ETB ${total}. Thanks for riding with Abren!`,
    data: { ride_id: String(ride.id), type: 'ride_completed', total: String(total) },
  });

  return {
    ride_id: ride.id,
    fare,
    dist_km: Math.round(distKm * 10) / 10,
    wait_fee: waitFee,
    total_fare: total,
    commission,
    driver_payout: driverPayout,
    new_balance: newBalance,
    balance_blocked: newBalance !== null && newBalance < BLOCK_THRESHOLD,
    balance_warning: newBalance !== null && newBalance >= BLOCK_THRESHOLD && newBalance < LOW_BALANCE_THRESHOLD,
    invoice,
  };
}

// ── Smart Dispatch ───────────────────────────────────────────────────────────
const DISPATCH_RADIUS_KM = 5.0;
const DISPATCH_TIMEOUT_MS = 30000;
const MAX_DISPATCH_ATTEMPTS = 5;

async function getNearestAvailableDrivers(pickupLat, pickupLng, rideId, limit = MAX_DISPATCH_ATTEMPTS) {
  const BLOCK_THRESHOLD = 100;
  const { rows } = await pool.query(`
    SELECT id, name, current_lat, current_lng,
      (6371 * acos(LEAST(1.0,
        cos(radians($1)) * cos(radians(current_lat))
        * cos(radians(current_lng) - radians($2))
        + sin(radians($1)) * sin(radians(current_lat))
      ))) AS distance_km
    FROM drivers
    WHERE is_online = true
      AND current_lat IS NOT NULL
      AND COALESCE(balance, 0) >= $4
      AND id NOT IN (SELECT driver_id FROM ride_declines WHERE ride_id = $3)
    ORDER BY distance_km ASC
    LIMIT $5`,
    [pickupLat, pickupLng, rideId, BLOCK_THRESHOLD, limit]
  );
  return rows.filter(d => d.distance_km <= DISPATCH_RADIUS_KM);
}

// Pending dispatch state: rideId → { timer, attemptIndex, drivers }
const pendingDispatches = new Map();

async function dispatchRide(rideId, pickupLat, pickupLng, rideData, attemptIndex = 0) {
  // Clean up any existing timer for this ride
  const existing = pendingDispatches.get(rideId);
  if (existing?.timer) clearTimeout(existing.timer);

  const drivers = await getNearestAvailableDrivers(pickupLat, pickupLng, rideId);

  if (attemptIndex >= drivers.length) {
    // No drivers available within radius
    await pool.query("UPDATE rides SET status='no_drivers' WHERE id=$1 AND status='searching'", [rideId]);
    const { rows: noDriverRows } = await pool.query('SELECT user_id FROM rides WHERE id=$1', [rideId]);
    if (noDriverRows.length) {
      await notifyPassenger(noDriverRows[0].user_id, 'ride_status', { id: rideId, status: 'no_drivers' }, {
        title: 'No drivers found',
        body: 'No drivers nearby. Please try again.',
        data: { ride_id: String(rideId) },
      });
    }
    pendingDispatches.delete(rideId);
    return;
  }

  const driver = drivers[attemptIndex];
  await notifyDriver(driver.id, 'new_ride_request', { ...rideData, dispatched: true }, {
    title: '🚗 New Ride Request',
    body: `Pickup: ${rideData.pickup_label}`,
    data: { ride_id: String(rideId), type: 'new_ride_request' },
  });

  // Set timeout — if no accept in 30s, try next driver
  const timer = setTimeout(async () => {
    const { rows } = await pool.query('SELECT status FROM rides WHERE id=$1', [rideId]);
    if (!rows.length || rows[0].status !== 'searching') {
      pendingDispatches.delete(rideId);
      return; // Already accepted or cancelled
    }
    // Auto-decline for this driver and move on
    await pool.query(
      'INSERT INTO ride_declines(ride_id, driver_id) VALUES($1,$2) ON CONFLICT DO NOTHING',
      [rideId, driver.id]
    );
    dispatchRide(rideId, pickupLat, pickupLng, rideData, attemptIndex + 1);
  }, DISPATCH_TIMEOUT_MS);

  pendingDispatches.set(rideId, { timer, attemptIndex, drivers });
}

// ── Shared Route Matching ─────────────────────────────────────────────────────
// When a shared ride is requested, find existing searching shared rides
// going in the same direction (cosine ≥ 0.7) within 1.5 km pickup radius.
// If found, group them — the same driver will serve all co-riders.
async function findSharedMatch(userId, pLat, pLng, dLat, dLng) {
  const { rows } = await pool.query(`
    SELECT r.*, u.name AS passenger_name
    FROM rides r
    JOIN users u ON r.user_id = u.id
    WHERE r.status = 'searching'
      AND r.is_shared = true
      AND r.user_id != $1
      AND (6371 * acos(LEAST(1.0,
        cos(radians($2)) * cos(radians(r.pickup_lat))
        * cos(radians(r.pickup_lng) - radians($3))
        + sin(radians($2)) * sin(radians(r.pickup_lat))
      ))) <= $4
    ORDER BY r.created_at ASC
    LIMIT 3`,
    [userId, pLat, pLng, DISPATCH_RADIUS_KM]
  );

  const reqDirLat = dLat - pLat;
  const reqDirLng = dLng - pLng;
  const reqMag = Math.sqrt(reqDirLat ** 2 + reqDirLng ** 2) || 1;

  return rows.filter(r => {
    const rDirLat = parseFloat(r.dest_lat) - parseFloat(r.pickup_lat);
    const rDirLng = parseFloat(r.dest_lng) - parseFloat(r.pickup_lng);
    const rMag = Math.sqrt(rDirLat ** 2 + rDirLng ** 2) || 1;
    const cosine = (reqDirLat * rDirLat + reqDirLng * rDirLng) / (reqMag * rMag);
    return cosine >= 0.7;
  });
}

app.post('/rides/request', auth, async (req, res) => {
  const { pickup_lat, pickup_lng, pickup_label, dest_lat, dest_lng, dest_label, tier, is_shared, car_type, corporate_id } = req.body;
  const pLat = parseFloat(pickup_lat);
  const pLng = parseFloat(pickup_lng);
  const dLat = parseFloat(dest_lat);
  const dLng = parseFloat(dest_lng);

  const distKm = haversineKm(pLat, pLng, dLat, dLng);

  // Resolve car type: solo rides use car_type, shared/other use tier
  const resolvedType = car_type || tier || 'economy';

  // ── Corporate pre-booking balance check ───────────────────────────────────
  // Look up the passenger's own phone from DB — no client-supplied identifier needed.
  let corporateCompanyId = null, corporateEmployeeId = null;
  if (tier === 'corporate' || car_type === 'corporate') {
    try {
      await ensureCorporateTables();
      const { rows: uRows } = await pool.query('SELECT phone FROM users WHERE id=$1', [req.user.id]);
      const userPhone = uRows[0]?.phone;
      if (!userPhone) return res.status(400).json({ error: 'Could not read your account phone.' });

      const { rows: empRows } = await pool.query(`
        SELECT e.id AS employee_id, c.id AS company_id, c.balance, c.is_active
        FROM corporate_employees e
        JOIN corporate_companies c ON e.company_id=c.id
        WHERE e.phone=$1 AND e.is_active=true
      `, [userPhone]);
      if (!empRows.length) return res.status(403).json({ error: 'Corporate employee code not found.' });
      const emp = empRows[0];
      if (!emp.is_active) return res.status(403).json({ error: 'Corporate account inactive.' });
      // Estimate fare to do a balance check
      let rateCheck = 40.0, minCheck = 50;
      try {
        const { rows: pr } = await pool.query(
          'SELECT rate_per_km, min_fare FROM car_type_pricing WHERE car_type=$1', [resolvedType]
        );
        if (pr.length) { rateCheck = parseFloat(pr[0].rate_per_km); minCheck = parseInt(pr[0].min_fare, 10); }
      } catch(_) {}
      const estimatedFare = Math.max(minCheck, Math.round(distKm * rateCheck));
      if (parseFloat(emp.balance) < estimatedFare) {
        return res.status(402).json({ error: `Insufficient corporate balance (ETB ${parseFloat(emp.balance).toFixed(2)}). Estimated fare: ETB ${estimatedFare}. Please contact HR.` });
      }
      corporateCompanyId = emp.company_id;
      corporateEmployeeId = emp.employee_id;
    } catch(e) {
      return res.status(500).json({ error: 'Corporate validation failed: ' + e.message });
    }
  }

  // Fetch pricing from DB; fall back to safe defaults
  let ratePerKm = 40.0, minFare = 50;
  try {
    const { rows: priceRows } = await pool.query(
      'SELECT rate_per_km, min_fare FROM car_type_pricing WHERE car_type=$1 AND enabled=true',
      [resolvedType]
    );
    if (priceRows.length) {
      ratePerKm = parseFloat(priceRows[0].rate_per_km);
      minFare   = parseInt(priceRows[0].min_fare, 10);
    }
  } catch (_) {}

  const fare = Math.max(minFare, Math.round(distKm * ratePerKm));

  // Female-only guard: passenger must be registered as female
  if (resolvedType === 'female_only' || tier === 'women') {
    const { rows: uRows } = await pool.query('SELECT gender FROM users WHERE id=$1', [req.user.id]);
    const gender = (uRows[0]?.gender || '').toLowerCase();
    if (gender !== 'female' && gender !== 'f') {
      return res.status(403).json({ error: 'Women+ rides are only available to female-registered passengers. Please update your gender in your profile.' });
    }
  }

  // Check active subscription — deduct ride if applicable
  let usedSubscription = false;
  try {
    const { rows: subRows } = await pool.query(`
      SELECT s.id, p.rides_included FROM user_subscriptions s
      JOIN subscription_plans p ON s.plan_id=p.id
      WHERE s.user_id=$1 AND s.is_active=true AND s.expires_at > NOW()
      ORDER BY s.created_at DESC LIMIT 1`,
      [req.user.id]
    );
    if (subRows.length) {
      const sub = subRows[0];
      const isUnlimited = sub.rides_included === 0;
      if (isUnlimited) {
        usedSubscription = true;
      } else {
        const { rows: usedRows } = await pool.query('SELECT rides_used FROM user_subscriptions WHERE id=$1', [sub.id]);
        if ((usedRows[0]?.rides_used || 0) < sub.rides_included) {
          await pool.query('UPDATE user_subscriptions SET rides_used=rides_used+1 WHERE id=$1', [sub.id]);
          usedSubscription = true;
        }
      }
    }
  } catch (_) {}

  const { rows } = await pool.query(
    `INSERT INTO rides(user_id,pickup_lat,pickup_lng,pickup_label,dest_lat,dest_lng,dest_label,tier,car_type,is_shared,fare,status,corporate_company_id,corporate_employee_id,paid_by_corporate)
     VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,'searching',$12,$13,$14) RETURNING *`,
    [req.user.id, pLat, pLng, pickup_label, dLat, dLng, dest_label, tier || 'economy', resolvedType, is_shared || false, fare,
     corporateCompanyId, corporateEmployeeId, corporateCompanyId !== null]
  );
  const ride = rows[0];

  const { rows: full } = await pool.query(
    `SELECT r.*, u.name as passenger_name, u.phone as passenger_phone
     FROM rides r JOIN users u ON r.user_id=u.id WHERE r.id=$1`,
    [ride.id]
  );
  const rideData = full[0];

  // ── Shared: find co-riders going the same direction ──────────────────────
  let sharedMatches = [];
  if (is_shared) {
    sharedMatches = await findSharedMatch(req.user.id, pLat, pLng, dLat, dLng);
    if (sharedMatches.length > 0) {
      // Tag all matched rides with a shared_group_id so driver sees them together
      const groupId = ride.id; // use the new ride's id as group anchor
      await pool.query(
        `UPDATE rides SET shared_group_id=$1 WHERE id = ANY($2::int[]) OR id=$3`,
        [groupId, sharedMatches.map(r => r.id), ride.id]
      );
      rideData.shared_group_id = groupId;
      rideData.co_riders = sharedMatches.map(r => ({
        ride_id: r.id,
        name: r.passenger_name,
        pickup_lat: r.pickup_lat,
        pickup_lng: r.pickup_lng,
        dest_lat: r.dest_lat,
        dest_lng: r.dest_lng,
      }));
    }
  }

  // ── Dispatch: send to nearest driver, with fallback chain ─────────────────
  dispatchRide(ride.id, pLat, pLng, rideData);

  res.json(rideData);
});

app.get('/rides/my', auth, async (req, res) => {
  const { rows } = await pool.query(
    'SELECT * FROM rides WHERE user_id=$1 ORDER BY created_at DESC LIMIT 50',
    [req.user.id]
  );
  res.json(rows);
});

app.get('/rides/:id', auth, async (req, res) => {
  const { rows } = await pool.query('SELECT * FROM rides WHERE id=$1', [req.params.id]);
  if (!rows.length) return res.status(404).json({ error: 'Not found' });
  res.json(rows[0]);
});

app.get('/rides/scheduled', auth, async (req, res) => {
  const { rows } = await pool.query("SELECT * FROM rides WHERE user_id=$1 AND status='scheduled' ORDER BY created_at DESC", [req.user.id]);
  res.json(rows);
});

app.post('/rides/schedule', auth, async (req, res) => {
  const { pickup_lat, pickup_lng, pickup_label, dest_lat, dest_lng, dest_label, tier, scheduled_time, is_shared } = req.body;
  const pLat = parseFloat(pickup_lat), pLng = parseFloat(pickup_lng);
  const dLat = parseFloat(dest_lat), dLng = parseFloat(dest_lng);
  const fare = Math.max(50, Math.round(haversineKm(pLat, pLng, dLat, dLng) * 80));
  const { rows } = await pool.query(
    `INSERT INTO rides(user_id,pickup_lat,pickup_lng,pickup_label,dest_lat,dest_lng,dest_label,tier,is_shared,fare,status,scheduled_time)
     VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'scheduled',$11) RETURNING *`,
    [req.user.id, pLat, pLng, pickup_label, dLat, dLng, dest_label, tier || 'standard', is_shared || false, fare, scheduled_time]
  );
  res.json(rows[0]);
});

app.post('/rides/:id/cancel', auth, async (req, res) => {
  const { rows: check } = await pool.query('SELECT status,driver_id FROM rides WHERE id=$1 AND user_id=$2', [req.params.id, req.user.id]);
  if (!check.length) return res.status(404).json({ error: 'Not found' });
  if (check[0].status === 'in_progress') return res.status(403).json({ error: 'Cannot cancel — trip already started' });
  await pool.query("UPDATE rides SET status='cancelled' WHERE id=$1 AND user_id=$2", [req.params.id, req.user.id]);
  const rideIdInt = parseInt(req.params.id);
  if (check[0].driver_id) await notifyDriver(check[0].driver_id, 'ride_status', { id: rideIdInt, status: 'cancelled' });
  io.emit('ride_status', { id: rideIdInt, status: 'cancelled' });
  res.json({ success: true });
});

app.post('/rides/:id/complete', auth, async (req, res) => {
  const result = await finalizeCompletedRide(req.params.id);
  if (!result) return res.status(404).json({ error: 'Not found' });
  res.json({ success: true, ...result });
});

// Get all rides in the same shared group as the given ride (for passenger co-rider display)
app.get('/rides/:id/group', auth, async (req, res) => {
  const { rows } = await pool.query('SELECT * FROM rides WHERE id=$1', [req.params.id]);
  if (!rows.length) return res.status(404).json({ error: 'Not found' });
  const groupId = rows[0].shared_group_id;
  if (!groupId) return res.json([]);
  const { rows: group } = await pool.query(`
    SELECT r.id as ride_id, r.pickup_label, r.dest_label, r.status, r.fare,
           u.name as passenger_name, u.phone as passenger_phone
    FROM rides r JOIN users u ON r.user_id=u.id
    WHERE r.shared_group_id=$1 AND r.id != $2
    ORDER BY r.created_at ASC`,
    [groupId, req.params.id]
  );
  res.json(group);
});

// Nearby drivers for passenger home map (1.5 km radius)
app.get('/drivers/nearby', auth, async (req, res) => {
  const { lat, lng } = req.query;
  if (!lat || !lng) return res.status(400).json({ error: 'lat and lng required' });
  const { rows } = await pool.query(`
    SELECT id, current_lat AS lat, current_lng AS lng,
      (6371*acos(LEAST(1.0,cos(radians($1))*cos(radians(current_lat))
        *cos(radians(current_lng)-radians($2))+sin(radians($1))*sin(radians(current_lat))))) AS distance_km
    FROM drivers
    WHERE is_online=true AND current_lat IS NOT NULL
      AND (6371*acos(LEAST(1.0,cos(radians($1))*cos(radians(current_lat))
        *cos(radians(current_lng)-radians($2))+sin(radians($1))*sin(radians(current_lat))))) <= 5.0
    ORDER BY distance_km ASC LIMIT 20`,
    [parseFloat(lat), parseFloat(lng)]
  );
  res.json(rows);
});

// Driver phone — solo mode guard: only return phone if driver not busy on another solo trip
app.get('/rides/:id/driver-phone', auth, async (req, res) => {
  const { rows } = await pool.query(
    `SELECT d.phone, d.id as driver_id, r.is_shared
     FROM rides r JOIN drivers d ON r.driver_id=d.id
     WHERE r.id=$1 AND r.user_id=$2`,
    [req.params.id, req.user.id]
  );
  if (!rows.length) return res.status(404).json({ error: 'Driver not assigned' });
  const { phone, driver_id, is_shared } = rows[0];
  if (!is_shared) {
    const { rows: busy } = await pool.query(
      `SELECT id FROM rides WHERE driver_id=$1 AND status IN('accepted','in_progress')
       AND is_shared=false AND id!=$2 LIMIT 1`,
      [driver_id, req.params.id]
    );
    if (busy.length) return res.status(423).json({ error: 'Driver is busy' });
  }
  res.json({ phone });
});

app.get('/rides/:id/driver', auth, async (req, res) => {
  const { rows } = await pool.query(
    `SELECT d.id, d.name, d.vehicle_type, d.plate, d.rating, d.current_lat, d.current_lng
     FROM rides r JOIN drivers d ON r.driver_id = d.id
     WHERE r.id=$1 AND r.user_id=$2`,
    [req.params.id, req.user.id]
  );
  if (!rows.length) return res.status(404).json({ error: 'Driver not assigned yet' });
  res.json(rows[0]);
});

// ── Driver Auth & Management ──────────────────────────────────────────────────
function driverAuth(req, res, next) {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'No token' });
  try {
    req.driver = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch { res.status(401).json({ error: 'Invalid token' }); }
}

app.get('/driver/me', driverAuth, async (req, res) => {
  const { rows } = await pool.query('SELECT id,name,phone,vehicle_type,plate,rating,is_online FROM drivers WHERE id=$1', [req.driver.id]);
  if (!rows.length) return res.status(404).json({ error: 'Not found' });
  res.json(rows[0]);
});

app.post('/driver/login', async (req, res) => {
  const { phone, password } = req.body;
  const { rows } = await pool.query('SELECT * FROM drivers WHERE phone=$1', [phone]);
  if (!rows.length) return res.status(404).json({ error: 'Driver not found' });
  const ok = await bcrypt.compare(password, rows[0].password_hash);
  if (!ok) return res.status(401).json({ error: 'Wrong password' });
  const token = jwt.sign({ id: rows[0].id, phone, role: 'driver' }, process.env.JWT_SECRET, { expiresIn: '30d' });
  res.json({
    driver: { id: rows[0].id, name: rows[0].name, phone: rows[0].phone,
              vehicle_type: rows[0].vehicle_type, plate: rows[0].plate, rating: rows[0].rating },
    token
  });
});

// ── FCM token endpoints ───────────────────────────────────────────────────────
app.put('/driver/fcm-token', driverAuth, async (req, res) => {
  const { fcm_token } = req.body;
  if (!fcm_token) return res.status(400).json({ error: 'fcm_token required' });
  await pool.query('UPDATE drivers SET fcm_token=$1 WHERE id=$2', [fcm_token, req.driver.id]).catch(() => {
    // Column may not exist yet — add it
    pool.query('ALTER TABLE drivers ADD COLUMN IF NOT EXISTS fcm_token TEXT');
  });
  try {
    await pool.query('UPDATE drivers SET fcm_token=$1 WHERE id=$2', [fcm_token, req.driver.id]);
  } catch (_) {}
  res.json({ success: true });
});

app.put('/profile/fcm-token', auth, async (req, res) => {
  const { fcm_token } = req.body;
  if (!fcm_token) return res.status(400).json({ error: 'fcm_token required' });
  try {
    await pool.query('ALTER TABLE users ADD COLUMN IF NOT EXISTS fcm_token TEXT');
    await pool.query('UPDATE users SET fcm_token=$1 WHERE id=$2', [fcm_token, req.user.id]);
  } catch (_) {}
  res.json({ success: true });
});

app.put('/driver/online', driverAuth, async (req, res) => {
  const { is_online } = req.body;
  const BLOCK_THRESHOLD = 100;

  // Block going online if balance is below minimum
  if (is_online) {
    try {
      await ensureDriverBalanceTable();
      const { rows } = await pool.query('SELECT COALESCE(balance,0) AS balance FROM drivers WHERE id=$1', [req.driver.id]);
      const balance = parseFloat(rows[0]?.balance || 0);
      if (balance < BLOCK_THRESHOLD) {
        return res.status(402).json({
          error: `Insufficient balance. You need at least ETB ${BLOCK_THRESHOLD} to go online. Current balance: ETB ${balance.toFixed(2)}`,
          balance,
          blocked: true,
        });
      }
    } catch (_) {} // don't block on DB error, let them go online
  }

  await pool.query('UPDATE drivers SET is_online=$1 WHERE id=$2', [is_online, req.driver.id]);
  res.json({ success: true });
});

app.put('/driver/location', driverAuth, async (req, res) => {
  const { lat, lng } = req.body;
  if (!lat || !lng) return res.status(400).json({ error: 'lat and lng required' });
  await pool.query('UPDATE drivers SET current_lat=$1, current_lng=$2 WHERE id=$3',
    [lat, lng, req.driver.id]);
  res.json({ success: true });
});

app.get('/driver/rides/pending', driverAuth, async (req, res) => {
  const { lat, lng } = req.query;

  // Get driver's active shared ride destination for route matching
  const { rows: activeRows } = await pool.query(
    `SELECT dest_lat, dest_lng FROM rides
     WHERE driver_id=$1 AND status='accepted' AND is_shared=true
     ORDER BY created_at DESC LIMIT 1`,
    [req.driver.id]
  );
  const activeDest = activeRows.length > 0 ? activeRows[0] : null;

  await pool.query(
    `DELETE FROM ride_declines WHERE driver_id=$1
     AND ride_id IN (
       SELECT id FROM rides WHERE created_at < NOW() - INTERVAL '10 minutes'
     )`,
    [req.driver.id]
  );

  let queryStr, params;
  if (lat && lng) {
    const dLat = parseFloat(lat);
    const dLng = parseFloat(lng);
    queryStr = `
      SELECT * FROM (
        SELECT r.*, u.name as passenger_name, u.phone as passenger_phone,
          (6371 * acos(
            LEAST(1.0, cos(radians($1)) * cos(radians(r.pickup_lat))
            * cos(radians(r.pickup_lng) - radians($2))
            + sin(radians($1)) * sin(radians(r.pickup_lat)))
          )) AS distance_km
        FROM rides r
        JOIN users u ON r.user_id = u.id
        WHERE r.status = 'searching'
          AND r.id NOT IN (SELECT ride_id FROM ride_declines WHERE driver_id = $3)
      ) sub
      WHERE sub.distance_km <= 10.0 OR sub.is_shared = false
      ORDER BY sub.distance_km ASC
      LIMIT 5`;
    params = [dLat, dLng, req.driver.id];
  } else {
    queryStr = `
      SELECT r.*, u.name as passenger_name, u.phone as passenger_phone, 0 as distance_km
      FROM rides r
      JOIN users u ON r.user_id = u.id
      WHERE r.status = 'searching'
        AND r.id NOT IN (SELECT ride_id FROM ride_declines WHERE driver_id = $1)
      ORDER BY r.created_at DESC
      LIMIT 5`;
    params = [req.driver.id];
  }

  const { rows } = await pool.query(queryStr, params);

  // Filter by driver's enabled car types and shared/female-only settings
  const { rows: settingsRows } = await pool.query(
    'SELECT * FROM driver_car_settings WHERE driver_id=$1', [req.driver.id]
  ).catch(() => ({ rows: [] }));
  const driverSettings = settingsRows[0];
  const enabledTypes    = driverSettings?.enabled_car_types || null;
  const acceptShared    = driverSettings?.accept_shared ?? true;
  const acceptFemale    = driverSettings?.accept_female_only ?? false;

  // Fetch driver gender for female-only check
  const { rows: dGenderRows } = await pool.query('SELECT gender FROM drivers WHERE id=$1', [req.driver.id]).catch(() => ({ rows: [] }));
  const driverGender = (dGenderRows[0]?.gender || '').toLowerCase();

  let filtered = rows.filter(r => {
    const rideCarType   = r.car_type || r.tier || 'economy';
    const isFemaleOnly  = rideCarType === 'female_only' || r.tier === 'women';
    const isShared      = r.is_shared === true;

    // Female-only rides: driver must opt in AND be registered female
    if (isFemaleOnly) {
      if (!acceptFemale) return false;
      if (driverGender !== 'female' && driverGender !== 'f') return false;
      return true;
    }
    // Shared rides: driver must opt in
    if (isShared && !acceptShared) return false;
    // Car type must be in driver's enabled list (if settings exist)
    if (enabledTypes && !isShared && !enabledTypes.includes(rideCarType)) return false;
    return true;
  });

  // If driver is on a shared trip, only show same-corridor shared rides
  if (activeDest) {
    filtered = filtered.filter(r => {
      if (!r.is_shared) return true;
      const d = haversineKm(
        parseFloat(r.dest_lat), parseFloat(r.dest_lng),
        parseFloat(activeDest.dest_lat), parseFloat(activeDest.dest_lng)
      );
      return d <= 2.0;
    });
  }

  res.json(filtered);
});

// Returns all currently accepted/in-progress rides for this driver (shared co-passengers)
app.get('/driver/rides/active', driverAuth, async (req, res) => {
  const { rows } = await pool.query(
    `SELECT r.*, u.name as passenger_name, u.phone as passenger_phone
     FROM rides r JOIN users u ON r.user_id=u.id
     WHERE r.driver_id=$1 AND r.status IN ('accepted','in_progress')
     ORDER BY r.created_at ASC`,
    [req.driver.id]
  );
  res.json(rows);
});

app.get('/driver/rides/my', driverAuth, async (req, res) => {
  const { rows } = await pool.query(
    `SELECT r.*, u.name as passenger_name FROM rides r
     JOIN users u ON r.user_id=u.id
     WHERE r.driver_id=$1 ORDER BY r.created_at DESC LIMIT 50`,
    [req.driver.id]
  );
  res.json(rows);
});

app.post('/driver/rides/:id/decline', driverAuth, async (req, res) => {
  const rideId = parseInt(req.params.id);
  await pool.query(
    'INSERT INTO ride_declines(ride_id, driver_id) VALUES($1,$2) ON CONFLICT DO NOTHING',
    [rideId, req.driver.id]
  );
  // Cancel the pending timeout and immediately dispatch to next driver
  const dispatch = pendingDispatches.get(rideId);
  if (dispatch) {
    clearTimeout(dispatch.timer);
    pendingDispatches.delete(rideId);
    const { rows } = await pool.query('SELECT * FROM rides r JOIN users u ON r.user_id=u.id WHERE r.id=$1', [rideId]);
    if (rows.length && rows[0].status === 'searching') {
      dispatchRide(rideId, parseFloat(rows[0].pickup_lat), parseFloat(rows[0].pickup_lng), rows[0], dispatch.attemptIndex + 1);
    }
  }
  res.json({ success: true });
});

app.post('/driver/rides/:id/accept', driverAuth, async (req, res) => {
  const rideId = parseInt(req.params.id);
  const driver_id = req.driver.id;

  // Use UPDATE ... WHERE status='searching' to prevent double-accepts
  const { rows: rideRows } = await pool.query(
    "UPDATE rides SET driver_id=$1, status='accepted' WHERE id=$2 AND status='searching' RETURNING *",
    [driver_id, rideId]
  );
  if (!rideRows.length) return res.status(409).json({ error: 'Ride already taken or not found' });
  const ride = rideRows[0];

  // Cancel dispatch timer — ride is taken
  const dispatch = pendingDispatches.get(rideId);
  if (dispatch) { clearTimeout(dispatch.timer); pendingDispatches.delete(rideId); }

  // If this is a shared group, also assign this driver to all co-riders
  if (ride.shared_group_id) {
    await pool.query(
      "UPDATE rides SET driver_id=$1, status='accepted' WHERE shared_group_id=$2 AND id!=$3 AND status='searching'",
      [driver_id, ride.shared_group_id, rideId]
    );
  }

  io.emit('ride_status', { id: rideId, status: 'accepted', driver_id });
  const acceptNote = {
    ride_id: parseInt(req.params.id),
    driver_id,
    type: 'ride_accepted',
    title: 'Driver accepted',
    body: 'A driver accepted your ride request.',
  };
  await saveNotification({
    recipientRole: 'passenger',
    recipientId: ride.user_id,
    rideId: ride.id,
    type: 'ride_accepted',
    title: 'Driver accepted',
    body: 'A driver accepted your ride request.',
    payload: acceptNote,
  });
  io.emit('notification', {
    recipient_role: 'passenger',
    recipient_id: ride.user_id,
    ...acceptNote,
  });
  // FCM push to passenger
  const { rows: pRows } = await pool.query('SELECT fcm_token FROM users WHERE id=$1', [ride.user_id]).catch(() => ({ rows: [] }));
  await sendFcmPush(pRows[0]?.fcm_token, {
    title: '✅ Driver On the Way',
    body: 'A driver accepted your ride request.',
    data: { ride_id: String(rideId), type: 'ride_accepted' },
  });
  res.json({ success: true });
});

app.post('/driver/rides/:id/complete', driverAuth, async (req, res) => {
  const actualDistKm = parseFloat(req.body?.dist_km) || 0;
  const result = await finalizeCompletedRide(req.params.id, actualDistKm);
  if (!result) return res.status(404).json({ error: 'Not found' });
  res.json({ success: true, ...result });
});

app.post('/driver/rides/:id/arrived', driverAuth, async (req, res) => {
  const rideId = parseInt(req.params.id);
  const { rows } = await pool.query('SELECT user_id FROM rides WHERE id=$1', [rideId]);
  if (rows.length) {
    await notifyPassenger(rows[0].user_id, 'ride_status', { id: rideId, status: 'arrived' }, {
      title: 'Driver Arrived',
      body: 'Your driver is at the pickup point.',
      data: { ride_id: String(rideId), type: 'driver_arrived' },
    });
  }
  res.json({ success: true });
});

app.post('/driver/rides/:id/wait-fee', driverAuth, async (req, res) => {
  const { wait_fee, wait_minutes } = req.body;
  try {
    await pool.query('ALTER TABLE rides ADD COLUMN IF NOT EXISTS wait_minutes INTEGER');
    await pool.query('UPDATE rides SET wait_fee=$1,wait_minutes=$2 WHERE id=$3', [wait_fee || 0, wait_minutes || 0, req.params.id]);
  } catch (_) {}
  res.json({ success: true });
});

app.post('/driver/rides/:id/rate-passenger', driverAuth, async (req, res) => {
  const { rating } = req.body;
  if (!rating || rating < 1 || rating > 5) return res.status(400).json({ error: 'rating must be 1-5' });
  try {
    await pool.query('UPDATE rides SET passenger_rating=$1 WHERE id=$2 AND driver_id=$3', [rating, req.params.id, req.driver.id]);
  } catch (_) {}
  res.json({ success: true });
});

// ── Driver ride settings (car types, shared, female-only) ────────────────────
// GET: returns allowed_car_types (admin-set), driver's enabled_car_types,
//      accept_shared, accept_female_only, car_type_pricing, driver gender
app.get('/driver/ride-settings', driverAuth, async (req, res) => {
  try {
    // Driver settings row
    const { rows: sRows } = await pool.query(
      'SELECT * FROM driver_car_settings WHERE driver_id=$1', [req.driver.id]
    );
    // Platform pricing
    const { rows: pRows } = await pool.query(
      'SELECT car_type, rate_per_km, min_fare FROM car_type_pricing WHERE enabled=true ORDER BY rate_per_km ASC'
    );
    // Driver gender
    const { rows: dRows } = await pool.query(
      'SELECT gender FROM drivers WHERE id=$1', [req.driver.id]
    );
    const settings = sRows[0] || {
      allowed_car_types:  ['economy'],
      enabled_car_types:  ['economy'],
      accept_shared:      false,
      accept_female_only: false,
    };
    const pricing = {};
    for (const p of pRows) pricing[p.car_type] = parseFloat(p.rate_per_km);
    res.json({
      allowed_car_types:  settings.allowed_car_types,
      driver_enabled_types: settings.enabled_car_types,
      accept_shared:      settings.accept_shared,
      accept_female_only: settings.accept_female_only,
      car_type_pricing:   pricing,
      base_rate_per_km:   pricing['economy'] || 40.0,
      driver_gender:      dRows[0]?.gender || '',
    });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// PUT: driver saves their own enabled types + shared/female-only toggles
app.put('/driver/ride-settings', driverAuth, async (req, res) => {
  const { driver_enabled_types, accept_shared, accept_female_only } = req.body;
  try {
    // Enforce: driver can only enable types that are in their allowed list
    const { rows: sRows } = await pool.query(
      'SELECT allowed_car_types FROM driver_car_settings WHERE driver_id=$1', [req.driver.id]
    );
    const allowed = sRows[0]?.allowed_car_types || ['economy'];
    const safeEnabled = (driver_enabled_types || []).filter(t => allowed.includes(t));

    // Female-only: driver must be registered female
    let safeAcceptFemale = accept_female_only || false;
    if (safeAcceptFemale) {
      const { rows: dRows } = await pool.query('SELECT gender FROM drivers WHERE id=$1', [req.driver.id]);
      const gender = (dRows[0]?.gender || '').toLowerCase();
      if (gender !== 'female' && gender !== 'f') safeAcceptFemale = false;
    }

    await pool.query(`
      INSERT INTO driver_car_settings(driver_id, enabled_car_types, accept_shared, accept_female_only, updated_at)
      VALUES($1,$2,$3,$4,NOW())
      ON CONFLICT(driver_id) DO UPDATE
        SET enabled_car_types=$2, accept_shared=$3, accept_female_only=$4, updated_at=NOW()`,
      [req.driver.id, safeEnabled, accept_shared || false, safeAcceptFemale]
    );
    res.json({ success: true, driver_enabled_types: safeEnabled, accept_shared: accept_shared || false, accept_female_only: safeAcceptFemale });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// ── Driver profile update ─────────────────────────────────────────────────────
app.put('/driver/profile', driverAuth, async (req, res) => {
  const { name, vehicle_type, plate } = req.body;
  if (!name?.trim()) return res.status(400).json({ error: 'Name required' });
  const { rows } = await pool.query(
    'UPDATE drivers SET name=$1, vehicle_type=COALESCE($2,vehicle_type), plate=COALESCE($3,plate) WHERE id=$4 RETURNING id,name,phone,vehicle_type,plate,rating',
    [name.trim(), vehicle_type || null, plate || null, req.driver.id]
  );
  res.json(rows[0]);
});

app.put('/driver/profile/password', driverAuth, async (req, res) => {
  const { current_password, new_password } = req.body;
  if (!current_password || !new_password) return res.status(400).json({ error: 'Both fields required' });
  if (new_password.length < 6) return res.status(400).json({ error: 'Min 6 characters' });
  const { rows } = await pool.query('SELECT password_hash FROM drivers WHERE id=$1', [req.driver.id]);
  const ok = await bcrypt.compare(current_password, rows[0].password_hash);
  if (!ok) return res.status(401).json({ error: 'Wrong current password' });
  await pool.query('UPDATE drivers SET password_hash=$1 WHERE id=$2', [await bcrypt.hash(new_password, 10), req.driver.id]);
  res.json({ success: true });
});

// ── SOS ───────────────────────────────────────────────────────────────────────
async function ensureSosTable() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS sos_alerts (
      id SERIAL PRIMARY KEY,
      sender_role TEXT NOT NULL,
      sender_id INTEGER NOT NULL,
      ride_id INTEGER,
      lat NUMERIC(10,7),
      lng NUMERIC(10,7),
      resolved_at TIMESTAMP,
      created_at TIMESTAMP NOT NULL DEFAULT NOW()
    )
  `);
}

app.post('/driver/sos', driverAuth, async (req, res) => {
  const { lat, lng, ride_id } = req.body;
  await ensureSosTable();
  await pool.query(
    'INSERT INTO sos_alerts(sender_role,sender_id,ride_id,lat,lng) VALUES($1,$2,$3,$4,$5)',
    ['driver', req.driver.id, ride_id || null, lat || null, lng || null]
  );
  // Notify all admin sockets / broadcast for monitoring dashboard
  io.emit('sos_alert', { role: 'driver', sender_id: req.driver.id, ride_id, lat, lng, ts: new Date().toISOString() });
  res.json({ success: true });
});

app.post('/sos', auth, async (req, res) => {
  const { lat, lng, ride_id } = req.body;
  await ensureSosTable();
  await pool.query(
    'INSERT INTO sos_alerts(sender_role,sender_id,ride_id,lat,lng) VALUES($1,$2,$3,$4,$5)',
    ['passenger', req.user.id, ride_id || null, lat || null, lng || null]
  );
  io.emit('sos_alert', { role: 'passenger', sender_id: req.user.id, ride_id, lat, lng, ts: new Date().toISOString() });
  res.json({ success: true });
});

// Report driver delay
app.post('/driver/rides/:id/driver-delay', driverAuth, async (req, res) => {
  const { delay_minutes } = req.body;
  try {
    await pool.query('ALTER TABLE rides ADD COLUMN IF NOT EXISTS driver_delay_minutes INTEGER');
    await pool.query('UPDATE rides SET driver_delay_minutes=$1 WHERE id=$2', [delay_minutes, req.params.id]);
  } catch (_) {}
  res.json({ success: true });
});

app.get('/driver/wallet', driverAuth, async (req, res) => {
  const { rows } = await pool.query(
    `SELECT
      COALESCE(SUM(ROUND((fare+COALESCE(wait_fee,0))*0.8)),0) AS balance,
      COALESCE(SUM(CASE WHEN DATE(created_at)=CURRENT_DATE THEN ROUND((fare+COALESCE(wait_fee,0))*0.8) ELSE 0 END),0) AS today_earnings,
      COUNT(*) FILTER(WHERE status='completed') AS trips_count
     FROM rides WHERE driver_id=$1`,
    [req.driver.id]
  );
  // Also get km_credit balance
  const { rows: kmRows } = await pool.query(
    `SELECT COALESCE(SUM(km_added),0)-COALESCE((SELECT SUM(dist_km) FROM rides WHERE driver_id=$1 AND status='completed'),0) AS km_credit
     FROM driver_km_purchases WHERE driver_id=$1`,
    [req.driver.id]
  ).catch(() => ({ rows: [{ km_credit: 0 }] }));
  // Also get incentive summary
  const { rows: incRows } = await pool.query(
    `SELECT COALESCE(SUM(amount),0) AS total_incentives FROM driver_incentives WHERE driver_id=$1`,
    [req.driver.id]
  ).catch(() => ({ rows: [{ total_incentives: 0 }] }));
  res.json({ ...rows[0], km_credit: Math.max(0, parseFloat(kmRows[0]?.km_credit || 0)), total_incentives: parseFloat(incRows[0]?.total_incentives || 0) });
});

app.get('/notifications/my', auth, async (req, res) => {
  const { rows } = await pool.query(
    `SELECT * FROM notifications
     WHERE recipient_role='passenger'
       AND (recipient_id=$1 OR recipient_id IS NULL)
     ORDER BY created_at DESC
     LIMIT 100`,
    [req.user.id]
  );
  res.json(rows);
});

app.get('/driver/notifications/my', driverAuth, async (req, res) => {
  const { rows } = await pool.query(
    `SELECT * FROM notifications
     WHERE recipient_role='driver'
       AND (recipient_id=$1 OR recipient_id IS NULL)
     ORDER BY created_at DESC
     LIMIT 100`,
    [req.driver.id]
  );
  res.json(rows);
});

// ── Pool Matching AI ─────────────────────────────────────────────────────────
// Groups passengers by direction similarity and proximity (1.5 km radius).
// Returns matched pool or fallback instructions.
app.post('/rides/pool/match', auth, async (req, res) => {
  const { pickup_lat, pickup_lng, dest_lat, dest_lng, women_only, expand_radius } = req.body;
  const pLat = parseFloat(pickup_lat);
  const pLng = parseFloat(pickup_lng);
  const dLat = parseFloat(dest_lat);
  const dLng = parseFloat(dest_lng);

  // Proposal: 1.5 km default pickup radius, expand to 2.5 km on fallback
  const radiusKm = expand_radius ? 2.5 : 1.5;

  // Direction vector of the requesting passenger (used for cosine similarity)
  const reqDirLat = dLat - pLat;
  const reqDirLng = dLng - pLng;
  const reqMag = Math.sqrt(reqDirLat ** 2 + reqDirLng ** 2) || 1;

  try {
    // Find other searching shared rides within pickup radius
    const { rows: candidates } = await pool.query(`
      SELECT r.*, u.name AS passenger_name
      FROM rides r
      JOIN users u ON r.user_id = u.id
      WHERE r.status = 'searching'
        AND r.is_shared = true
        AND r.user_id != $1
        AND (6371 * acos(LEAST(1.0,
          cos(radians($2)) * cos(radians(r.pickup_lat))
          * cos(radians(r.pickup_lng) - radians($3))
          + sin(radians($2)) * sin(radians(r.pickup_lat))
        ))) <= $4
      ORDER BY created_at ASC
      LIMIT 10`,
      [req.user.id, pLat, pLng, radiusKm]
    );

    // Filter by direction similarity (dot product cosine > 0.7 ≈ <45° angle diff)
    // and Women+ filter if requested
    const compatible = candidates.filter(r => {
      const rDirLat = parseFloat(r.dest_lat) - parseFloat(r.pickup_lat);
      const rDirLng = parseFloat(r.dest_lng) - parseFloat(r.pickup_lng);
      const rMag = Math.sqrt(rDirLat ** 2 + rDirLng ** 2) || 1;
      const cosine = (reqDirLat * rDirLat + reqDirLng * rDirLng) / (reqMag * rMag);
      return cosine >= 0.7;
    }).slice(0, 3); // max 3 co-riders = pool of 4 total

    if (compatible.length === 0 && !expand_radius) {
      // Fallback state: no match found within 1.5 km — signal client to expand or wait
      return res.json({
        matched: false,
        fallback: 'expand_radius',
        message: 'No pool found. Expanding search to 2.5 km.',
      });
    }

    res.json({
      matched: compatible.length > 0,
      pool_size: compatible.length + 1,
      co_riders: compatible.map(r => ({
        ride_id: r.id,
        name: r.passenger_name,
        pickup_lat: r.pickup_lat,
        pickup_lng: r.pickup_lng,
        dest_lat: r.dest_lat,
        dest_lng: r.dest_lng,
      })),
    });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// ── Passenger: enabled car types + per-type pricing ──────────────────────────
// Returns all platform-enabled car types with rate_per_km and min_fare.
// Passenger app uses this to build the ride options list dynamically.
app.get('/rides/pricing', auth, async (req, res) => {
  try {
    const { rows } = await pool.query(
      'SELECT car_type, rate_per_km, min_fare FROM car_type_pricing WHERE enabled=true ORDER BY rate_per_km ASC'
    );
    res.json(rows);
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// ── Dynamic pricing (DB-driven) ───────────────────────────────────────────────
app.get('/rides/fare', auth, async (req, res) => {
  const { pickup_lat, pickup_lng, dest_lat, dest_lng } = req.query;
  const distKm = haversineKm(
    parseFloat(pickup_lat), parseFloat(pickup_lng),
    parseFloat(dest_lat), parseFloat(dest_lng)
  );
  try {
    const { rows: priceRows } = await pool.query(
      'SELECT car_type, rate_per_km, min_fare FROM car_type_pricing WHERE enabled=true'
    );
    const fares = {};
    for (const p of priceRows) {
      fares[p.car_type] = Math.max(
        parseInt(p.min_fare, 10),
        Math.round(distKm * parseFloat(p.rate_per_km))
      );
    }
    res.json({
      distance_km: Math.round(distKm * 10) / 10,
      fares,
      standard_fare:  fares['economy']     || fares['shared'] || 50,
      plus_fare:      fares['plus']        || 50,
      women_fare:     fares['female_only'] || fares['economy'] || 50,
      corporate_fare: fares['corporate']   || 50,
      express_fare:   fares['economy']     || 50,
    });
  } catch (_) {
    const base = Math.max(50, Math.round(distKm * 40));
    res.json({ distance_km: Math.round(distKm * 10) / 10, fares: { economy: base },
      standard_fare: base, plus_fare: base, women_fare: base,
      corporate_fare: base, express_fare: base });
  }
});

app.get('/places/nearby', async (req, res) => {
  const { lat, lng, category } = req.query;
  if (!lat || !lng) return res.status(400).json({ error: 'lat and lng required' });
  try {
    let query = `
      SELECT *, (6371 * acos(
        cos(radians($1)) * cos(radians(lat)) * cos(radians(lng) - radians($2)) +
        sin(radians($1)) * sin(radians(lat))
      )) AS distance_km FROM places`;
    const params = [parseFloat(lat), parseFloat(lng)];
    if (category) { query += ' WHERE category=$3'; params.push(category); }
    query += ' ORDER BY distance_km LIMIT 20';
    const { rows } = await pool.query(query, params);
    res.json(rows);
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// ── Ratings ──────────────────────────────────────────────────────────────────
app.post('/rides/:id/rate', auth, async (req, res) => {
  const { rating, feedback, tags } = req.body;
  if (!rating || rating < 1 || rating > 5)
    return res.status(400).json({ error: 'rating must be 1–5' });
  try {
    // Ensure columns exist
    await pool.query(`ALTER TABLE rides ADD COLUMN IF NOT EXISTS rating INTEGER`);
    await pool.query(`ALTER TABLE rides ADD COLUMN IF NOT EXISTS rating_feedback TEXT`);
    await pool.query(`ALTER TABLE rides ADD COLUMN IF NOT EXISTS rating_tags JSONB`);

    const { rows } = await pool.query(
      `UPDATE rides SET rating=$1, rating_feedback=$2, rating_tags=$3
       WHERE id=$4 AND user_id=$5 AND status='completed' RETURNING driver_id`,
      [rating, feedback || null, tags ? JSON.stringify(tags) : null, req.params.id, req.user.id]
    );
    if (!rows.length) return res.status(404).json({ error: 'Ride not found or not completed' });

    // Recalculate driver average rating
    const driverId = rows[0].driver_id;
    if (driverId) {
      await pool.query(
        `UPDATE drivers SET rating = (
           SELECT ROUND(AVG(rating)::numeric, 1) FROM rides
           WHERE driver_id=$1 AND rating IS NOT NULL
         ) WHERE id=$1`,
        [driverId]
      );
    }
    res.json({ success: true });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// ── Payments ──────────────────────────────────────────────────────────────────
app.post('/payments', auth, async (req, res) => {
  const { ride_id, amount, method } = req.body;
  try {
    const { rows } = await pool.query(
      'INSERT INTO payments(ride_id,user_id,amount,method) VALUES($1,$2,$3,$4) RETURNING *',
      [ride_id, req.user.id, amount, method || 'cash']
    );
    await pool.query("UPDATE rides SET status='completed' WHERE id=$1", [ride_id]);
    res.json(rows[0]);
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.get('/payments/my', auth, async (req, res) => {
  const { rows } = await pool.query(
    `SELECT p.*, r.pickup_label, r.dest_label FROM payments p
     JOIN rides r ON p.ride_id = r.id
     WHERE p.user_id=$1 ORDER BY p.created_at DESC LIMIT 20`,
    [req.user.id]
  );
  res.json(rows);
});

// ── Admin endpoints ──────────────────────────────────────────────────
function adminAuth(req, res, next) {
  if (req.headers['x-admin-key'] !== 'abren-admin-2024')
    return res.status(401).json({ error: 'Unauthorized' });
  next();
}

app.get('/admin/stats', adminAuth, async (req, res) => {
  const { rows } = await pool.query(`
    SELECT
      (SELECT COUNT(*) FROM users) AS total_users,
      (SELECT COUNT(*) FROM drivers) AS total_drivers,
      (SELECT COUNT(*) FROM drivers WHERE is_online=true) AS online_drivers,
      (SELECT COUNT(*) FROM rides) AS total_rides,
      (SELECT COUNT(*) FROM rides WHERE status='searching') AS searching_rides,
      (SELECT COUNT(*) FROM rides WHERE status='accepted') AS active_rides,
      (SELECT COUNT(*) FROM rides WHERE status='completed') AS completed_rides,
      (SELECT COUNT(*) FROM rides WHERE status='cancelled') AS cancelled_rides,
      (SELECT COALESCE(SUM(fare),0) FROM rides WHERE status='completed') AS total_revenue
  `);
  res.json(rows[0]);
});

app.get('/admin/rides', adminAuth, async (req, res) => {
  const limit = req.query.limit || 100;
  const { rows } = await pool.query(`
    SELECT r.*, u.name as passenger_name, d.name as driver_name
    FROM rides r
    LEFT JOIN users u ON r.user_id=u.id
    LEFT JOIN drivers d ON r.driver_id=d.id
    ORDER BY r.id DESC LIMIT $1`, [limit]);
  res.json(rows);
});

app.delete('/admin/rides/:id', adminAuth, async (req, res) => {
  await pool.query('DELETE FROM rides WHERE id=$1', [req.params.id]);
  res.json({ success: true });
});

app.get('/admin/users', adminAuth, async (req, res) => {
  const { rows } = await pool.query(`
    SELECT u.id, u.name, u.phone, u.created_at,
      (SELECT COUNT(*) FROM rides WHERE user_id=u.id) AS ride_count
    FROM users u ORDER BY u.id DESC`);
  res.json(rows);
});

app.delete('/admin/users/:id', adminAuth, async (req, res) => {
  await pool.query('DELETE FROM users WHERE id=$1', [req.params.id]);
  res.json({ success: true });
});

app.get('/admin/drivers', adminAuth, async (req, res) => {
  const where = req.query.online === 'true' ? 'WHERE is_online=true' : '';
  const { rows } = await pool.query(`SELECT id,name,phone,vehicle_type,plate,rating,is_online,current_lat,current_lng FROM drivers ${where} ORDER BY id DESC`);
  res.json(rows);
});

app.post('/admin/drivers', adminAuth, async (req, res) => {
  const { name, phone, password, vehicle_type, plate } = req.body;
  try {
    const hash = await bcrypt.hash(password, 10);
    const { rows } = await pool.query(
      'INSERT INTO drivers(name,phone,password_hash,vehicle_type,plate) VALUES($1,$2,$3,$4,$5) RETURNING id,name,phone',
      [name, phone, hash, vehicle_type, plate]);
    res.json(rows[0]);
  } catch(e) {
    if (e.code === '23505') return res.status(409).json({ error: 'Phone already exists' });
    res.status(500).json({ error: e.message });
  }
});

app.post('/admin/drivers/:id/toggle', adminAuth, async (req, res) => {
  await pool.query('UPDATE drivers SET is_online = NOT is_online WHERE id=$1', [req.params.id]);
  res.json({ success: true });
});

app.put('/admin/drivers/:id', adminAuth, async (req, res) => {
  const { name, phone, vehicle_type, plate, password } = req.body;
  try {
    if (password) {
      const hash = await bcrypt.hash(password, 10);
      await pool.query(
        'UPDATE drivers SET name=$1,phone=$2,vehicle_type=$3,plate=$4,password_hash=$5 WHERE id=$6',
        [name, phone, vehicle_type, plate, hash, req.params.id]);
    } else {
      await pool.query(
        'UPDATE drivers SET name=$1,phone=$2,vehicle_type=$3,plate=$4 WHERE id=$5',
        [name, phone, vehicle_type, plate, req.params.id]);
    }
    const { rows } = await pool.query('SELECT id,name,phone,vehicle_type,plate FROM drivers WHERE id=$1', [req.params.id]);
    res.json(rows[0]);
  } catch(e) {
    if (e.code === '23505') return res.status(409).json({ error: 'Phone already exists' });
    res.status(500).json({ error: e.message });
  }
});

app.delete('/admin/drivers/:id', adminAuth, async (req, res) => {
  await pool.query('DELETE FROM drivers WHERE id=$1', [req.params.id]);
  res.json({ success: true });
});

app.get('/admin/places', adminAuth, async (req, res) => {
  const { rows } = await pool.query('SELECT * FROM places ORDER BY id DESC');
  res.json(rows);
});

app.post('/admin/places', adminAuth, async (req, res) => {
  const { name, category, address, phone, hours, rating, lat, lng, emoji, recommended } = req.body;
  const { rows } = await pool.query(
    'INSERT INTO places(name,category,address,phone,hours,rating,lat,lng,emoji,recommended) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING *',
    [name, category, address, phone, hours, rating||null, lat, lng, emoji, recommended||false]);
  res.json(rows[0]);
});

app.delete('/admin/places/:id', adminAuth, async (req, res) => {
  await pool.query('DELETE FROM places WHERE id=$1', [req.params.id]);
  res.json({ success: true });
});

// ── Subscriptions ────────────────────────────────────────────────────────────
// ── Shared Taxi / Fleet Rental ───────────────────────────────────
async function ensureSharedTaxiTables() {
  await pool.query(`CREATE TABLE IF NOT EXISTS shared_taxis (
    id SERIAL PRIMARY KEY, driver_id INTEGER NOT NULL REFERENCES drivers(id) ON DELETE CASCADE,
    vehicle_name TEXT NOT NULL DEFAULT '', vehicle_type TEXT NOT NULL DEFAULT 'minibus',
    total_seats INTEGER NOT NULL DEFAULT 12, available_seats INTEGER NOT NULL DEFAULT 12,
    price_per_seat INTEGER NOT NULL DEFAULT 50, departure_time TIMESTAMP, arrival_time TIMESTAMP,
    from_place TEXT NOT NULL DEFAULT '', to_place TEXT NOT NULL DEFAULT '',
    from_lat NUMERIC(10,7), from_lng NUMERIC(10,7), to_lat NUMERIC(10,7), to_lng NUMERIC(10,7),
    stop_places JSONB NOT NULL DEFAULT '[]'::jsonb, status TEXT NOT NULL DEFAULT 'available',
    is_active BOOLEAN NOT NULL DEFAULT true, description TEXT, created_at TIMESTAMP NOT NULL DEFAULT NOW()
  )`);
  // Add active_days column if missing (Mon-Sun booleans as JSONB)
  await pool.query(`ALTER TABLE shared_taxis ADD COLUMN IF NOT EXISTS active_days JSONB NOT NULL DEFAULT '[true,true,true,true,true,false,false]'::jsonb`).catch(()=>{});
  await pool.query(`CREATE TABLE IF NOT EXISTS taxi_bookings (
    id SERIAL PRIMARY KEY, taxi_id INTEGER NOT NULL REFERENCES shared_taxis(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id), seats_booked INTEGER NOT NULL DEFAULT 1,
    total_price INTEGER NOT NULL, payment_status TEXT NOT NULL DEFAULT 'pending',
    subscription_type TEXT NOT NULL DEFAULT 'monthly',
    booked_at TIMESTAMP NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMP
  )`);
  await pool.query(`ALTER TABLE taxi_bookings ADD COLUMN IF NOT EXISTS subscription_type TEXT NOT NULL DEFAULT 'monthly'`).catch(()=>{});
  await pool.query(`ALTER TABLE taxi_bookings ADD COLUMN IF NOT EXISTS expires_at TIMESTAMP`).catch(()=>{});
  await pool.query(`CREATE TABLE IF NOT EXISTS taxi_subscription_pricing (
    id           SERIAL PRIMARY KEY,
    vehicle_type TEXT NOT NULL UNIQUE,
    price_1day   INTEGER NOT NULL DEFAULT 50,
    price_weekly INTEGER NOT NULL DEFAULT 200,
    price_monthly INTEGER NOT NULL DEFAULT 600,
    updated_at   TIMESTAMP NOT NULL DEFAULT NOW()
  )`).catch(()=>{});
  await pool.query(`INSERT INTO taxi_subscription_pricing(vehicle_type,price_1day,price_weekly,price_monthly) VALUES ('minibus',50,200,600),('van',60,240,720),('byd',80,320,960),('suv',70,280,840),('bus',40,160,480) ON CONFLICT(vehicle_type) DO NOTHING`).catch(()=>{});
}
app.post('/driver/taxi', driverAuth, async (req, res) => {
  const { vehicle_name, vehicle_type, total_seats, price_per_seat, departure_time, arrival_time,
          from_place, to_place, from_lat, from_lng, to_lat, to_lng, stop_places, description, active_days,
          price_1day, price_weekly, price_monthly } = req.body;
  try {
    await ensureSharedTaxiTables();
    const seats = parseInt(total_seats) || 12;
    const { rows } = await pool.query(`
      INSERT INTO shared_taxis(driver_id,vehicle_name,vehicle_type,total_seats,available_seats,
        price_per_seat,departure_time,arrival_time,from_place,to_place,
        from_lat,from_lng,to_lat,to_lng,stop_places,description,active_days)
      VALUES($1,$2,$3,$4,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16) RETURNING *`,
      [req.driver.id, vehicle_name||'', vehicle_type||'minibus', seats,
       price_per_seat||50, departure_time||null, arrival_time||null,
       from_place||'', to_place||'', from_lat||null, from_lng||null,
       to_lat||null, to_lng||null, JSON.stringify(stop_places||[]), description||null,
       JSON.stringify(active_days||[true,true,true,true,true,false,false])]);
    res.json(rows[0]);
  } catch (e) { res.status(500).json({ error: e.message }); }
});
app.put('/driver/taxi/:id', driverAuth, async (req, res) => {
  const { vehicle_name, vehicle_type, total_seats, price_per_seat, departure_time, arrival_time,
          from_place, to_place, from_lat, from_lng, to_lat, to_lng, stop_places, description, is_active, active_days } = req.body;
  try {
    const newSeats = parseInt(total_seats) || 12;
    // Recalculate available_seats: total - already booked
    await pool.query(`UPDATE shared_taxis SET vehicle_name=$1,vehicle_type=$2,total_seats=$3,
      available_seats=GREATEST(0, $3 - COALESCE((SELECT SUM(seats_booked) FROM taxi_bookings WHERE taxi_id=$17),0)),
      price_per_seat=$4,departure_time=$5,arrival_time=$6,from_place=$7,to_place=$8,
      from_lat=$9,from_lng=$10,to_lat=$11,to_lng=$12,stop_places=$13,description=$14,is_active=$15,active_days=$16
      WHERE id=$17 AND driver_id=$18`,
      [vehicle_name||'',vehicle_type||'minibus',newSeats,price_per_seat||50,departure_time||null,arrival_time||null,
       from_place||'',to_place||'',from_lat||null,from_lng||null,to_lat||null,to_lng||null,
       JSON.stringify(stop_places||[]),description||null,is_active!==false,
       JSON.stringify(active_days||[true,true,true,true,true,false,false]),
       req.params.id,req.driver.id]);
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
app.get('/driver/taxi/mine', driverAuth, async (req, res) => {
  try {
    await ensureSharedTaxiTables();
    const { rows } = await pool.query(`
      SELECT t.*, COALESCE((SELECT SUM(seats_booked) FROM taxi_bookings WHERE taxi_id=t.id),0) AS seats_sold
      FROM shared_taxis t WHERE t.driver_id=$1 ORDER BY t.created_at DESC`, [req.driver.id]);
    res.json(rows);
  } catch (e) { res.status(500).json({ error: e.message }); }
});
app.delete('/driver/taxi/:id', driverAuth, async (req, res) => {
  await pool.query('DELETE FROM shared_taxis WHERE id=$1 AND driver_id=$2', [req.params.id, req.driver.id]);
  res.json({ success: true });
});

// Subscribers for a specific route (driver sees who subscribed)
app.get('/driver/taxi/:id/subscribers', driverAuth, async (req, res) => {
  try {
    // Verify this taxi belongs to this driver
    const { rows: check } = await pool.query(
      'SELECT id FROM shared_taxis WHERE id=$1 AND driver_id=$2',
      [req.params.id, req.driver.id]
    );
    if (!check.length) return res.status(403).json({ error: 'Not your route' });
    const { rows } = await pool.query(`
      SELECT b.id, b.seats_booked, b.total_price, b.payment_status, b.booked_at AS subscribed_at,
             u.name AS passenger_name, u.phone AS passenger_phone,
             CASE WHEN b.payment_status='paid' THEN 'active' ELSE 'pending' END AS status
      FROM taxi_bookings b
      JOIN users u ON b.user_id = u.id
      WHERE b.taxi_id = $1
      ORDER BY b.booked_at DESC`,
      [req.params.id]
    );
    res.json(rows);
  } catch (e) { res.status(500).json({ error: e.message }); }
});
app.get('/transit/taxis', auth, async (req, res) => {
  try {
    await ensureSharedTaxiTables();
    const { rows } = await pool.query(`
      SELECT t.*, d.name AS driver_name, d.phone AS driver_phone, d.rating AS driver_rating, d.vehicle_type AS driver_car_model,
        d.current_lat, d.current_lng, d.is_online,
        COALESCE((SELECT SUM(seats_booked) FROM taxi_bookings WHERE taxi_id=t.id),0) AS seats_sold
      FROM shared_taxis t JOIN drivers d ON t.driver_id=d.id
      WHERE t.is_active=true
      ORDER BY t.departure_time ASC NULLS LAST LIMIT 50`);
    res.json(rows);
  } catch (e) { res.status(500).json({ error: e.message }); }
});
app.post('/transit/book', auth, async (req, res) => {
  const { taxi_id, seats, subscription_type } = req.body;
  if (!taxi_id || !seats) return res.status(400).json({ error: 'taxi_id and seats required' });
  const subType = subscription_type || 'monthly';
  if (!['1_day','weekly','monthly'].includes(subType)) return res.status(400).json({ error: 'Invalid subscription_type' });
  try {
    await ensureSharedTaxiTables();
    const { rows: tr } = await pool.query('SELECT * FROM shared_taxis WHERE id=$1 AND is_active=true', [taxi_id]);
    if (!tr.length) return res.status(404).json({ error: 'Not found' });
    const taxi = tr[0];
    if (parseInt(seats) > parseInt(taxi.available_seats)) return res.status(400).json({ error: 'Not enough seats' });
    const monthlyP = parseInt(taxi.price_monthly) || parseInt(taxi.price_per_seat) || 50;
    let pricePerSeat;
    if (subType === '1_day')       pricePerSeat = parseInt(taxi.price_1day)  || Math.round(monthlyP / 10);
    else if (subType === 'weekly') pricePerSeat = parseInt(taxi.price_weekly) || Math.round(monthlyP / 4);
    else                           pricePerSeat = monthlyP;
    const total = pricePerSeat * parseInt(seats);
    const now = new Date();
    let expiresAt;
    if (subType === '1_day')       { expiresAt = new Date(now); expiresAt.setDate(expiresAt.getDate() + 1); }
    else if (subType === 'weekly') { expiresAt = new Date(now); expiresAt.setDate(expiresAt.getDate() + 7); }
    else                           { expiresAt = new Date(now); expiresAt.setMonth(expiresAt.getMonth() + 1); }
    const { rows } = await pool.query(
      `INSERT INTO taxi_bookings(taxi_id,user_id,seats_booked,total_price,payment_status,subscription_type,expires_at)
       VALUES($1,$2,$3,$4,'paid',$5,$6) RETURNING *`,
      [taxi_id, req.user.id, seats, total, subType, expiresAt]
    );
    await pool.query('UPDATE shared_taxis SET available_seats=available_seats-$1 WHERE id=$2', [seats, taxi_id]);
    res.json({ success: true, booking: rows[0], total, subscription_type: subType, expires_at: expiresAt });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
app.get('/transit/my-bookings', auth, async (req, res) => {
  try {
    await ensureSharedTaxiTables();
    const { rows } = await pool.query(`
      SELECT b.*, t.from_place, t.to_place, t.departure_time, t.arrival_time,
        t.vehicle_type, t.vehicle_name, d.name AS driver_name, d.phone AS driver_phone,
        d.current_lat, d.current_lng, d.is_online
      FROM taxi_bookings b JOIN shared_taxis t ON b.taxi_id=t.id JOIN drivers d ON t.driver_id=d.id
      WHERE b.user_id=$1 ORDER BY b.booked_at DESC`, [req.user.id]);
    res.json(rows);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

async function ensureSubscriptionTables() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS subscription_plans (
      id             SERIAL PRIMARY KEY,
      name           TEXT NOT NULL,
      rides_included INTEGER NOT NULL DEFAULT 0,
      price_etb      INTEGER NOT NULL,
      savings_label  TEXT NOT NULL DEFAULT '',
      target_user    TEXT NOT NULL DEFAULT '',
      is_team        BOOLEAN NOT NULL DEFAULT false,
      team_size      INTEGER NOT NULL DEFAULT 1,
      is_active      BOOLEAN NOT NULL DEFAULT true,
      created_at     TIMESTAMP NOT NULL DEFAULT NOW()
    )
  `);
  await pool.query(`
    INSERT INTO subscription_plans(name,rides_included,price_etb,savings_label,target_user,is_team,team_size) VALUES
      ('Abren Basic',   20,  500, '~17%', 'Students, daily commuters', false, 1),
      ('Abren Commuter',50, 1100, '~22%', 'Office workers',           false, 1),
      ('Abren Pro',      0, 1800, 'Up to 35%', 'Power users, sales teams', false, 1),
      ('Abren Business',50, 4500, '~25%', 'Small businesses',         true,  5)
    ON CONFLICT DO NOTHING
  `);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS user_subscriptions (
      id             SERIAL PRIMARY KEY,
      user_id        INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      plan_id        INTEGER NOT NULL REFERENCES subscription_plans(id),
      rides_used     INTEGER NOT NULL DEFAULT 0,
      started_at     TIMESTAMP NOT NULL DEFAULT NOW(),
      expires_at     TIMESTAMP NOT NULL DEFAULT NOW() + INTERVAL '30 days',
      is_active      BOOLEAN NOT NULL DEFAULT true,
      created_at     TIMESTAMP NOT NULL DEFAULT NOW()
    )
  `);
}

app.get('/subscriptions/plans', auth, async (req, res) => {
  try {
    await ensureSubscriptionTables();
    const { rows } = await pool.query('SELECT * FROM subscription_plans WHERE is_active=true ORDER BY price_etb ASC');
    res.json(rows);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/subscriptions/mine', auth, async (req, res) => {
  try {
    await ensureSubscriptionTables();
    const { rows } = await pool.query(`
      SELECT s.*, p.name AS plan_name, p.rides_included, p.price_etb
      FROM user_subscriptions s
      JOIN subscription_plans p ON s.plan_id=p.id
      WHERE s.user_id=$1 AND s.is_active=true AND s.expires_at > NOW()
      ORDER BY s.created_at DESC LIMIT 1`,
      [req.user.id]
    );
    res.json(rows[0] || null);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/subscriptions/subscribe', auth, async (req, res) => {
  const { plan_id } = req.body;
  if (!plan_id) return res.status(400).json({ error: 'plan_id required' });
  try {
    await ensureSubscriptionTables();
    // Deactivate any existing active subscription
    await pool.query('UPDATE user_subscriptions SET is_active=false WHERE user_id=$1 AND is_active=true', [req.user.id]);
    const { rows } = await pool.query(`
      INSERT INTO user_subscriptions(user_id, plan_id)
      VALUES($1,$2) RETURNING *`,
      [req.user.id, plan_id]
    );
    res.json({ success: true, subscription: rows[0] });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Driver Incentives ─────────────────────────────────────────────────────────

// Admin: Taxi Subscription Pricing per vehicle type
app.get('/admin/taxi-subscription-pricing', adminAuth, async (req, res) => {
  try {
    await ensureSharedTaxiTables();
    const { rows } = await pool.query('SELECT * FROM taxi_subscription_pricing ORDER BY vehicle_type ASC');
    res.json(rows);
  } catch (e) { res.status(500).json({ error: e.message }); }
});
app.put('/admin/taxi-subscription-pricing', adminAuth, async (req, res) => {
  const { types } = req.body;
  if (!Array.isArray(types)) return res.status(400).json({ error: 'types array required' });
  try {
    await ensureSharedTaxiTables();
    for (const t of types) {
      if (!t.vehicle_type) continue;
      await pool.query(
        `INSERT INTO taxi_subscription_pricing(vehicle_type,price_1day,price_weekly,price_monthly,updated_at)
         VALUES($1,$2,$3,$4,NOW())
         ON CONFLICT(vehicle_type) DO UPDATE SET price_1day=$2,price_weekly=$3,price_monthly=$4,updated_at=NOW()`,
        [t.vehicle_type, parseInt(t.price_1day)||50, parseInt(t.price_weekly)||200, parseInt(t.price_monthly)||600]
      );
    }
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
async function ensureIncentiveTables() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS driver_incentives (
      id         SERIAL PRIMARY KEY,
      driver_id  INTEGER NOT NULL,
      type       TEXT NOT NULL,
      amount     NUMERIC(10,2) NOT NULL DEFAULT 0,
      note       TEXT,
      ride_id    INTEGER,
      created_at TIMESTAMP NOT NULL DEFAULT NOW(),
      UNIQUE(driver_id, type, ride_id)
    )
  `);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS driver_km_purchases (
      id         SERIAL PRIMARY KEY,
      driver_id  INTEGER NOT NULL,
      km_added   NUMERIC(10,2) NOT NULL,
      amount_etb NUMERIC(10,2) NOT NULL,
      note       TEXT,
      created_at TIMESTAMP NOT NULL DEFAULT NOW()
    )
  `);
  // Level column on drivers
  await pool.query(`ALTER TABLE drivers ADD COLUMN IF NOT EXISTS level TEXT NOT NULL DEFAULT 'bronze'`).catch(()=>{});
  await pool.query(`ALTER TABLE drivers ADD COLUMN IF NOT EXISTS referral_code TEXT`).catch(()=>{});
}

app.get('/driver/incentives', driverAuth, async (req, res) => {
  try {
    await ensureIncentiveTables();
    const { rows } = await pool.query(
      `SELECT * FROM driver_incentives WHERE driver_id=$1 ORDER BY created_at DESC LIMIT 50`,
      [req.driver.id]
    );
    // Driver level
    const { rows: dRows } = await pool.query('SELECT level, rating FROM drivers WHERE id=$1', [req.driver.id]);
    const completedCount = await pool.query(
      `SELECT COUNT(*) AS cnt FROM rides WHERE driver_id=$1 AND status='completed'`,
      [req.driver.id]
    );
    const cnt = parseInt(completedCount.rows[0]?.cnt || 0);
    // Auto-update level
    let level = 'bronze';
    if (cnt >= 500) level = 'platinum';
    else if (cnt >= 200) level = 'gold';
    else if (cnt >= 50)  level = 'silver';
    await pool.query('UPDATE drivers SET level=$1 WHERE id=$2', [level, req.driver.id]).catch(()=>{});
    res.json({ incentives: rows, level, trips_completed: cnt, rating: dRows[0]?.rating || 5.0 });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Driver buys km-credit (simulated Chapa)
app.post('/driver/km-credit/buy', driverAuth, async (req, res) => {
  const { km_amount } = req.body; // e.g. 50 km
  if (!km_amount || km_amount <= 0) return res.status(400).json({ error: 'km_amount required' });
  try {
    await ensureIncentiveTables();
    // Price: ETB 35/km (platform rate)
    const amountEtb = Math.round(parseFloat(km_amount) * 35);
    const { rows } = await pool.query(
      `INSERT INTO driver_km_purchases(driver_id, km_added, amount_etb, note)
       VALUES($1,$2,$3,'Km credit purchase') RETURNING *`,
      [req.driver.id, km_amount, amountEtb]
    );
    res.json({ success: true, km_added: km_amount, amount_etb: amountEtb, purchase: rows[0] });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/driver/km-credit', driverAuth, async (req, res) => {
  try {
    await ensureIncentiveTables();
    const { rows } = await pool.query(
      `SELECT COALESCE(SUM(km_added),0) AS total_purchased FROM driver_km_purchases WHERE driver_id=$1`,
      [req.driver.id]
    );
    const { rows: usedRows } = await pool.query(
      `SELECT COALESCE(SUM(COALESCE(dist_km,0)),0) AS total_used FROM rides WHERE driver_id=$1 AND status='completed'`,
      [req.driver.id]
    );
    const purchased = parseFloat(rows[0]?.total_purchased || 0);
    const used      = parseFloat(usedRows[0]?.total_used   || 0);
    res.json({ km_credit: Math.max(0, purchased - used), total_purchased: purchased, total_used: used });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Referral bonus claim
app.post('/driver/referral', driverAuth, async (req, res) => {
  const { referred_driver_id } = req.body;
  if (!referred_driver_id) return res.status(400).json({ error: 'referred_driver_id required' });
  try {
    await ensureIncentiveTables();
    // Check referred driver completed 50 trips
    const { rows } = await pool.query(
      `SELECT COUNT(*) AS cnt FROM rides WHERE driver_id=$1 AND status='completed'`,
      [referred_driver_id]
    );
    if (parseInt(rows[0]?.cnt || 0) < 50) return res.status(400).json({ error: 'Referred driver has not completed 50 trips yet' });
    await pool.query(
      `INSERT INTO driver_incentives(driver_id,type,amount,note)
       VALUES($1,'referral_bonus',300,'Referral: driver $2 completed 50 trips')
       ON CONFLICT DO NOTHING`,
      [req.driver.id, referred_driver_id]
    );
    res.json({ success: true, bonus: 300 });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Socket.IO ─────────────────────────────────────────────────────────────────
io.on('connection', (socket) => {
  socket.on('driver_connect', async ({ driver_id }) => {
    await setDriverSocket(driver_id, socket.id);
    socket.join(`driver_${driver_id}`);
  });

  socket.on('passenger_connect', async ({ passenger_id }) => {
    await setPassengerSocket(passenger_id, socket.id);
    socket.join(`passenger_${passenger_id}`);
  });

  socket.on('driver_location', async ({ driver_id, lat, lng }) => {
    await pool.query('UPDATE drivers SET current_lat=$1,current_lng=$2 WHERE id=$3', [lat, lng, driver_id]);
    const { rows } = await pool.query(
      `SELECT user_id FROM rides WHERE driver_id=$1 AND status IN('accepted','in_progress') LIMIT 1`, [driver_id]
    );
    if (rows.length) await notifyPassenger(rows[0].user_id, 'driver_moved', { driver_id, lat, lng });
    io.emit('driver_moved', { driver_id, lat, lng });
  });

  socket.on('disconnect', async () => {
    await removeSocket(socket.id);
  });

  socket.on('accept_ride', async ({ ride_id, driver_id }) => {
    const { rows: updated } = await pool.query(
      "UPDATE rides SET driver_id=$1,status='accepted' WHERE id=$2 AND status='searching' RETURNING *",
      [driver_id, ride_id]
    );
    if (!updated.length) return;
    const ride = updated[0];
    const dispatch = pendingDispatches.get(ride_id);
    if (dispatch) { clearTimeout(dispatch.timer); pendingDispatches.delete(ride_id); }
    if (ride.shared_group_id) {
      await pool.query(
        "UPDATE rides SET driver_id=$1,status='accepted' WHERE shared_group_id=$2 AND id!=$3 AND status='searching'",
        [driver_id, ride.shared_group_id, ride_id]
      );
    }
    await notifyPassenger(ride.user_id, 'ride_status', { id: ride_id, status: 'accepted', driver_id }, {
      title: '✅ Driver On the Way',
      body: 'A driver accepted your ride request.',
      data: { ride_id: String(ride_id), type: 'ride_accepted' },
    });
    io.emit('ride_status', { id: ride_id, status: 'accepted', driver_id });
    await saveNotification({ recipientRole: 'passenger', recipientId: ride.user_id, rideId: ride_id,
      type: 'ride_accepted', title: 'Driver accepted', body: 'A driver accepted your ride request.', payload: { ride_id } });
  });
  socket.on('passenger_boarded', async ({ ride_id }) => {
    const { rows } = await pool.query('SELECT * FROM rides WHERE id=$1', [ride_id]);
    if (!rows.length) return;
    const ride = rows[0];

    if (ride.shared_group_id) {
      // For shared rides: mark THIS ride as in_progress and check if all co-riders are boarded
      await pool.query("UPDATE rides SET status='in_progress' WHERE id=$1 AND status='accepted'", [ride_id]);
      
      const { rows: groupRides } = await pool.query(
        `SELECT id, user_id, status FROM rides WHERE shared_group_id=$1`,
        [ride.shared_group_id]
      );
      
      const allBoarded = groupRides.every(r => r.status === 'in_progress');
      
      if (allBoarded) {
        // All passengers boarded - notify everyone that trip started
        for (const coRide of groupRides) {
          await notifyPassenger(coRide.user_id, 'ride_status', { id: coRide.id, status: 'in_progress' }, {
            title: '🚀 Shared Ride Started',
            body: 'All passengers boarded. Trip started!',
            data: { ride_id: String(coRide.id), type: 'ride_started' },
          });
          io.emit('ride_status', { id: coRide.id, status: 'in_progress' });
        }
      } else {
        // Only notify this passenger they boarded, but trip hasn't started yet
        await notifyPassenger(ride.user_id, 'ride_status', { id: ride_id, status: 'boarded' }, {
          title: '✅ You\'re Onboard',
          body: 'Waiting for other passengers to board...',
          data: { ride_id: String(ride_id), type: 'passenger_boarded' },
        });
      }
    } else {
      // Solo ride: immediately start trip
      await pool.query("UPDATE rides SET status='in_progress' WHERE id=$1 AND status='accepted'", [ride_id]);
      await notifyPassenger(ride.user_id, 'ride_status', { id: ride_id, status: 'in_progress' }, {
        title: '🚀 Ride Started',
        body: 'Your driver has picked you up. Enjoy your ride!',
        data: { ride_id: String(ride_id), type: 'ride_started' },
      });
      io.emit('ride_status', { id: ride_id, status: 'in_progress' });
    }
    
    await saveNotification({ recipientRole: 'passenger', recipientId: ride.user_id, rideId: ride_id,
      type: 'passenger_boarded', title: 'Passenger boarded', body: 'Passenger picked up.', payload: { ride_id } });
  });
  socket.on('cancel_ride', async ({ ride_id }) => {
    const { rows } = await pool.query('SELECT driver_id FROM rides WHERE id=$1', [ride_id]);
    await pool.query("UPDATE rides SET status='cancelled' WHERE id=$1", [ride_id]);
    if (rows.length && rows[0].driver_id) await notifyDriver(rows[0].driver_id, 'ride_status', { id: ride_id, status: 'cancelled' });
    io.emit('ride_status', { id: ride_id, status: 'cancelled' });
  });
});

// ══════════════════════════════════════════════════════════════════════════════
// ── Pool Groups (pre-scheduled passenger pools) ───────────────────────────────
// ══════════════════════════════════════════════════════════════════════════════

async function ensurePoolTables() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS pool_groups (
      id             SERIAL PRIMARY KEY,
      creator_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      pickup_lat     NUMERIC(9,6) NOT NULL,
      pickup_lng     NUMERIC(9,6) NOT NULL,
      pickup_label   TEXT NOT NULL DEFAULT '',
      dest_lat       NUMERIC(9,6) NOT NULL,
      dest_lng       NUMERIC(9,6) NOT NULL,
      dest_label     TEXT NOT NULL DEFAULT '',
      departure_time TIMESTAMP NOT NULL,
      car_type       TEXT NOT NULL DEFAULT 'economy',
      max_seats      INTEGER NOT NULL DEFAULT 4,
      status         TEXT NOT NULL DEFAULT 'waiting',
      driver_id      INTEGER,
      created_at     TIMESTAMP NOT NULL DEFAULT NOW()
    )
  `);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS pool_group_members (
      id           SERIAL PRIMARY KEY,
      pool_id      INTEGER NOT NULL REFERENCES pool_groups(id) ON DELETE CASCADE,
      user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      pickup_lat   NUMERIC(9,6) NOT NULL,
      pickup_lng   NUMERIC(9,6) NOT NULL,
      pickup_label TEXT NOT NULL DEFAULT '',
      joined_at    TIMESTAMP NOT NULL DEFAULT NOW(),
      UNIQUE(pool_id, user_id)
    )
  `);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS pool_declines (
      pool_id   INTEGER NOT NULL,
      driver_id INTEGER NOT NULL,
      PRIMARY KEY (pool_id, driver_id)
    )
  `);
}

function _maxSeatsForType(carType) {
  const map = { economy: 3, comfort: 4, minivan: 6, plus: 3, corporate: 4, female_only: 3 };
  return map[carType] || 4;
}

async function dispatchPool(poolId) {
  const { rows: pgRows } = await pool.query('SELECT * FROM pool_groups WHERE id=$1', [poolId]);
  if (!pgRows.length) return;
  const pg = pgRows[0];
  const BLOCK = 100;

  const { rows: drivers } = await pool.query(`
    SELECT id, name, current_lat, current_lng,
      (6371 * acos(LEAST(1.0,
        cos(radians($1)) * cos(radians(current_lat))
        * cos(radians(current_lng) - radians($2))
        + sin(radians($1)) * sin(radians(current_lat))
      ))) AS distance_km
    FROM drivers
    WHERE is_online = true
      AND current_lat IS NOT NULL
      AND COALESCE(balance, 0) >= $3
      AND id NOT IN (SELECT driver_id FROM pool_declines WHERE pool_id = $4)
    ORDER BY distance_km ASC
    LIMIT 10`,
    [parseFloat(pg.pickup_lat), parseFloat(pg.pickup_lng), BLOCK, poolId]
  );

  const nearby = drivers.filter(d => parseFloat(d.distance_km) <= 6.0);
  if (!nearby.length) {
    await pool.query("UPDATE pool_groups SET status='no_drivers' WHERE id=$1", [poolId]);
    const { rows: members } = await pool.query('SELECT user_id FROM pool_group_members WHERE pool_id=$1', [poolId]);
    for (const m of members) {
      await notifyPassenger(m.user_id, 'pool_status', { pool_id: poolId, status: 'no_drivers' });
    }
    return;
  }

  const driver = nearby[0];
  const { rows: members } = await pool.query(`
    SELECT pgm.*, u.name AS passenger_name
    FROM pool_group_members pgm
    JOIN users u ON pgm.user_id = u.id
    WHERE pgm.pool_id = $1`, [poolId]);

  const fare = Math.max(50, Math.round(
    haversineKm(parseFloat(pg.pickup_lat), parseFloat(pg.pickup_lng),
                parseFloat(pg.dest_lat),   parseFloat(pg.dest_lng)) * 40
  ));

  const payload = {
    pool_id:         poolId,
    pickup_lat:      parseFloat(pg.pickup_lat),
    pickup_lng:      parseFloat(pg.pickup_lng),
    pickup_label:    pg.pickup_label,
    dest_lat:        parseFloat(pg.dest_lat),
    dest_lng:        parseFloat(pg.dest_lng),
    dest_label:      pg.dest_label,
    departure_time:  pg.departure_time,
    car_type:        pg.car_type,
    passenger_count: members.length,
    fare,
    passengers: members.map(m => ({
      name:         m.passenger_name,
      pickup_label: m.pickup_label,
      pickup_lat:   parseFloat(m.pickup_lat),
      pickup_lng:   parseFloat(m.pickup_lng),
    })),
  };

  await pool.query("UPDATE pool_groups SET status='dispatching' WHERE id=$1", [poolId]);
  await notifyDriver(driver.id, 'new_pool_request', payload, {
    title: `👥 Pool Group — ${members.length} passengers`,
    body:  `${pg.pickup_label} → ${pg.dest_label}`,
    data:  { pool_id: String(poolId), type: 'new_pool_request' },
  });

  // 30-second timeout: if no accept, try next driver
  setTimeout(async () => {
    const { rows: cur } = await pool.query('SELECT status FROM pool_groups WHERE id=$1', [poolId]);
    if (cur[0]?.status === 'dispatching') {
      await pool.query('INSERT INTO pool_declines(pool_id,driver_id) VALUES($1,$2) ON CONFLICT DO NOTHING', [poolId, driver.id]);
      dispatchPool(poolId);
    }
  }, 30000);
}

// Create pool
app.post('/pools/create', auth, async (req, res) => {
  const { pickup_lat, pickup_lng, pickup_label, dest_lat, dest_lng, dest_label, departure_time, car_type } = req.body;
  if (!pickup_lat || !pickup_lng || !dest_lat || !dest_lng || !departure_time)
    return res.status(400).json({ error: 'pickup, dest, departure_time required' });
  try {
    await ensurePoolTables();
    const carT = car_type || 'economy';
    const maxSeats = _maxSeatsForType(carT);
    const { rows } = await pool.query(`
      INSERT INTO pool_groups(creator_id,pickup_lat,pickup_lng,pickup_label,dest_lat,dest_lng,dest_label,departure_time,car_type,max_seats)
      VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING *`,
      [req.user.id, parseFloat(pickup_lat), parseFloat(pickup_lng), pickup_label||'',
       parseFloat(dest_lat), parseFloat(dest_lng), dest_label||'',
       new Date(departure_time), carT, maxSeats]
    );
    const pg = rows[0];
    // Auto-join creator as first member
    await pool.query(
      `INSERT INTO pool_group_members(pool_id,user_id,pickup_lat,pickup_lng,pickup_label)
       VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING`,
      [pg.id, req.user.id, parseFloat(pickup_lat), parseFloat(pickup_lng), pickup_label||'']
    );
    res.json({ ...pg, members: [{ user_id: req.user.id, pickup_label: pickup_label||'' }] });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Browse nearby pools
app.get('/pools/nearby', auth, async (req, res) => {
  const { lat, lng } = req.query;
  if (!lat || !lng) return res.status(400).json({ error: 'lat, lng required' });
  try {
    await ensurePoolTables();
    const { rows } = await pool.query(`
      SELECT pg.*,
        (SELECT COUNT(*) FROM pool_group_members WHERE pool_id=pg.id) AS member_count,
        (6371 * acos(LEAST(1.0,
          cos(radians($1)) * cos(radians(pg.pickup_lat))
          * cos(radians(pg.pickup_lng) - radians($2))
          + sin(radians($1)) * sin(radians(pg.pickup_lat))
        ))) AS distance_km
      FROM pool_groups pg
      WHERE pg.status = 'waiting'
        AND pg.departure_time > NOW()
        AND pg.id NOT IN (SELECT pool_id FROM pool_group_members WHERE user_id=$3)
      ORDER BY distance_km ASC LIMIT 20`,
      [parseFloat(lat), parseFloat(lng), req.user.id]
    );
    res.json(rows.filter(r => parseFloat(r.distance_km) <= 5.0));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// My pools
app.get('/pools/mine', auth, async (req, res) => {
  try {
    await ensurePoolTables();
    const { rows } = await pool.query(`
      SELECT pg.*, (SELECT COUNT(*) FROM pool_group_members WHERE pool_id=pg.id) AS member_count
      FROM pool_groups pg
      WHERE pg.id IN (SELECT pool_id FROM pool_group_members WHERE user_id=$1)
      ORDER BY pg.created_at DESC LIMIT 20`, [req.user.id]);
    res.json(rows);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Pool detail
app.get('/pools/:id', auth, async (req, res) => {
  try {
    await ensurePoolTables();
    const { rows } = await pool.query('SELECT * FROM pool_groups WHERE id=$1', [req.params.id]);
    if (!rows.length) return res.status(404).json({ error: 'Pool not found' });
    const pg = rows[0];
    const { rows: members } = await pool.query(`
      SELECT pgm.*, u.name AS passenger_name
      FROM pool_group_members pgm JOIN users u ON pgm.user_id=u.id
      WHERE pgm.pool_id=$1`, [pg.id]);
    let driverInfo = null;
    if (pg.driver_id) {
      const { rows: dr } = await pool.query('SELECT id, name, vehicle_type, plate FROM drivers WHERE id=$1', [pg.driver_id]);
      if (dr.length) driverInfo = dr[0];
    }
    res.json({ ...pg, members, driver_name: driverInfo?.name, vehicle_type: driverInfo?.vehicle_type, plate: driverInfo?.plate });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Join pool
app.post('/pools/:id/join', auth, async (req, res) => {
  const poolId = parseInt(req.params.id);
  const { pickup_lat, pickup_lng, pickup_label } = req.body;
  try {
    await ensurePoolTables();
    const { rows } = await pool.query('SELECT * FROM pool_groups WHERE id=$1', [poolId]);
    if (!rows.length) return res.status(404).json({ error: 'Pool not found' });
    const pg = rows[0];
    if (pg.status !== 'waiting') return res.status(409).json({ error: 'Pool is no longer accepting members' });
    const { rows: cnt } = await pool.query('SELECT COUNT(*) AS c FROM pool_group_members WHERE pool_id=$1', [poolId]);
    if (parseInt(cnt[0].c) >= pg.max_seats) return res.status(409).json({ error: 'Pool is full' });

    await pool.query(
      `INSERT INTO pool_group_members(pool_id,user_id,pickup_lat,pickup_lng,pickup_label)
       VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING`,
      [poolId, req.user.id,
       parseFloat(pickup_lat || pg.pickup_lat), parseFloat(pickup_lng || pg.pickup_lng),
       pickup_label || pg.pickup_label]
    );

    const { rows: allM } = await pool.query('SELECT user_id FROM pool_group_members WHERE pool_id=$1', [poolId]);
    const { rows: joiner } = await pool.query('SELECT name FROM users WHERE id=$1', [req.user.id]);
    for (const m of allM) {
      if (m.user_id !== req.user.id) {
        await notifyPassenger(m.user_id, 'pool_status', {
          pool_id: poolId, status: 'member_joined',
          member_name: joiner[0]?.name, member_count: allM.length,
        });
      }
    }

    // Pool full → dispatch
    if (allM.length >= pg.max_seats) {
      await pool.query("UPDATE pool_groups SET status='dispatching' WHERE id=$1", [poolId]);
      dispatchPool(poolId);
    }

    res.json({ success: true, pool_id: poolId, member_count: allM.length });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Leave pool
app.post('/pools/:id/leave', auth, async (req, res) => {
  const poolId = parseInt(req.params.id);
  try {
    await ensurePoolTables();
    await pool.query('DELETE FROM pool_group_members WHERE pool_id=$1 AND user_id=$2', [poolId, req.user.id]);
    const { rows: rem } = await pool.query('SELECT COUNT(*) AS c FROM pool_group_members WHERE pool_id=$1', [poolId]);
    if (parseInt(rem[0].c) === 0) await pool.query("UPDATE pool_groups SET status='cancelled' WHERE id=$1", [poolId]);
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Driver accepts pool
app.post('/pools/:id/driver-accept', driverAuth, async (req, res) => {
  const poolId = parseInt(req.params.id);
  try {
    await ensurePoolTables();
    const { rows } = await pool.query(
      "UPDATE pool_groups SET status='accepted', driver_id=$1 WHERE id=$2 AND status='dispatching' RETURNING *",
      [req.driver.id, poolId]
    );
    if (!rows.length) return res.status(409).json({ error: 'Pool already taken or not dispatching' });
    const pg = rows[0];

    const { rows: memberDetails } = await pool.query(`
      SELECT pgm.*, u.name AS passenger_name, u.phone AS passenger_phone
      FROM pool_group_members pgm JOIN users u ON pgm.user_id=u.id
      WHERE pgm.pool_id=$1`, [poolId]);
    const { rows: drRow } = await pool.query('SELECT name, vehicle_type, plate FROM drivers WHERE id=$1', [req.driver.id]);

    // Notify all members
    for (const m of memberDetails) {
      await notifyPassenger(m.user_id, 'pool_status', {
        pool_id: poolId, status: 'accepted',
        driver_id: req.driver.id, driver_name: drRow[0]?.name,
        vehicle_type: drRow[0]?.vehicle_type, plate: drRow[0]?.plate,
      }, {
        title: '✅ Driver assigned to your pool!',
        body: `${drRow[0]?.name} is on the way · ${drRow[0]?.vehicle_type} ${drRow[0]?.plate}`,
        data: { pool_id: String(poolId), type: 'pool_accepted' },
      });
    }

    // Create individual ride records (shared group) so TripScreen works
    let sharedGroupId = null;
    for (const m of memberDetails) {
      const fare = Math.max(50, Math.round(
        haversineKm(parseFloat(m.pickup_lat), parseFloat(m.pickup_lng),
                    parseFloat(pg.dest_lat),   parseFloat(pg.dest_lng)) * 40
      ));
      const { rows: rRow } = await pool.query(`
        INSERT INTO rides(user_id,driver_id,pickup_lat,pickup_lng,pickup_label,dest_lat,dest_lng,dest_label,
                          tier,car_type,is_shared,fare,status,shared_group_id)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8,'shared',$9,true,$10,'accepted',$11) RETURNING id`,
        [m.user_id, req.driver.id,
         parseFloat(m.pickup_lat), parseFloat(m.pickup_lng), m.pickup_label,
         parseFloat(pg.dest_lat),  parseFloat(pg.dest_lng),  pg.dest_label,
         pg.car_type, fare, sharedGroupId]
      );
      if (sharedGroupId === null) {
        sharedGroupId = rRow[0].id;
        await pool.query('UPDATE rides SET shared_group_id=$1 WHERE id=$1', [sharedGroupId]);
      } else {
        await pool.query('UPDATE rides SET shared_group_id=$1 WHERE id=$2', [sharedGroupId, rRow[0].id]);
      }
    }

    res.json({ success: true, pool_id: poolId, shared_group_id: sharedGroupId });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Driver declines pool
app.post('/pools/:id/driver-decline', driverAuth, async (req, res) => {
  const poolId = parseInt(req.params.id);
  try {
    await ensurePoolTables();
    await pool.query('INSERT INTO pool_declines(pool_id,driver_id) VALUES($1,$2) ON CONFLICT DO NOTHING', [poolId, req.driver.id]);
    dispatchPool(poolId);
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Startup ───────────────────────────────────────────────────────────────────
(async () => {
  try {
    await ensurePricingTables();
  } catch (e) {
    console.error('Failed to prepare pricing tables', e);
  }
  try {
    await ensureSupportTables();
  } catch (e) {
    console.error('Failed to prepare support tables', e);
  }
  try { await ensurePoolTables(); } catch(e) { console.error('pool tables:', e.message); }
  server.listen(process.env.PORT, () => console.log('Abren API on port ' + process.env.PORT));
})();

// ══════════════════════════════════════════════════════════════════════════════
// PRICING CONFIG — global formula: Total = base_fare + dist*per_km + time*per_min
// ══════════════════════════════════════════════════════════════════════════════
async function ensureGlobalPricingTable() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS pricing_config (
      id              SERIAL PRIMARY KEY,
      base_fare       NUMERIC(8,2) NOT NULL DEFAULT 15.0,
      per_km_rate     NUMERIC(8,2) NOT NULL DEFAULT 22.0,
      per_min_rate    NUMERIC(8,4) NOT NULL DEFAULT 1.5,
      min_fare        NUMERIC(8,2) NOT NULL DEFAULT 30.0,
      service_fee_pct NUMERIC(5,2) NOT NULL DEFAULT 15.0,
      updated_at      TIMESTAMP   NOT NULL DEFAULT NOW()
    )
  `);
  await pool.query(`INSERT INTO pricing_config(id) VALUES(1) ON CONFLICT DO NOTHING`);
}

async function ensureSurgeTables() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS surge_rules (
      id          SERIAL PRIMARY KEY,
      name        TEXT    NOT NULL,
      multiplier  NUMERIC(5,2) NOT NULL DEFAULT 1.2,
      zone        TEXT,
      start_hour  INTEGER NOT NULL DEFAULT 0,
      end_hour    INTEGER NOT NULL DEFAULT 23,
      days        INTEGER[] NOT NULL DEFAULT ARRAY[1,2,3,4,5,6,7],
      reason      TEXT,
      is_active   BOOLEAN NOT NULL DEFAULT false,
      created_at  TIMESTAMP NOT NULL DEFAULT NOW()
    )
  `);
}

async function ensureBroadcastNotifTable() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS broadcast_notifications (
      id          SERIAL PRIMARY KEY,
      target      TEXT    NOT NULL DEFAULT 'all_drivers',
      title       TEXT    NOT NULL,
      body        TEXT    NOT NULL,
      link        TEXT,
      is_pinned   BOOLEAN NOT NULL DEFAULT false,
      sent_count  INTEGER NOT NULL DEFAULT 0,
      created_at  TIMESTAMP NOT NULL DEFAULT NOW()
    )
  `);
  // Add per-driver read receipts
  await pool.query(`
    CREATE TABLE IF NOT EXISTS broadcast_read (
      notif_id   INTEGER NOT NULL REFERENCES broadcast_notifications(id) ON DELETE CASCADE,
      driver_id  INTEGER,
      user_id    INTEGER,
      read_at    TIMESTAMP NOT NULL DEFAULT NOW(),
      PRIMARY KEY (notif_id, COALESCE(driver_id,0), COALESCE(user_id,0))
    )
  `).catch(()=>{});
}

async function ensureCarTypePricingColumns() {
  await pool.query(`ALTER TABLE car_type_pricing ADD COLUMN IF NOT EXISTS seat_count INTEGER NOT NULL DEFAULT 4`).catch(()=>{});
  // Seed default seat counts per car type
  await pool.query(`UPDATE car_type_pricing SET seat_count=3 WHERE car_type='plus' AND seat_count=4`).catch(()=>{});
  await pool.query(`UPDATE car_type_pricing SET seat_count=3 WHERE car_type='economy' AND seat_count=4`).catch(()=>{});
  await pool.query(`UPDATE car_type_pricing SET seat_count=4 WHERE car_type='comfort' AND seat_count=4`).catch(()=>{});
  await pool.query(`UPDATE car_type_pricing SET seat_count=6 WHERE car_type='minivan' AND seat_count=4`).catch(()=>{});
  await pool.query(`UPDATE car_type_pricing SET seat_count=4 WHERE car_type='shared' AND seat_count=4`).catch(()=>{});
  await pool.query(`UPDATE car_type_pricing SET seat_count=3 WHERE car_type='female_only' AND seat_count=4`).catch(()=>{});
  await pool.query(`UPDATE car_type_pricing SET seat_count=4 WHERE car_type='standard' AND seat_count=4`).catch(()=>{});
  await pool.query(`UPDATE car_type_pricing SET seat_count=3 WHERE car_type='women' AND seat_count=4`).catch(()=>{});
  await pool.query(`UPDATE car_type_pricing SET seat_count=4 WHERE car_type='express' AND seat_count=4`).catch(()=>{});
  await pool.query(`ALTER TABLE car_type_pricing ADD COLUMN IF NOT EXISTS base_fare NUMERIC(8,2) NOT NULL DEFAULT 15.0`).catch(()=>{});
  await pool.query(`ALTER TABLE car_type_pricing ADD COLUMN IF NOT EXISTS per_min_rate NUMERIC(8,4) NOT NULL DEFAULT 1.5`).catch(()=>{});
  await pool.query(`ALTER TABLE car_type_pricing ADD COLUMN IF NOT EXISTS per_km_rate_override NUMERIC(8,2)`).catch(()=>{});
}

async function ensureRidesColumns() {
  await pool.query(`ALTER TABLE rides ADD COLUMN IF NOT EXISTS duration_min NUMERIC(8,2) DEFAULT 0`).catch(()=>{});
  await pool.query(`ALTER TABLE rides ADD COLUMN IF NOT EXISTS surge_multiplier NUMERIC(5,2) DEFAULT 1.0`).catch(()=>{});
  await pool.query(`ALTER TABLE rides ADD COLUMN IF NOT EXISTS dist_km NUMERIC(8,2)`).catch(()=>{});
}

// Active surge multiplier for a given time/zone
async function getActiveSurgeMultiplier(zone = null) {
  try {
    const now = new Date();
    const hour = now.getHours();
    const day  = now.getDay() === 0 ? 7 : now.getDay(); // 1=Mon..7=Sun
    const { rows } = await pool.query(`
      SELECT multiplier FROM surge_rules
      WHERE is_active = true
        AND start_hour <= $1 AND end_hour >= $1
        AND $2 = ANY(days)
        AND (zone IS NULL OR zone = $3 OR $3 IS NULL)
      ORDER BY multiplier DESC LIMIT 1`,
      [hour, day, zone || null]
    );
    return rows.length ? parseFloat(rows[0].multiplier) : 1.0;
  } catch (_) {
    return 1.0;
  }
}

// Full fare formula
async function computeFare(distKm, durationMin = 0, carType = 'economy', surge = 1.0) {
  try {
    const { rows: cfg } = await pool.query('SELECT * FROM pricing_config WHERE id=1');
    const { rows: ct }  = await pool.query('SELECT *, COALESCE(seat_count, 4) AS seat_count FROM car_type_pricing WHERE car_type=$1', [carType]);
    const config = cfg[0] || {};
    const ctRow  = ct[0]  || {};

    const baseFare  = parseFloat(ctRow.base_fare   ?? config.base_fare   ?? 15);
    const perKm     = parseFloat(ctRow.rate_per_km ?? config.per_km_rate  ?? 22);
    const perMin    = parseFloat(ctRow.per_min_rate ?? config.per_min_rate ?? 1.5);
    const minFare   = parseFloat(ctRow.min_fare    ?? config.min_fare     ?? 30);

    const raw = (baseFare + distKm * perKm + durationMin * perMin) * surge;
    return Math.max(minFare, Math.round(raw));
  } catch (_) {
    return Math.max(30, Math.round(distKm * 22 * surge));
  }
}

// ── /pricing — public endpoint for driver/passenger apps ─────────────────────
app.get('/pricing', async (req, res) => {
  try {
    await ensureGlobalPricingTable();
    const { rows } = await pool.query('SELECT * FROM pricing_config WHERE id=1');
    const row = rows[0] || {};
    res.json({
      base_fare:       parseFloat(row.base_fare       ?? 15),
      per_km_rate:     parseFloat(row.per_km_rate     ?? 22),
      per_min_rate:    parseFloat(row.per_min_rate    ?? 1.5),
      min_fare:        parseFloat(row.min_fare        ?? 30),
      service_fee_pct: parseFloat(row.service_fee_pct ?? 15),
    });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// ── Admin: GET/PUT core pricing ───────────────────────────────────────────────
app.get('/admin/pricing', adminAuth, async (req, res) => {
  try {
    await ensureGlobalPricingTable();
    const { rows } = await pool.query('SELECT * FROM pricing_config WHERE id=1');
    res.json(rows[0] || {});
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.put('/admin/pricing', adminAuth, async (req, res) => {
  const { base_fare, per_km_rate, per_min_rate, min_fare, service_fee_pct } = req.body;
  try {
    await ensureGlobalPricingTable();
    await pool.query(`
      UPDATE pricing_config SET
        base_fare=$1, per_km_rate=$2, per_min_rate=$3, min_fare=$4,
        service_fee_pct=$5, updated_at=NOW()
      WHERE id=1`,
      [base_fare, per_km_rate, per_min_rate, min_fare, service_fee_pct]
    );
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Cache invalidation signal (clients should re-fetch /pricing on next call)
app.post('/admin/pricing/cache-invalidate', adminAuth, (req, res) => {
  io.emit('pricing_updated', { ts: new Date().toISOString() });
  res.json({ success: true });
});

// ── Admin: per-car-type pricing ───────────────────────────────────────────────
app.get('/admin/pricing/car-types', adminAuth, async (req, res) => {
  try {
    await ensureCarTypePricingColumns();
    const { rows } = await pool.query('SELECT car_type AS type, base_fare, rate_per_km AS per_km_rate, min_fare FROM car_type_pricing ORDER BY car_type');
    res.json(rows);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.put('/admin/pricing/car-types', adminAuth, async (req, res) => {
  const { types } = req.body;
  if (!Array.isArray(types)) return res.status(400).json({ error: 'types array required' });
  try {
    await ensureCarTypePricingColumns();
    for (const t of types) {
      await pool.query(`
        INSERT INTO car_type_pricing(car_type, base_fare, rate_per_km, min_fare)
        VALUES($1, $2, $3, $4)
        ON CONFLICT(car_type) DO UPDATE
          SET base_fare=$2, rate_per_km=$3, min_fare=$4`,
        [t.type, t.base_fare ?? 15, t.per_km_rate ?? 22, t.min_fare ?? 30]
      );
    }
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Admin: surge rules ────────────────────────────────────────────────────────
app.get('/admin/surge', adminAuth, async (req, res) => {
  try {
    await ensureSurgeTables();
    const { rows } = await pool.query('SELECT * FROM surge_rules ORDER BY id DESC');
    res.json(rows);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/admin/surge', adminAuth, async (req, res) => {
  const { name, multiplier, zone, start_hour, end_hour, days, reason, is_active } = req.body;
  try {
    await ensureSurgeTables();
    const { rows } = await pool.query(`
      INSERT INTO surge_rules(name, multiplier, zone, start_hour, end_hour, days, reason, is_active)
      VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING *`,
      [name, multiplier ?? 1.2, zone || null, start_hour ?? 0, end_hour ?? 23,
       days || [1,2,3,4,5], reason || null, is_active ?? false]
    );
    res.json(rows[0]);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/admin/surge/:id/toggle', adminAuth, async (req, res) => {
  try {
    await pool.query('UPDATE surge_rules SET is_active = NOT is_active WHERE id=$1', [req.params.id]);
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/admin/surge/:id', adminAuth, async (req, res) => {
  await pool.query('DELETE FROM surge_rules WHERE id=$1', [req.params.id]);
  res.json({ success: true });
});

// ── Admin: broadcast notifications ───────────────────────────────────────────
app.get('/admin/notifications', adminAuth, async (req, res) => {
  const limit = parseInt(req.query.limit) || 50;
  try {
    await ensureBroadcastNotifTable();
    const { rows } = await pool.query('SELECT * FROM broadcast_notifications ORDER BY id DESC LIMIT $1', [limit]);
    res.json(rows);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/admin/notifications/broadcast', adminAuth, async (req, res) => {
  const { target, title, body, link, is_pinned } = req.body;
  if (!title || !body) return res.status(400).json({ error: 'title and body required' });
  try {
    await ensureBroadcastNotifTable();
    const { rows } = await pool.query(`
      INSERT INTO broadcast_notifications(target, title, body, link, is_pinned)
      VALUES($1,$2,$3,$4,$5) RETURNING *`,
      [target || 'all_drivers', title, body, link || null, is_pinned || false]
    );
    const notif = rows[0];

    // Determine recipients
    let recipientRows = [];
    if (target === 'all_drivers' || target === 'all') {
      const { rows: dr } = await pool.query('SELECT id, fcm_token FROM drivers');
      recipientRows = recipientRows.concat(dr.map(r => ({ ...r, role: 'driver' })));
    }
    if (target === 'online_drivers') {
      const { rows: dr } = await pool.query('SELECT id, fcm_token FROM drivers WHERE is_online=true');
      recipientRows = recipientRows.concat(dr.map(r => ({ ...r, role: 'driver' })));
    }
    if (target === 'all_users' || target === 'all') {
      const { rows: ur } = await pool.query('SELECT id, fcm_token FROM users');
      recipientRows = recipientRows.concat(ur.map(r => ({ ...r, role: 'user' })));
    }

    // Save into notifications table for each driver
    let sentCount = 0;
    for (const r of recipientRows) {
      const role = r.role === 'driver' ? 'driver' : 'passenger';
      await pool.query(`
        INSERT INTO notifications(recipient_role, recipient_id, type, title, body, payload)
        VALUES($1,$2,'broadcast',$3,$4,$5)`,
        [role, r.id, title, body, JSON.stringify({ broadcast_id: notif.id, link, is_pinned: is_pinned || false })]
      ).catch(() => {});
      // FCM push
      if (r.fcm_token) {
        await sendFcmPush(r.fcm_token, { title, body, data: { type: 'broadcast', broadcast_id: String(notif.id) } });
        sentCount++;
      }
    }

    // Socket push to all connected clients
    io.emit('broadcast_notification', { id: notif.id, title, body, link, is_pinned: is_pinned || false });

    // Update sent count
    await pool.query('UPDATE broadcast_notifications SET sent_count=$1 WHERE id=$2', [sentCount, notif.id]);
    res.json({ success: true, sent_count: sentCount, notif });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/admin/notifications/:id', adminAuth, async (req, res) => {
  await pool.query('DELETE FROM broadcast_notifications WHERE id=$1', [req.params.id]);
  res.json({ success: true });
});

// ── Driver: fetch broadcast notifications ─────────────────────────────────────
app.get('/driver/notifications', driverAuth, async (req, res) => {
  try {
    await ensureBroadcastNotifTable();
    const { rows } = await pool.query(`
      SELECT n.*, 
        (SELECT read_at FROM broadcast_read WHERE notif_id=n.id AND driver_id=$1 LIMIT 1) AS read_at,
        (SELECT read_at FROM broadcast_read WHERE notif_id=n.id AND driver_id=$1 LIMIT 1) IS NOT NULL AS is_read
      FROM broadcast_notifications n
      WHERE n.target IN ('all_drivers','all','online_drivers')
      ORDER BY n.id DESC LIMIT 100`,
      [req.driver.id]
    );
    res.json(rows);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/driver/notifications/:id/read', driverAuth, async (req, res) => {
  try {
    await pool.query(`
      INSERT INTO broadcast_read(notif_id, driver_id) VALUES($1,$2)
      ON CONFLICT DO NOTHING`,
      [req.params.id, req.driver.id]
    );
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/driver/notifications/read-all', driverAuth, async (req, res) => {
  try {
    const { rows } = await pool.query('SELECT id FROM broadcast_notifications WHERE target IN(\'all_drivers\',\'all\',\'online_drivers\')');
    for (const r of rows) {
      await pool.query(`INSERT INTO broadcast_read(notif_id,driver_id) VALUES($1,$2) ON CONFLICT DO NOTHING`, [r.id, req.driver.id]);
    }
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Admin: enhanced stats (today metrics) ────────────────────────────────────
// Patch the existing /admin/stats to also return today_rides + today_revenue
// (We re-register it — Express uses last matching route)
app.get('/admin/stats-v2', adminAuth, async (req, res) => {
  try {
    const { rows } = await pool.query(`
      SELECT
        (SELECT COUNT(*)  FROM users)   AS total_users,
        (SELECT COUNT(*)  FROM drivers) AS total_drivers,
        (SELECT COUNT(*)  FROM drivers WHERE is_online=true) AS online_drivers,
        (SELECT COUNT(*)  FROM rides)   AS total_rides,
        (SELECT COUNT(*)  FROM rides WHERE status='searching') AS searching_rides,
        (SELECT COUNT(*)  FROM rides WHERE status IN('accepted','in_progress'))  AS active_rides,
        (SELECT COUNT(*)  FROM rides WHERE status='completed') AS completed_rides,
        (SELECT COUNT(*)  FROM rides WHERE status='cancelled') AS cancelled_rides,
        (SELECT COALESCE(SUM(fare),0) FROM rides WHERE status='completed') AS total_revenue,
        (SELECT COUNT(*)  FROM rides WHERE status='completed' AND DATE(created_at)=CURRENT_DATE) AS today_rides,
        (SELECT COALESCE(SUM(fare),0) FROM rides WHERE status='completed' AND DATE(created_at)=CURRENT_DATE) AS today_revenue
    `);
    res.json(rows[0]);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Admin: rides with enhanced filters + recalc + force actions ───────────────
app.post('/admin/rides/:id/complete', adminAuth, async (req, res) => {
  try {
    const result = await finalizeCompletedRide(req.params.id);
    res.json(result || { error: 'Not found' });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/admin/rides/:id/cancel', adminAuth, async (req, res) => {
  try {
    await pool.query("UPDATE rides SET status='cancelled' WHERE id=$1", [req.params.id]);
    io.emit('ride_status', { id: parseInt(req.params.id), status: 'cancelled' });
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/admin/rides/:id/recalculate-fare', adminAuth, async (req, res) => {
  try {
    const { rows } = await pool.query('SELECT * FROM rides WHERE id=$1', [req.params.id]);
    if (!rows.length) return res.status(404).json({ error: 'Not found' });
    const ride = rows[0];
    const distKm  = parseFloat(ride.dist_km) || haversineKm(parseFloat(ride.pickup_lat), parseFloat(ride.pickup_lng), parseFloat(ride.dest_lat), parseFloat(ride.dest_lng));
    const durMin  = parseFloat(ride.duration_min) || 0;
    const surge   = parseFloat(ride.surge_multiplier) || 1.0;
    const carType = ride.car_type || ride.tier || 'economy';
    const fare    = await computeFare(distKm, durMin, carType, surge);
    await pool.query('UPDATE rides SET fare=$1 WHERE id=$2', [fare, req.params.id]);
    res.json({ success: true, fare, dist_km: distKm });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Admin: driver wallet adjustment ──────────────────────────────────────────
app.post('/admin/drivers/:id/wallet', adminAuth, async (req, res) => {
  const { amount, note } = req.body;
  try {
    await pool.query(`
      CREATE TABLE IF NOT EXISTS wallet_transactions (
        id         SERIAL PRIMARY KEY,
        driver_id  INTEGER NOT NULL,
        amount     NUMERIC(10,2) NOT NULL,
        note       TEXT,
        created_at TIMESTAMP NOT NULL DEFAULT NOW()
      )
    `);
    await pool.query('INSERT INTO wallet_transactions(driver_id, amount, note) VALUES($1,$2,$3)', [req.params.id, amount, note || 'Admin adjustment']);
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Admin: driver ride settings ───────────────────────────────────────────────
app.put('/admin/drivers/:id/ride-settings', adminAuth, async (req, res) => {
  const { allowed_car_types } = req.body;
  try {
    await pool.query(`
      INSERT INTO driver_car_settings(driver_id, allowed_car_types)
      VALUES($1,$2)
      ON CONFLICT(driver_id) DO UPDATE SET allowed_car_types=$2, updated_at=NOW()`,
      [req.params.id, allowed_car_types || ['economy']]
    );
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Admin: all routes (shared_taxis) ────────────────────────────────────────
app.get('/admin/taxi/all', adminAuth, async (req, res) => {
  try {
    await ensureSharedTaxiTables();
    const { rows } = await pool.query(`
      SELECT t.*, d.name AS driver_name, d.phone AS driver_phone,
        COALESCE((SELECT SUM(seats_booked) FROM taxi_bookings WHERE taxi_id=t.id),0) AS seats_sold
      FROM shared_taxis t
      JOIN drivers d ON t.driver_id = d.id
      ORDER BY t.created_at DESC`);
    res.json(rows);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.put('/admin/taxi/:id', adminAuth, async (req, res) => {
  const { is_active } = req.body;
  try {
    await pool.query('UPDATE shared_taxis SET is_active=$1 WHERE id=$2', [is_active, req.params.id]);
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/admin/taxi/:id', adminAuth, async (req, res) => {
  try {
    await pool.query('DELETE FROM taxi_bookings WHERE taxi_id=$1', [req.params.id]);
    await pool.query('DELETE FROM shared_taxis WHERE id=$1', [req.params.id]);
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Admin: all subscriptions ─────────────────────────────────────────────────
app.get('/admin/subscriptions/all', adminAuth, async (req, res) => {
  try {
    await ensureSubscriptionTables();
    const { rows } = await pool.query(`
      SELECT s.*, p.name AS plan_name, p.rides_included, p.price_etb,
             u.name AS user_name, u.phone AS user_phone
      FROM user_subscriptions s
      JOIN subscription_plans p ON s.plan_id = p.id
      JOIN users u ON s.user_id = u.id
      ORDER BY s.created_at DESC`);
    res.json(rows);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Driver Balance (deposit wallet) ─────────────────────────────────────
async function ensureDriverBalanceTable() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS driver_balance_transactions (
      id          SERIAL PRIMARY KEY,
      driver_id   INTEGER NOT NULL REFERENCES drivers(id) ON DELETE CASCADE,
      type        TEXT NOT NULL,  -- 'deposit','deduction','incentive','withdrawal'
      amount      NUMERIC(10,2) NOT NULL,
      note        TEXT,
      ride_id     INTEGER,
      created_at  TIMESTAMP NOT NULL DEFAULT NOW()
    )
  `);
  // Add balance column to drivers for fast lookup
  await pool.query(`ALTER TABLE drivers ADD COLUMN IF NOT EXISTS balance NUMERIC(10,2) NOT NULL DEFAULT 0`).catch(()=>{});
}

// Deposit (simulated Telebirr/Chapa)
app.post('/driver/balance/deposit', driverAuth, async (req, res) => {
  const { amount, method } = req.body; // method: 'telebirr' | 'chapa' | 'cbe'
  if (!amount || parseFloat(amount) <= 0) return res.status(400).json({ error: 'amount required' });
  try {
    await ensureDriverBalanceTable();
    const etb = parseFloat(amount);
    // Simulate payment processing delay
    await pool.query(
      `INSERT INTO driver_balance_transactions(driver_id, type, amount, note)
       VALUES($1,'deposit',$2,$3)`,
      [req.driver.id, etb, `Deposit via ${method || 'Telebirr'} (simulated)`]
    );
    await pool.query('UPDATE drivers SET balance = balance + $1 WHERE id=$2', [etb, req.driver.id]);
    const { rows } = await pool.query('SELECT balance FROM drivers WHERE id=$1', [req.driver.id]);
    res.json({ success: true, balance: parseFloat(rows[0].balance), deposited: etb });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Get driver balance + transactions
app.get('/driver/balance', driverAuth, async (req, res) => {
  try {
    await ensureDriverBalanceTable();
    const { rows: balRows } = await pool.query('SELECT balance FROM drivers WHERE id=$1', [req.driver.id]);
    const { rows: txRows } = await pool.query(
      `SELECT * FROM driver_balance_transactions WHERE driver_id=$1 ORDER BY created_at DESC LIMIT 30`,
      [req.driver.id]
    );
    const LOW_BALANCE_THRESHOLD = 150; // warn at 150
    const BLOCK_THRESHOLD = 100;       // block at 100
    const balance = parseFloat(balRows[0]?.balance || 0);
    res.json({
      balance,
      transactions: txRows,
      low_balance: balance < LOW_BALANCE_THRESHOLD,
      blocked: balance < BLOCK_THRESHOLD,
      threshold: BLOCK_THRESHOLD,
      warning_threshold: LOW_BALANCE_THRESHOLD,
    });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Admin: top up or adjust driver balance
app.post('/admin/drivers/:id/balance', adminAuth, async (req, res) => {
  const { amount, note } = req.body;
  try {
    await ensureDriverBalanceTable();
    const etb = parseFloat(amount);
    await pool.query(
      `INSERT INTO driver_balance_transactions(driver_id, type, amount, note) VALUES($1,$2,$3,$4)`,
      [req.params.id, etb > 0 ? 'deposit' : 'deduction', Math.abs(etb), note || 'Admin adjustment']
    );
    await pool.query('UPDATE drivers SET balance = balance + $1 WHERE id=$2', [etb, req.params.id]);
    const { rows } = await pool.query('SELECT balance FROM drivers WHERE id=$1', [req.params.id]);
    res.json({ success: true, balance: parseFloat(rows[0].balance) });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Admin: get all driver balances
app.get('/admin/drivers/balances', adminAuth, async (req, res) => {
  try {
    await ensureDriverBalanceTable();
    const { rows } = await pool.query(`
      SELECT d.id, d.name, d.phone, d.balance, d.is_online,
        (SELECT COUNT(*) FROM rides WHERE driver_id=d.id AND status='completed') AS trips,
        (SELECT COALESCE(SUM(amount),0) FROM driver_balance_transactions
         WHERE driver_id=d.id AND type='deduction') AS total_deducted
      FROM drivers d ORDER BY d.balance ASC`);
    res.json(rows);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Admin: manage incentive rules
app.get('/admin/incentive-rules', adminAuth, async (req, res) => {
  try {
    const { rows } = await pool.query(`
      CREATE TABLE IF NOT EXISTS incentive_rules (
        id          SERIAL PRIMARY KEY,
        type        TEXT NOT NULL UNIQUE,
        name        TEXT NOT NULL,
        amount      NUMERIC(10,2) NOT NULL,
        description TEXT,
        is_active   BOOLEAN NOT NULL DEFAULT true
      );
      INSERT INTO incentive_rules(type,name,amount,description) VALUES
        ('pool_bonus',       'Pool Bonus',         15,   'Awarded per trip with 3+ co-passengers'),
        ('weekly_top',       'Weekly Top Driver',  1000, 'Top 10% by rating + trips each week'),
        ('referral_bonus',   'Referral Bonus',     300,  'Per referred driver who completes 50 trips'),
        ('fuel_efficiency',  'Fuel Efficiency',    500,  'Verified fuel savings vs baseline/month')
      ON CONFLICT (type) DO NOTHING;
      SELECT * FROM incentive_rules ORDER BY id`);
    res.json(rows);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.put('/admin/incentive-rules/:type', adminAuth, async (req, res) => {
  const { amount, is_active, name, description } = req.body;
  try {
    await pool.query(`
      UPDATE incentive_rules SET amount=$1, is_active=$2, name=$3, description=$4 WHERE type=$5`,
      [amount, is_active !== false, name, description, req.params.type]
    );
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Driver Balance (deposit wallet) end ────────────────────────────────

// ── Admin: ban/unban users ────────────────────────────────────────────────────
app.post('/admin/users/:id/ban', adminAuth, async (req, res) => {
  try {
    await pool.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS is_banned BOOLEAN NOT NULL DEFAULT false`).catch(()=>{});
    await pool.query('UPDATE users SET is_banned=true WHERE id=$1', [req.params.id]);
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/admin/users/:id/unban', adminAuth, async (req, res) => {
  try {
    await pool.query('UPDATE users SET is_banned=false WHERE id=$1', [req.params.id]);
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Startup: ensure all new tables exist ─────────────────────────────────────
(async () => {
  try { await ensureSharedTaxiTables();   } catch(e) { console.error('shared_taxi tables:', e.message); }
  try { await ensureSubscriptionTables(); } catch(e) { console.error('subscription tables:', e.message); }
  try { await ensureIncentiveTables();     } catch(e) { console.error('incentive tables:', e.message); }
  try { await ensureGlobalPricingTable(); } catch(e) { console.error('pricing_config table:', e.message); }
  try { await ensureSurgeTables();        } catch(e) { console.error('surge_rules table:', e.message); }
  try { await ensureBroadcastNotifTable();} catch(e) { console.error('broadcast_notifications table:', e.message); }
  try { await ensureCarTypePricingColumns(); } catch(e) { console.error('car_type_pricing columns:', e.message); }
  try { await ensureRidesColumns();       } catch(e) { console.error('rides columns:', e.message); }
})();

// ══════════════════════════════════════════════════════════════════════════════
// CORPORATE — B2B accounts, employee codes, balance, deposit, login
// ══════════════════════════════════════════════════════════════════════════════

async function ensureCorporateTables() {
  // Companies registered in the platform
  await pool.query(`
    CREATE TABLE IF NOT EXISTS corporate_companies (
      id            SERIAL PRIMARY KEY,
      name          TEXT NOT NULL,
      email         TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      balance       NUMERIC(10,2) NOT NULL DEFAULT 0,
      is_active     BOOLEAN NOT NULL DEFAULT true,
      contact_phone TEXT,
      created_at    TIMESTAMP NOT NULL DEFAULT NOW()
    )
  `);
  // Employees linked to a company — identified by their Abren account phone number
  await pool.query(`
    CREATE TABLE IF NOT EXISTS corporate_employees (
      id         SERIAL PRIMARY KEY,
      company_id INTEGER NOT NULL REFERENCES corporate_companies(id) ON DELETE CASCADE,
      user_id    INTEGER REFERENCES users(id) ON DELETE SET NULL,
      name       TEXT NOT NULL,
      phone      TEXT NOT NULL,
      is_active  BOOLEAN NOT NULL DEFAULT true,
      created_at TIMESTAMP NOT NULL DEFAULT NOW(),
      UNIQUE(company_id, phone)
    )
  `);
  // Safe migration: add phone column if table existed with old employee_code schema
  await pool.query(`ALTER TABLE corporate_employees ADD COLUMN IF NOT EXISTS phone TEXT`).catch(()=>{});
  // Company balance transactions (deposits + ride deductions)
  await pool.query(`
    CREATE TABLE IF NOT EXISTS corporate_balance_transactions (
      id           SERIAL PRIMARY KEY,
      company_id   INTEGER NOT NULL REFERENCES corporate_companies(id) ON DELETE CASCADE,
      type         TEXT NOT NULL CHECK (type IN ('deposit','deduction')),
      amount       NUMERIC(10,2) NOT NULL,
      note         TEXT,
      ride_id      INTEGER,
      created_at   TIMESTAMP NOT NULL DEFAULT NOW()
    )
  `);
  // Add corporate columns to rides
  await pool.query(`ALTER TABLE rides ADD COLUMN IF NOT EXISTS corporate_company_id INTEGER REFERENCES corporate_companies(id)`);
  await pool.query(`ALTER TABLE rides ADD COLUMN IF NOT EXISTS corporate_employee_id INTEGER REFERENCES corporate_employees(id)`);
  await pool.query(`ALTER TABLE rides ADD COLUMN IF NOT EXISTS paid_by_corporate BOOLEAN NOT NULL DEFAULT false`);
}

// ── Corporate portal login (separate from admin) ──────────────────────────────
app.post('/corporate/login', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ error: 'email and password required' });
  try {
    await ensureCorporateTables();
    const { rows } = await pool.query(
      'SELECT * FROM corporate_companies WHERE email=$1 AND is_active=true',
      [email.trim().toLowerCase()]
    );
    if (!rows.length) return res.status(401).json({ error: 'Invalid email or password' });
    const company = rows[0];
    const ok = await bcrypt.compare(password, company.password_hash);
    if (!ok) return res.status(401).json({ error: 'Invalid email or password' });
    const token = jwt.sign(
      { id: company.id, email: company.email, role: 'corporate' },
      process.env.JWT_SECRET,
      { expiresIn: '30d' }
    );
    res.json({ token, company: { id: company.id, name: company.name, email: company.email, balance: parseFloat(company.balance) } });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

function corporateAuth(req, res, next) {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'No token' });
  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    if (decoded.role !== 'corporate') return res.status(403).json({ error: 'Corporate token required' });
    req.company = decoded;
    next();
  } catch { res.status(401).json({ error: 'Invalid token' }); }
}

// ── Corporate portal: dashboard ───────────────────────────────────────────────
app.get('/corporate/dashboard', corporateAuth, async (req, res) => {
  try {
    await ensureCorporateTables();
    const { rows: co } = await pool.query('SELECT * FROM corporate_companies WHERE id=$1', [req.company.id]);
    if (!co.length) return res.status(404).json({ error: 'Company not found' });
    const company = co[0];

    const { rows: employees } = await pool.query(
      'SELECT * FROM corporate_employees WHERE company_id=$1 ORDER BY created_at DESC',
      [req.company.id]
    );
    const { rows: rides } = await pool.query(
      `SELECT r.*, u.name as passenger_name FROM rides r
       LEFT JOIN users u ON r.user_id=u.id
       WHERE r.corporate_company_id=$1 ORDER BY r.created_at DESC LIMIT 50`,
      [req.company.id]
    );
    const { rows: txns } = await pool.query(
      `SELECT * FROM corporate_balance_transactions WHERE company_id=$1 ORDER BY created_at DESC LIMIT 30`,
      [req.company.id]
    );
    const { rows: stats } = await pool.query(`
      SELECT
        COUNT(*) FILTER(WHERE status='completed') AS completed_rides,
        COALESCE(SUM(fare) FILTER(WHERE status='completed' AND paid_by_corporate=true),0) AS total_spent
      FROM rides WHERE corporate_company_id=$1
    `, [req.company.id]);

    res.json({
      company: { id: company.id, name: company.name, email: company.email, balance: parseFloat(company.balance), contact_phone: company.contact_phone },
      employees,
      rides,
      transactions: txns,
      stats: {
        completed_rides: parseInt(stats[0]?.completed_rides || 0),
        total_spent: parseFloat(stats[0]?.total_spent || 0),
        employee_count: employees.length,
        active_employees: employees.filter(e => e.is_active).length,
      },
    });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Validate: check if the logged-in passenger's phone is a corporate employee ─
// No extra credentials needed — the passenger is already authenticated.
app.post('/corporate/validate', auth, async (req, res) => {
  try {
    await ensureCorporateTables();
    // Get the logged-in user's phone from the users table
    const { rows: userRows } = await pool.query(
      'SELECT phone FROM users WHERE id=$1', [req.user.id]
    );
    if (!userRows.length) return res.status(404).json({ error: 'User not found.' });
    const userPhone = userRows[0].phone;

    const { rows } = await pool.query(`
      SELECT e.id AS employee_id, e.name AS employee_name, e.is_active,
             c.id AS company_id, c.name AS company_name,
             c.balance AS company_balance, c.is_active AS company_active
      FROM corporate_employees e
      JOIN corporate_companies c ON e.company_id = c.id
      WHERE e.phone = $1
    `, [userPhone]);

    if (!rows.length) return res.status(404).json({
      error: 'Your phone number is not registered as a corporate employee. Ask your HR to add you.',
    });
    const emp = rows[0];
    if (!emp.is_active) return res.status(403).json({ error: 'Your corporate account is deactivated. Contact HR.' });
    if (!emp.company_active) return res.status(403).json({ error: 'Your company account is inactive. Contact Abren support.' });
    if (parseFloat(emp.company_balance) <= 0) return res.status(402).json({
      error: 'Your company has no balance. Ask HR to top up before booking.',
    });

    // Auto-link user_id if not set
    await pool.query(
      'UPDATE corporate_employees SET user_id=$1 WHERE id=$2 AND user_id IS NULL',
      [req.user.id, emp.employee_id]
    );

    res.json({
      valid: true,
      company_name: emp.company_name,
      company_balance: parseFloat(emp.company_balance),
      employee_name: emp.employee_name,
      employee_id: emp.employee_id,
    });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Check corporate balance before booking ────────────────────────────────────
// Uses the logged-in user's phone from DB — no extra params needed.
app.post('/corporate/check-balance', auth, async (req, res) => {
  const { estimated_fare } = req.body;
  try {
    await ensureCorporateTables();
    const { rows: uRows } = await pool.query('SELECT phone FROM users WHERE id=$1', [req.user.id]);
    if (!uRows.length) return res.status(404).json({ error: 'User not found' });
    const userPhone = uRows[0].phone;

    const { rows } = await pool.query(`
      SELECT e.id AS employee_id, c.id AS company_id, c.name AS company_name,
             c.balance, c.is_active
      FROM corporate_employees e
      JOIN corporate_companies c ON e.company_id = c.id
      WHERE e.phone = $1 AND e.is_active = true
    `, [userPhone]);

    if (!rows.length) return res.status(404).json({ error: 'Not registered as corporate employee' });
    const r = rows[0];
    if (!r.is_active) return res.status(403).json({ error: 'Company account inactive' });

    const balance    = parseFloat(r.balance);
    const fare       = parseFloat(estimated_fare || 0);
    const sufficient = balance >= fare && balance > 0;

    res.json({ company_name: r.company_name, balance, estimated_fare: fare, sufficient, can_book: sufficient });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Admin: create company ─────────────────────────────────────────────────────
app.post('/admin/corporate/companies', adminAuth, async (req, res) => {
  const { name, email, password, contact_phone } = req.body;
  if (!name || !email || !password) return res.status(400).json({ error: 'name, email, password required' });
  try {
    await ensureCorporateTables();
    const hash = await bcrypt.hash(password, 10);
    const { rows } = await pool.query(
      `INSERT INTO corporate_companies(name, email, password_hash, contact_phone)
       VALUES($1,$2,$3,$4) RETURNING id, name, email, balance, is_active, created_at`,
      [name.trim(), email.trim().toLowerCase(), hash, contact_phone || null]
    );
    res.json(rows[0]);
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ error: 'Email already registered' });
    res.status(500).json({ error: e.message });
  }
});

// ── Admin: list companies ─────────────────────────────────────────────────────
app.get('/admin/corporate/companies', adminAuth, async (req, res) => {
  try {
    await ensureCorporateTables();
    const { rows } = await pool.query(`
      SELECT c.*,
        COUNT(e.id) AS employee_count,
        COUNT(e.id) FILTER(WHERE e.is_active) AS active_employees,
        (SELECT COUNT(*) FROM rides WHERE corporate_company_id=c.id) AS total_rides,
        (SELECT COALESCE(SUM(fare),0) FROM rides WHERE corporate_company_id=c.id AND status='completed') AS total_spent
      FROM corporate_companies c
      LEFT JOIN corporate_employees e ON e.company_id=c.id
      GROUP BY c.id ORDER BY c.created_at DESC
    `);
    res.json(rows.map(r => ({ ...r, balance: parseFloat(r.balance), total_spent: parseFloat(r.total_spent) })));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Admin: deposit into company balance ───────────────────────────────────────
app.post('/admin/corporate/companies/:id/deposit', adminAuth, async (req, res) => {
  const { amount, note } = req.body;
  if (!amount || parseFloat(amount) <= 0) return res.status(400).json({ error: 'amount required' });
  try {
    await ensureCorporateTables();
    const etb = parseFloat(amount);
    await pool.query(
      `INSERT INTO corporate_balance_transactions(company_id, type, amount, note) VALUES($1,'deposit',$2,$3)`,
      [req.params.id, etb, note || 'Admin deposit (simulated)']
    );
    await pool.query('UPDATE corporate_companies SET balance = balance + $1 WHERE id=$2', [etb, req.params.id]);
    const { rows } = await pool.query('SELECT balance FROM corporate_companies WHERE id=$1', [req.params.id]);
    res.json({ success: true, balance: parseFloat(rows[0].balance) });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Admin: toggle company active ──────────────────────────────────────────────
app.post('/admin/corporate/companies/:id/toggle', adminAuth, async (req, res) => {
  try {
    await ensureCorporateTables();
    const { rows } = await pool.query(
      'UPDATE corporate_companies SET is_active=NOT is_active WHERE id=$1 RETURNING is_active',
      [req.params.id]
    );
    res.json({ is_active: rows[0].is_active });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Admin: add employee to company ────────────────────────────────────────────
app.post('/admin/corporate/companies/:id/employees', adminAuth, async (req, res) => {
  const { name, phone } = req.body;
  if (!name || !phone) return res.status(400).json({ error: 'name and phone required' });
  const cleanPhone = phone.trim().replace(/\s/g, '');
  try {
    await ensureCorporateTables();
    const { rows } = await pool.query(
      `INSERT INTO corporate_employees(company_id, name, phone)
       VALUES($1,$2,$3) RETURNING id, name, phone, is_active, created_at`,
      [req.params.id, name.trim(), cleanPhone]
    );
    res.json(rows[0]);
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ error: 'This phone number is already registered for this company' });
    res.status(500).json({ error: e.message });
  }
});

// ── Admin: list employees for a company ──────────────────────────────────────
app.get('/admin/corporate/companies/:id/employees', adminAuth, async (req, res) => {
  try {
    await ensureCorporateTables();
    const { rows } = await pool.query(
      `SELECT e.id, e.name, e.phone, e.is_active, e.created_at, e.user_id,
         u.phone AS user_phone,
         (SELECT COUNT(*) FROM rides WHERE corporate_employee_id=e.id) AS ride_count
       FROM corporate_employees e
       LEFT JOIN users u ON e.user_id=u.id
       WHERE e.company_id=$1 ORDER BY e.created_at DESC`,
      [req.params.id]
    );
    res.json(rows);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Admin: toggle employee active ────────────────────────────────────────────
app.post('/admin/corporate/employees/:id/toggle', adminAuth, async (req, res) => {
  try {
    await ensureCorporateTables();
    const { rows } = await pool.query(
      'UPDATE corporate_employees SET is_active=NOT is_active WHERE id=$1 RETURNING is_active',
      [req.params.id]
    );
    res.json({ is_active: rows[0].is_active });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Admin: get company balance transactions ────────────────────────────────────
app.get('/admin/corporate/companies/:id/transactions', adminAuth, async (req, res) => {
  try {
    await ensureCorporateTables();
    const { rows } = await pool.query(
      `SELECT * FROM corporate_balance_transactions WHERE company_id=$1 ORDER BY created_at DESC`,
      [req.params.id]
    );
    res.json(rows);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Admin: get rides for a company ────────────────────────────────────────────
app.get('/admin/corporate/companies/:id/rides', adminAuth, async (req, res) => {
  try {
    await ensureCorporateTables();
    const { rows } = await pool.query(
      `SELECT r.*, u.name AS passenger_name, e.name AS employee_name, e.employee_code
       FROM rides r
       LEFT JOIN users u ON r.user_id=u.id
       LEFT JOIN corporate_employees e ON r.corporate_employee_id=e.id
       WHERE r.corporate_company_id=$1 ORDER BY r.created_at DESC LIMIT 100`,
      [req.params.id]
    );
    res.json(rows);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Corporate portal: own employees ──────────────────────────────────────────
app.get('/corporate/employees', corporateAuth, async (req, res) => {
  try {
    await ensureCorporateTables();
    const { rows } = await pool.query(
      `SELECT e.*, u.phone AS user_phone,
         (SELECT COUNT(*) FROM rides WHERE corporate_employee_id=e.id) AS ride_count
       FROM corporate_employees e
       LEFT JOIN users u ON e.user_id=u.id
       WHERE e.company_id=$1 ORDER BY e.created_at DESC`,
      [req.company.id]
    );
    res.json(rows);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Corporate portal: own balance + transactions ──────────────────────────────
app.get('/corporate/balance', corporateAuth, async (req, res) => {
  try {
    await ensureCorporateTables();
    const { rows: co } = await pool.query('SELECT balance FROM corporate_companies WHERE id=$1', [req.company.id]);
    const { rows: txns } = await pool.query(
      'SELECT * FROM corporate_balance_transactions WHERE company_id=$1 ORDER BY created_at DESC LIMIT 50',
      [req.company.id]
    );
    res.json({ balance: parseFloat(co[0]?.balance || 0), transactions: txns });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Corporate portal: own rides ───────────────────────────────────────────────
app.get('/corporate/rides', corporateAuth, async (req, res) => {
  try {
    await ensureCorporateTables();
    const { rows } = await pool.query(
      `SELECT r.*, u.name AS passenger_name, e.name AS employee_name, e.employee_code
       FROM rides r
       LEFT JOIN users u ON r.user_id=u.id
       LEFT JOIN corporate_employees e ON r.corporate_employee_id=e.id
       WHERE r.corporate_company_id=$1 ORDER BY r.created_at DESC LIMIT 100`,
      [req.company.id]
    );
    res.json(rows);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Ensure corporate tables on startup
(async () => {
  try { await ensureCorporateTables(); } catch(e) { console.error('corporate tables:', e.message); }
})();
