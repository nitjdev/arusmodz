import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import admin from 'firebase-admin';
import crypto from 'node:crypto';

const rawServiceAccount =
  process.env.FIREBASE_SERVICE_ACCOUNT ||
  process.env.FIREBASE_SERVICE_ACCOUNT_JSON ||
  '';

if (!rawServiceAccount.trim()) {
  console.warn('[CONFIG] Missing environment variable: FIREBASE_SERVICE_ACCOUNT (or FIREBASE_SERVICE_ACCOUNT_JSON)');
}
if (!process.env.SEPAY_WEBHOOK_SECRET && !process.env.SEPAY_API_KEY) {
  console.warn('[CONFIG] Configure SEPAY_WEBHOOK_SECRET (recommended) or SEPAY_API_KEY.');
}
if (!process.env.BANK_ACCOUNT) {
  console.warn('[CONFIG] Missing environment variable: BANK_ACCOUNT');
}

let serviceAccount = {};
try {
  if (!rawServiceAccount.trim()) {
    throw new Error('Empty service account env');
  }
  const parsed = JSON.parse(rawServiceAccount);
  if (parsed.private_key && typeof parsed.private_key === 'string') {
    parsed.private_key = parsed.private_key.replace(/\\n/g, '\n');
  }
  serviceAccount = parsed;
  admin.initializeApp({ credential: admin.credential.cert(serviceAccount) });
} catch (e) {
  console.error('Firebase Admin initialization failed. Check FIREBASE_SERVICE_ACCOUNT / FIREBASE_SERVICE_ACCOUNT_JSON JSON.', e.message);
  process.exit(1);
}

const db = admin.firestore();
const auth = admin.auth();
const app = express();
app.set('trust proxy', 1);
app.use(helmet({ crossOriginResourcePolicy: { policy: 'cross-origin' } }));

const allowedOrigins = (process.env.ALLOWED_ORIGINS || '*')
  .split(',')
  .map(s => s.trim())
  .filter(Boolean);

app.use(cors({
  origin(origin, cb) {
    if (!origin || allowedOrigins.includes('*') || allowedOrigins.includes(origin)) return cb(null, true);
    return cb(new Error('Origin not allowed'));
  }
}));

app.use(express.json({
  limit: '10mb',
  verify: (req, res, buf) => {
    req.rawBody = Buffer.from(buf);
  }
}));

const now = () => Date.now();
const money = n => (Number.isSafeInteger(Number(n)) && Number(n) >= 0 ? Number(n) : 0);
const clean = s => String(s ?? '').trim().slice(0, 300);
const normAcc = s => String(s ?? '').replace(/[^A-Za-z0-9]/g, '').toUpperCase();
const newId = prefix => `${prefix}${Date.now().toString(36).toUpperCase()}${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
const fail = (status, message) => Object.assign(new Error(message), { status });

// --- Rate Limiters (in-memory sliding window per IP / key) ---
function createRateLimiter({ windowMs, max, keyFn, message }) {
  const buckets = new Map();
  let lastCleanup = Date.now();

  const sweep = current => {
    if (current - lastCleanup < Math.max(windowMs, 60000)) return;
    lastCleanup = current;
    for (const [k, entry] of buckets.entries()) {
      if (entry.resetAt <= current) buckets.delete(k);
    }
  };

  return (req, res, next) => {
    const t = now();
    sweep(t);
    const rawKey = keyFn ? keyFn(req) : (req.ip || req.socket?.remoteAddress || 'unknown');
    const key = String(rawKey || 'unknown');
    let entry = buckets.get(key);
    if (!entry || entry.resetAt <= t) {
      entry = { count: 1, resetAt: t + windowMs };
      buckets.set(key, entry);
    } else {
      entry.count += 1;
    }

    const remaining = Math.max(0, max - entry.count);
    res.setHeader('X-RateLimit-Limit', String(max));
    res.setHeader('X-RateLimit-Remaining', String(remaining));
    res.setHeader('X-RateLimit-Reset', String(Math.ceil(entry.resetAt / 1000)));

    if (entry.count > max) {
      const retryAfterSec = Math.max(1, Math.ceil((entry.resetAt - t) / 1000));
      res.setHeader('Retry-After', String(retryAfterSec));
      return next(fail(429, message || 'Bạn thao tác quá nhanh. Vui lòng thử lại sau.'));
    }
    return next();
  };
}

const apiLimiter = createRateLimiter({
  windowMs: 60 * 1000,
  max: 120,
  keyFn: req => req.ip || 'ip',
  message: 'Quá nhiều yêu cầu tới máy chủ. Vui lòng chậm lại.'
});

const topupCardLimiter = createRateLimiter({
  windowMs: 10 * 60 * 1000,
  max: 12,
  keyFn: req => `${req.user?.uid || req.ip}:card`,
  message: 'Bạn đã gửi quá nhiều thẻ cào trong thời gian ngắn. Vui lòng thử lại sau vài phút.'
});

const webhookLimiter = createRateLimiter({
  windowMs: 60 * 1000,
  max: 180,
  keyFn: req => req.ip || 'webhook',
  message: 'Webhook rate limit exceeded.'
});

app.use('/api', apiLimiter);

async function requireUser(req, res, next) {
  try {
    const header = req.get('authorization') || '';
    const match = header.match(/^Bearer\s+(.+)$/i);
    if (!match) throw fail(401, 'Bạn cần đăng nhập.');
    req.user = await auth.verifyIdToken(match[1], true);
    const profile = await db.doc(`users/${req.user.uid}`).get();
    if (profile.exists && profile.get('locked') === true) throw fail(403, 'Tài khoản đang bị khóa.');
    next();
  } catch (e) {
    next(e.status ? e : fail(401, 'Phiên đăng nhập không hợp lệ hoặc đã hết hạn.'));
  }
}

function requireAdmin(req, res, next) {
  if (req.user?.admin === true || (process.env.ADMIN_UID && req.user?.uid === process.env.ADMIN_UID)) return next();
  return next(fail(403, 'Bạn không có quyền quản trị.'));
}

const userApi = [requireUser];
const adminApi = [requireUser, requireAdmin];

async function releaseExpiredReservations() {
  const expired = await db.collection('orders').where('status', '==', 'pending').limit(200).get();
  for (const docSnap of expired.docs.filter(d => Number(d.get('expiresAt') || 0) <= now())) {
    await db.runTransaction(async tx => {
      const orderRef = docSnap.ref;
      const current = await tx.get(orderRef);
      if (!current.exists || current.get('status') !== 'pending' || Number(current.get('expiresAt') || 0) > now()) return;
      const order = current.data();
      if (order.payMethod === 'bank' && order.item?.id) {
        const productRef = db.doc(`products/${order.item.id}`);
        const productSnap = await tx.get(productRef);
        if (productSnap.exists) {
          tx.update(productRef, {
            reservedCount: Math.max(0, Number(productSnap.get('reservedCount') || 0) - 1),
            updatedAt: now()
          });
        }
      }
      tx.update(orderRef, { status: 'expired', expiredAt: now(), reserved: false });
    });
  }
}

async function writeLog(actor, action, extra = {}) {
  await db.collection('adminLogs').doc(newId('LOG')).set({ actor, action, at: now(), ...extra });
}

async function deliverInTransaction(tx, orderRef, order, via) {
  if (!['paid', 'pending', 'verifying', 'paid_unfulfilled'].includes(order.status)) {
    if (order.status === 'done') return order.secret;
    throw fail(409, `Không thể giao đơn ở trạng thái ${order.status}.`);
  }
  const productId = order.item?.id;
  if (!productId) throw fail(400, 'Đơn hàng thiếu mã sản phẩm.');
  const productRef = db.doc(`products/${productId}`);
  const secretRef = db.doc(`secrets/${productId}`);
  const [pSnap, sSnap] = await Promise.all([tx.get(productRef), tx.get(secretRef)]);
  if (!pSnap.exists || !sSnap.exists) throw fail(409, 'Không tìm thấy kho tài khoản của sản phẩm.');
  const p = pSnap.data();
  const accounts = Array.isArray(sSnap.get('accounts')) ? [...sSnap.get('accounts')] : [];
  if (!accounts.length) throw fail(409, 'Kho đã hết tài khoản. Đơn vẫn được giữ để xử lý thủ công.');
  const index = crypto.randomInt(accounts.length);
  const [picked] = accounts.splice(index, 1);
  const secret = {
    accUser: clean(picked.accUser),
    accPass: clean(picked.accPass),
    accNote: clean(picked.accNote)
  };
  tx.set(secretRef, { accounts, updatedAt: now() }, { merge: true });
  tx.update(productRef, {
    stockCount: accounts.length,
    reservedCount: order.reserved === true ? Math.max(0, Number(p.reservedCount || 0) - 1) : Number(p.reservedCount || 0),
    soldCount: Number(p.soldCount || 0) + 1,
    status: accounts.length ? 'available' : 'sold',
    updatedAt: now()
  });
  tx.update(orderRef, {
    status: 'done',
    paidAt: order.paidAt || now(),
    doneAt: now(),
    autoDelivered: true,
    deliveryVia: via,
    secret
  });
  return secret;
}

function hashCard(telco, serial, pin) {
  const normTelco = String(telco || '').trim().toUpperCase();
  const normSerial = String(serial || '').replace(/\s+/g, '').toUpperCase();
  const normPin = String(pin || '').replace(/\s+/g, '').toUpperCase();
  return crypto
    .createHash('sha256')
    .update(`${normTelco}:${normSerial}:${normPin}`)
    .digest('hex');
}

async function createUniqueCardTopup({ uid, email, userName, telco, amount, receiveAmount, serial, pin }) {
  const cardHash = hashCard(telco, serial, pin);
  const usedRef = db.doc(`usedTopupCards/${cardHash}`);
  const id = newId('TOP');
  const topupRef = db.doc(`topups/${id}`);
  const secretRef = db.doc(`cardSecrets/${id}`);
  const createdAt = now();

  await db.runTransaction(async tx => {
    const usedSnap = await tx.get(usedRef);
    if (usedSnap.exists) {
      throw fail(409, 'Thẻ cào này đã được gửi lên hệ thống trước đó.');
    }

    tx.create(usedRef, {
      cardHash,
      topupId: id,
      uid,
      email: email || '',
      telco,
      amount,
      createdAt
    });

    tx.create(topupRef, {
      id,
      uid,
      email: email || '',
      userName: clean(userName),
      at: createdAt,
      amount,
      receiveAmount,
      method: 'card',
      telco,
      memo: `${telco}-${id}`,
      status: 'pending',
      cardHash
    });

    tx.create(secretRef, {
      serial,
      pin,
      cardHash,
      createdAt
    });
  });

  return { topupId: id, receiveAmount, cardHash };
}

app.get('/health', async (req, res, next) => {
  try {
    await releaseExpiredReservations();
    res.json({ ok: true, service: 'arus-store-api', time: new Date().toISOString() });
  } catch (e) {
    next(e);
  }
});

app.post('/api/orders/wallet', ...userApi, async (req, res, next) => {
  try {
    const productId = clean(req.body?.productId);
    if (!productId) throw fail(400, 'Thiếu productId.');
    await releaseExpiredReservations();
    const orderRef = db.collection('orders').doc(newId('ORD'));
    const userRef = db.doc(`users/${req.user.uid}`);
    const productRef = db.doc(`products/${productId}`);
    const secretRef = db.doc(`secrets/${productId}`);
    let order;
    await db.runTransaction(async tx => {
      const [uSnap, pSnap, sSnap] = await Promise.all([tx.get(userRef), tx.get(productRef), tx.get(secretRef)]);
      if (!uSnap.exists) throw fail(404, 'Không tìm thấy hồ sơ người dùng.');
      if (!pSnap.exists || pSnap.get('hidden') === true) throw fail(404, 'Sản phẩm không tồn tại hoặc đã ẩn.');
      const p = pSnap.data();
      const price = money(p.price);
      const accounts = Array.isArray(sSnap.get('accounts')) ? [...sSnap.get('accounts')] : [];
      const available = accounts.length - money(p.reservedCount);
      if (!price || available <= 0) throw fail(409, 'Sản phẩm đã hết hàng hoặc đang được giữ cho đơn chuyển khoản.');
      const balance = money(uSnap.get('balance'));
      if (balance < price) throw fail(409, 'Số dư ví không đủ.');
      const index = crypto.randomInt(available);
      const [picked] = accounts.splice(index, 1);
      const secret = {
        accUser: clean(picked.accUser),
        accPass: clean(picked.accPass),
        accNote: clean(picked.accNote)
      };
      const after = balance - price;
      const at = now();
      order = {
        id: orderRef.id,
        uid: req.user.uid,
        email: req.user.email || '',
        userName: clean(uSnap.get('name')),
        at,
        item: { id: productId, code: clean(p.code), name: clean(p.name), category: clean(p.category), price },
        total: price,
        payMethod: 'wallet',
        status: 'done',
        paidAt: at,
        doneAt: at,
        autoDelivered: true,
        deliveryVia: 'wallet-api',
        secret
      };
      tx.update(userRef, { balance: after, updatedAt: at });
      tx.set(db.collection('balanceLogs').doc(newId('BAL')), {
        uid: req.user.uid,
        email: req.user.email || '',
        at,
        delta: -price,
        before: balance,
        after,
        reason: `Thanh toán đơn ${orderRef.id}`,
        actor: 'system'
      });
      tx.set(db.collection('secrets').doc(productId), { accounts, updatedAt: at }, { merge: true });
      tx.update(productRef, {
        stockCount: accounts.length,
        soldCount: Number(p.soldCount || 0) + 1,
        status: accounts.length ? 'available' : 'sold',
        updatedAt: at
      });
      tx.create(orderRef, order);
    });
    res.json({ success: true, orderId: order.id });
  } catch (e) {
    next(e);
  }
});

app.post('/api/orders/bank', ...userApi, async (req, res, next) => {
  try {
    const productId = clean(req.body?.productId);
    if (!productId) throw fail(400, 'Thiếu productId.');
    if (!process.env.BANK_ACCOUNT) throw fail(503, 'Chưa cấu hình tài khoản ngân hàng trên backend.');
    const cfg = await db.doc('config/main').get();
    if (normAcc(cfg.get('bankAcc')) !== normAcc(process.env.BANK_ACCOUNT)) {
      throw fail(503, 'Tài khoản ngân hàng trong cấu hình website không khớp backend.');
    }
    await releaseExpiredReservations();
    const id = newId('ORD');
    const orderRef = db.doc(`orders/${id}`);
    const productRef = db.doc(`products/${productId}`);
    const userRef = db.doc(`users/${req.user.uid}`);
    let order;
    await db.runTransaction(async tx => {
      const [pSnap, userSnap] = await Promise.all([tx.get(productRef), tx.get(userRef)]);
      if (!pSnap.exists || pSnap.get('hidden') === true) throw fail(404, 'Sản phẩm không tồn tại.');
      const p = pSnap.data();
      const available = money(p.stockCount) - money(p.reservedCount);
      if (available <= 0 || !money(p.price)) throw fail(409, 'Sản phẩm đã hết hàng.');
      const at = now();
      order = {
        id,
        uid: req.user.uid,
        email: req.user.email || '',
        userName: clean(userSnap.get('name')),
        at,
        expiresAt: at + 30 * 60 * 1000,
        reserved: true,
        item: { id: productId, code: clean(p.code), name: clean(p.name), category: clean(p.category), price: money(p.price) },
        total: money(p.price),
        payMethod: 'bank',
        status: 'pending',
        secret: null,
        paymentMemo: id
      };
      tx.update(productRef, { reservedCount: money(p.reservedCount) + 1, updatedAt: at });
      tx.create(orderRef, order);
    });
    res.json({ success: true, orderId: id });
  } catch (e) {
    next(e);
  }
});

app.post('/api/orders/:id/cancel', ...userApi, async (req, res, next) => {
  try {
    const ref = db.doc(`orders/${clean(req.params.id)}`);
    await db.runTransaction(async tx => {
      const snap = await tx.get(ref);
      if (!snap.exists || snap.get('uid') !== req.user.uid) throw fail(404, 'Không tìm thấy đơn hàng.');
      if (!['pending', 'verifying'].includes(snap.get('status'))) throw fail(409, 'Đơn không còn ở trạng thái có thể hủy.');
      const order = snap.data();
      if (order.payMethod === 'bank' && order.item?.id && order.reserved === true) {
        const productRef = db.doc(`products/${order.item.id}`);
        const product = await tx.get(productRef);
        if (product.exists) {
          tx.update(productRef, {
            reservedCount: Math.max(0, Number(product.get('reservedCount') || 0) - 1),
            updatedAt: now()
          });
        }
      }
      tx.update(ref, { status: 'cancelled', cancelledAt: now(), reserved: false, cancelReason: 'Khách hàng hủy' });
    });
    res.json({ success: true });
  } catch (e) {
    next(e);
  }
});

app.post('/api/topups/bank', ...userApi, async (req, res, next) => {
  try {
    const amount = Number(req.body?.amount);
    if (!Number.isSafeInteger(amount) || amount < 10000 || amount > 50000000) {
      throw fail(400, 'Số tiền nạp phải từ 10.000đ đến 50.000.000đ.');
    }
    if (!process.env.BANK_ACCOUNT) throw fail(503, 'Chưa cấu hình tài khoản ngân hàng trên backend.');
    const cfg = await db.doc('config/main').get();
    if (normAcc(cfg.get('bankAcc')) !== normAcc(process.env.BANK_ACCOUNT)) {
      throw fail(503, 'Tài khoản ngân hàng trong cấu hình website không khớp backend.');
    }
    const id = newId('TOP');
    const u = await db.doc(`users/${req.user.uid}`).get();
    await db.doc(`topups/${id}`).create({
      id,
      uid: req.user.uid,
      email: req.user.email || '',
      userName: clean(u.get('name')),
      at: now(),
      amount,
      receiveAmount: amount,
      method: 'bank',
      memo: 'DH' + id,
      status: 'pending'
    });
    res.json({ success: true, topupId: id });
  } catch (e) {
    next(e);
  }
});

app.post('/api/topups/card', requireUser, topupCardLimiter, async (req, res, next) => {
  try {
    const telcos = ['Viettel', 'Mobifone', 'Vinaphone', 'Vietnamobile', 'Garena'];
    const denoms = [10000, 20000, 50000, 100000, 200000, 500000];
    const telco = clean(req.body?.telco);
    const amount = Number(req.body?.amount);
    const serial = clean(req.body?.serial);
    const pin = clean(req.body?.pin);
    if (!telcos.includes(telco) || !denoms.includes(amount) || serial.length < 6 || serial.length > 30 || pin.length < 6 || pin.length > 30) {
      throw fail(400, 'Thông tin thẻ không hợp lệ.');
    }
    const cfg = await db.doc('config/main').get();
    const discount = Math.min(90, Math.max(0, Number(cfg.get('cardDiscount') ?? 20)));
    const u = await db.doc(`users/${req.user.uid}`).get();
    const recv = Math.round(amount * (100 - discount) / 100);
    const created = await createUniqueCardTopup({
      uid: req.user.uid,
      email: req.user.email || '',
      userName: u.get('name'),
      telco,
      amount,
      receiveAmount: recv,
      serial,
      pin
    });
    res.json({ success: true, topupId: created.topupId, receiveAmount: recv });
  } catch (e) {
    next(e);
  }
});

app.get('/api/admin/topups/:id/card', ...adminApi, async (req, res, next) => {
  try {
    const id = clean(req.params.id);
    const [t, c] = await Promise.all([db.doc(`topups/${id}`).get(), db.doc(`cardSecrets/${id}`).get()]);
    if (!t.exists || t.get('method') !== 'card') throw fail(404, 'Không tìm thấy dữ liệu thẻ.');
    let card = c.exists ? c.data() : { serial: t.get('serial'), pin: t.get('pin') };
    if (!c.exists && card.serial && card.pin) {
      await db.doc(`cardSecrets/${id}`).set({ serial: card.serial, pin: card.pin, migratedAt: now() });
      await db.doc(`topups/${id}`).update({
        serial: admin.firestore.FieldValue.delete(),
        pin: admin.firestore.FieldValue.delete()
      });
    }
    if (!card.serial || !card.pin) throw fail(404, 'Dữ liệu thẻ đã được xóa hoặc chưa được lưu.');
    res.json({ success: true, telco: t.get('telco'), amount: t.get('amount'), serial: card.serial, pin: card.pin });
  } catch (e) {
    next(e);
  }
});

app.post('/api/admin/topups/:id/approve', ...adminApi, async (req, res, next) => {
  try {
    const id = clean(req.params.id);
    const topRef = db.doc(`topups/${id}`);
    await db.runTransaction(async tx => {
      const tSnap = await tx.get(topRef);
      if (!tSnap.exists) throw fail(404, 'Không tìm thấy lệnh nạp.');
      const t = tSnap.data();
      if (t.status === 'approved') return;
      if (!['pending', 'verifying'].includes(t.status)) throw fail(409, 'Lệnh nạp không ở trạng thái chờ duyệt.');
      if (t.method === 'bank') throw fail(409, 'Lệnh chuyển khoản chỉ được xác nhận tự động qua webhook hoặc đối soát thủ công.');
      const userRef = db.doc(`users/${t.uid}`);
      const uSnap = await tx.get(userRef);
      if (!uSnap.exists) throw fail(404, 'Không tìm thấy người dùng.');
      const before = money(uSnap.get('balance'));
      const receive = money(t.receiveAmount ?? t.amount);
      const after = before + receive;
      tx.update(userRef, { balance: after, updatedAt: now() });
      tx.update(topRef, {
        status: 'approved',
        approvedAt: now(),
        adminNote: `+${receive}đ`,
        serial: admin.firestore.FieldValue.delete(),
        pin: admin.firestore.FieldValue.delete()
      });
      tx.set(db.collection('balanceLogs').doc(newId('BAL')), {
        uid: t.uid,
        email: t.email || '',
        at: now(),
        delta: receive,
        before,
        after,
        reason: `Duyệt nạp thẻ ${id}`,
        actor: req.user.email || req.user.uid
      });
      tx.delete(db.doc(`cardSecrets/${id}`));
    });
    await writeLog(req.user.email || req.user.uid, `Duyệt nạp thẻ ${id}`);
    res.json({ success: true });
  } catch (e) {
    next(e);
  }
});

app.post('/api/admin/topups/:id/reject', ...adminApi, async (req, res, next) => {
  try {
    const id = clean(req.params.id);
    const note = clean(req.body?.note || 'Từ chối');
    await db.runTransaction(async tx => {
      const ref = db.doc(`topups/${id}`);
      const snap = await tx.get(ref);
      if (!snap.exists) throw fail(404, 'Không tìm thấy lệnh nạp.');
      if (!['pending', 'verifying'].includes(snap.get('status'))) throw fail(409, 'Lệnh nạp đã được xử lý.');
      tx.update(ref, {
        status: 'rejected',
        adminNote: note,
        rejectedAt: now(),
        serial: admin.firestore.FieldValue.delete(),
        pin: admin.firestore.FieldValue.delete()
      });
      tx.delete(db.doc(`cardSecrets/${id}`));
    });
    await writeLog(req.user.email || req.user.uid, `Từ chối nạp ${id}: ${note}`);
    res.json({ success: true });
  } catch (e) {
    next(e);
  }
});

app.post('/api/admin/orders/:id/confirm-deliver', ...adminApi, async (req, res, next) => {
  try {
    const id = clean(req.params.id);
    const ref = db.doc(`orders/${id}`);
    await db.runTransaction(async tx => {
      const snap = await tx.get(ref);
      if (!snap.exists) throw fail(404, 'Không tìm thấy đơn.');
      const order = snap.data();
      if (order.status === 'done') return;
      if (!['pending', 'verifying', 'paid'].includes(order.status) || order.payMethod !== 'bank') {
        throw fail(409, 'Chỉ xác nhận thủ công đơn chuyển khoản đang chờ.');
      }
      if (order.status !== 'paid') {
        order.status = 'paid';
        order.paidAt = now();
        order.manualPaymentCheck = true;
      }
      const productRef = db.doc(`products/${order.item?.id}`);
      const secretRef = db.doc(`secrets/${order.item?.id}`);
      const [product, secret] = await Promise.all([tx.get(productRef), tx.get(secretRef)]);
      const accounts = secret.exists && Array.isArray(secret.get('accounts')) ? secret.get('accounts') : [];
      if (!product.exists || !accounts.length) {
        if (product.exists && order.reserved === true) {
          tx.update(productRef, {
            reservedCount: Math.max(0, Number(product.get('reservedCount') || 0) - 1),
            updatedAt: now()
          });
        }
        tx.update(ref, {
          status: 'paid_unfulfilled',
          paidAt: order.paidAt,
          reserved: false,
          manualPaymentCheck: true,
          fulfillmentStatus: 'stock_unavailable'
        });
        return;
      }
      await deliverInTransaction(tx, ref, order, 'admin-confirmed');
    });
    await writeLog(req.user.email || req.user.uid, `Xác nhận và giao đơn ${id}`);
    res.json({ success: true });
  } catch (e) {
    next(e);
  }
});

app.post('/api/admin/orders/:id/deliver', ...adminApi, async (req, res, next) => {
  try {
    const id = clean(req.params.id);
    const ref = db.doc(`orders/${id}`);
    await db.runTransaction(async tx => {
      const snap = await tx.get(ref);
      if (!snap.exists) throw fail(404, 'Không tìm thấy đơn.');
      if (!['paid', 'paid_unfulfilled'].includes(snap.get('status'))) throw fail(409, 'Chỉ giao đơn đã thanh toán.');
      await deliverInTransaction(tx, ref, snap.data(), 'admin');
    });
    await writeLog(req.user.email || req.user.uid, `Giao đơn ${id}`);
    res.json({ success: true });
  } catch (e) {
    next(e);
  }
});

app.post('/api/admin/orders/:id/cancel', ...adminApi, async (req, res, next) => {
  try {
    const id = clean(req.params.id);
    const refund = req.body?.refund === true;
    const ref = db.doc(`orders/${id}`);
    let refundPending = false;
    await db.runTransaction(async tx => {
      const snap = await tx.get(ref);
      if (!snap.exists) throw fail(404, 'Không tìm thấy đơn.');
      const o = snap.data();
      if (refund) {
        if (o.payMethod === 'bank' && o.status === 'paid_unfulfilled') {
          tx.update(ref, { status: 'refund_pending', refundRequestedAt: now(), refundMethod: 'bank_manual' });
          refundPending = true;
          return;
        }
        if (o.status !== 'done' || o.payMethod !== 'wallet') {
          throw fail(409, 'Chỉ tự hoàn ví cho đơn đã giao bằng ví. Đơn chuyển khoản đã thu tiền cần đối soát hoàn ngân hàng thủ công.');
        }
        const userRef = db.doc(`users/${o.uid}`);
        const u = await tx.get(userRef);
        if (!u.exists) throw fail(404, 'Không tìm thấy người dùng.');
        const before = money(u.get('balance'));
        const amount = money(o.total);
        const after = before + amount;
        tx.update(userRef, { balance: after, updatedAt: now() });
        tx.update(ref, { status: 'refunded', refundedAt: now(), refundMethod: 'wallet' });
        tx.set(db.collection('balanceLogs').doc(newId('BAL')), {
          uid: o.uid,
          email: o.email || '',
          at: now(),
          delta: amount,
          before,
          after,
          reason: `Hoàn tiền đơn ${id}`,
          actor: req.user.email || req.user.uid
        });
      } else {
        if (!['pending', 'verifying'].includes(o.status)) throw fail(409, 'Chỉ hủy đơn chưa thanh toán.');
        if (o.payMethod === 'bank' && o.item?.id && o.reserved === true) {
          const productRef = db.doc(`products/${o.item.id}`);
          const product = await tx.get(productRef);
          if (product.exists) {
            tx.update(productRef, {
              reservedCount: Math.max(0, Number(product.get('reservedCount') || 0) - 1),
              updatedAt: now()
            });
          }
        }
        tx.update(ref, { status: 'cancelled', cancelledAt: now(), reserved: false });
      }
    });
    await writeLog(req.user.email || req.user.uid, `${refund ? 'Hoàn ví' : 'Hủy'} đơn ${id}`);
    res.json({ success: true, refundPending });
  } catch (e) {
    next(e);
  }
});

app.post('/api/admin/orders/:id/refund-bank-confirm', ...adminApi, async (req, res, next) => {
  try {
    const id = clean(req.params.id);
    const referenceCode = clean(req.body?.referenceCode);
    if (!referenceCode) throw fail(400, 'Nhập mã tham chiếu giao dịch hoàn ngân hàng.');
    const ref = db.doc(`orders/${id}`);
    await db.runTransaction(async tx => {
      const snap = await tx.get(ref);
      if (!snap.exists || snap.get('status') !== 'refund_pending' || snap.get('payMethod') !== 'bank') {
        throw fail(409, 'Đơn không ở trạng thái chờ hoàn ngân hàng.');
      }
      tx.update(ref, {
        status: 'refunded',
        refundedAt: now(),
        refundMethod: 'bank_manual',
        refundReferenceCode: referenceCode
      });
    });
    await writeLog(req.user.email || req.user.uid, `Xác nhận hoàn ngân hàng đơn ${id}`, { referenceCode });
    res.json({ success: true });
  } catch (e) {
    next(e);
  }
});

app.post('/api/admin/balance', ...adminApi, async (req, res, next) => {
  try {
    const uid = clean(req.body?.uid);
    const delta = Number(req.body?.delta);
    const reason = clean(req.body?.reason || 'Admin điều chỉnh');
    if (!uid || !Number.isSafeInteger(delta) || delta === 0) throw fail(400, 'Số tiền điều chỉnh không hợp lệ.');
    await db.runTransaction(async tx => {
      const ref = db.doc(`users/${uid}`);
      const snap = await tx.get(ref);
      if (!snap.exists) throw fail(404, 'Không tìm thấy người dùng.');
      const before = money(snap.get('balance'));
      const after = before + delta;
      if (after < 0) throw fail(409, 'Số dư không thể âm.');
      tx.update(ref, { balance: after, updatedAt: now() });
      tx.set(db.collection('balanceLogs').doc(newId('BAL')), {
        uid,
        email: snap.get('email') || '',
        at: now(),
        delta,
        before,
        after,
        reason,
        actor: req.user.email || req.user.uid
      });
    });
    await writeLog(req.user.email || req.user.uid, `Điều chỉnh số dư ${uid}: ${delta}`);
    res.json({ success: true });
  } catch (e) {
    next(e);
  }
});

async function saveAdminProduct(req, res, next) {
  try {
    const { productId, code, name, category, price, old, desc, thumb, feat, vip, hidden, accounts } = req.body || {};
    const safeCode = clean(code);
    const safeName = clean(name);
    const safeCategory = clean(category);
    const nPrice = Number(price);
    if (!safeCode || !safeName || !safeCategory || !Number.isSafeInteger(nPrice) || nPrice < 1000) {
      throw fail(400, 'Thông tin sản phẩm không hợp lệ.');
    }
    if (!Array.isArray(accounts) || accounts.length > 5000) throw fail(400, 'Danh sách tài khoản không hợp lệ.');
    const normalized = accounts
      .map(a => ({ accUser: clean(a.accUser), accPass: clean(a.accPass), accNote: clean(a.accNote) }))
      .filter(a => a.accUser && a.accPass);
    if (normalized.length !== accounts.length) {
      throw fail(400, 'Có dòng tài khoản thiếu tên đăng nhập hoặc mật khẩu.');
    }
    const id = clean(productId) || newId('PRD');
    const pRef = db.doc(`products/${id}`);
    const sRef = db.doc(`secrets/${id}`);
    await db.runTransaction(async tx => {
      const [pSnap] = await Promise.all([tx.get(pRef), tx.get(sRef)]);
      const existing = pSnap.exists ? pSnap.data() : {};
      const soldCount = Number(existing.soldCount || 0);
      if (Number(existing.reservedCount || 0) > normalized.length) {
        throw fail(409, 'Số tài khoản mới nhỏ hơn số lượng đang được giữ cho đơn chuyển khoản.');
      }
      const at = existing.at || now();
      const hasThumbField = Object.prototype.hasOwnProperty.call(req.body || {}, 'thumb');
      const nextImgs = hasThumbField
        ? (thumb ? [clean(thumb)] : [])
        : Array.isArray(existing.imgs)
          ? existing.imgs
          : [];
      tx.set(pRef, {
        code: safeCode,
        name: safeName,
        category: safeCategory,
        price: nPrice,
        old: money(old),
        desc: clean(desc),
        imgs: nextImgs,
        feat: feat === true,
        vip: vip === true,
        hidden: hidden === true,
        stockCount: normalized.length,
        soldCount,
        status: normalized.length ? 'available' : 'sold',
        at,
        updatedAt: now()
      }, { merge: true });
      tx.set(sRef, { accounts: normalized, updatedAt: now() }, { merge: true });
    });
    await writeLog(req.user.email || req.user.uid, `${productId ? 'Cập nhật' : 'Tạo'} sản phẩm ${safeCode}`);
    res.json({ success: true, productId: id });
  } catch (e) {
    next(e);
  }
}

app.post('/api/admin/products', ...adminApi, saveAdminProduct);
app.put('/api/admin/products/:id', ...adminApi, (req, res, next) => {
  req.body = { ...(req.body || {}), productId: req.params.id };
  return saveAdminProduct(req, res, next);
});

app.get('/api/admin/products/:id/secrets', ...adminApi, async (req, res, next) => {
  try {
    const snap = await db.doc(`secrets/${clean(req.params.id)}`).get();
    res.json({ success: true, accounts: snap.exists ? (snap.get('accounts') || []) : [] });
  } catch (e) {
    next(e);
  }
});

app.delete('/api/admin/products/:id', ...adminApi, async (req, res, next) => {
  try {
    const id = clean(req.params.id);
    const relatedOrders = await db.collection('orders').where('item.id', '==', id).get();
    if (relatedOrders.docs.some(d => ['pending', 'verifying', 'paid', 'paid_unfulfilled', 'refund_pending'].includes(d.get('status')))) {
      throw fail(409, 'Không thể xóa sản phẩm đang có đơn chưa xử lý.');
    }
    const batch = db.batch();
    batch.delete(db.doc(`products/${id}`));
    batch.delete(db.doc(`secrets/${id}`));
    await batch.commit();
    await writeLog(req.user.email || req.user.uid, `Xóa sản phẩm ${id}`);
    res.json({ success: true });
  } catch (e) {
    next(e);
  }
});

app.post('/api/admin/users/:uid/role', ...adminApi, async (req, res, next) => {
  try {
    const uid = clean(req.params.uid);
    const makeAdmin = req.body?.admin === true;
    if (uid === req.user.uid) throw fail(400, 'Không thể tự thay đổi quyền của chính mình.');
    const target = await auth.getUser(uid);
    await auth.setCustomUserClaims(uid, { ...(target.customClaims || {}), admin: makeAdmin });
    if (!makeAdmin) await auth.revokeRefreshTokens(uid);
    await db.doc(`users/${uid}`).set({ role: makeAdmin ? 'admin' : 'user' }, { merge: true });
    await writeLog(req.user.email || req.user.uid, `Đổi quyền ${target.email || uid}: ${makeAdmin ? 'admin' : 'user'}`);
    res.json({ success: true });
  } catch (e) {
    next(e);
  }
});

app.post('/api/admin/users/:uid/lock', ...adminApi, async (req, res, next) => {
  try {
    const uid = clean(req.params.uid);
    const locked = req.body?.locked === true;
    if (uid === req.user.uid) throw fail(400, 'Không thể tự khóa tài khoản đang dùng.');
    await db.doc(`users/${uid}`).set({ locked }, { merge: true });
    if (locked) await auth.revokeRefreshTokens(uid);
    await writeLog(req.user.email || req.user.uid, `${locked ? 'Khóa' : 'Mở khóa'} tài khoản ${uid}`);
    res.json({ success: true });
  } catch (e) {
    next(e);
  }
});

app.get('/api/admin/sepay-unmatched', ...adminApi, async (req, res, next) => {
  try {
    const rawLimit = Number(req.query?.limit || 50);
    const maxLimit = Number.isSafeInteger(rawLimit) && rawLimit > 0 ? Math.min(rawLimit, 200) : 50;
    const snap = await db.collection('sepayEvents')
      .where('status', '==', 'unmatched')
      .limit(maxLimit)
      .get();
    const events = snap.docs
      .map(d => {
        const data = d.data() || {};
        return {
          id: d.id,
          transactionId: data.transactionId || d.id,
          gateway: data.gateway || '',
          accountNumber: data.accountNumber || '',
          content: data.content || '',
          transferAmount: money(data.transferAmount),
          referenceCode: data.referenceCode || '',
          transactionDate: data.transactionDate || '',
          paymentCode: data.paymentCode || '',
          reason: data.reason || '',
          receivedAt: Number(data.receivedAt || 0)
        };
      })
      .sort((a, b) => b.receivedAt - a.receivedAt);
    res.json({ success: true, events });
  } catch (e) {
    next(e);
  }
});

const BACKUP_COLLECTIONS = ['products', 'secrets', 'orders', 'topups', 'cardSecrets', 'usedTopupCards', 'users', 'adminLogs', 'balanceLogs', 'config', 'sepayEvents'];

app.get('/api/admin/backup', ...adminApi, async (req, res, next) => {
  try {
    const data = {
      exportedAt: new Date().toISOString(),
      projectId: process.env.FIREBASE_PROJECT_ID || serviceAccount.project_id,
      collections: {}
    };
    for (const name of BACKUP_COLLECTIONS) {
      const snap = await db.collection(name).get();
      data.collections[name] = snap.docs.map(d => ({ id: d.id, data: d.data() }));
    }
    res.json({ success: true, backup: data });
  } catch (e) {
    next(e);
  }
});

app.post('/api/admin/restore', ...adminApi, async (req, res, next) => {
  try {
    const backup = req.body?.backup;
    if (!backup || !backup.collections || typeof backup.collections !== 'object') throw fail(400, 'File backup không hợp lệ.');
    const allowed = new Set(BACKUP_COLLECTIONS);
    let batch = db.batch();
    let count = 0;
    let total = 0;
    for (const [name, docs] of Object.entries(backup.collections)) {
      if (!allowed.has(name) || !Array.isArray(docs)) continue;
      for (const item of docs) {
        if (!item || typeof item.id !== 'string' || !item.data || typeof item.data !== 'object') continue;
        batch.set(db.collection(name).doc(item.id), item.data, { merge: false });
        count++;
        total++;
        if (count >= 400) {
          await batch.commit();
          batch = db.batch();
          count = 0;
        }
      }
    }
    if (count) await batch.commit();
    await writeLog(req.user.email || req.user.uid, `Khôi phục backup (${total} bản ghi)`);
    res.json({
      success: true,
      restored: total,
      note: 'Dữ liệu được ghi đè theo ID trong file; bản ghi không có trong file không bị xóa.'
    });
  } catch (e) {
    next(e);
  }
});

app.post('/webhooks/sepay', webhookLimiter, async (req, res, next) => {
  try {
    const hmacSecret = process.env.SEPAY_WEBHOOK_SECRET || '';
    const apiKeySecret = process.env.SEPAY_API_KEY || '';
    const signature = req.get('x-sepay-signature') || '';
    const timestamp = Number(req.get('x-sepay-timestamp') || 0);
    const authHeader = req.get('authorization') || '';
    const suppliedApiKey = authHeader.startsWith('Apikey ') ? authHeader.slice(7).trim() : '';

    if (hmacSecret && signature && timestamp) {
      if (Math.abs(Math.floor(Date.now() / 1000) - timestamp) > 300) {
        throw fail(401, 'Webhook timestamp expired.');
      }
      const expectedSig = 'sha256=' + crypto
        .createHmac('sha256', hmacSecret)
        .update(`${timestamp}.${(req.rawBody || Buffer.alloc(0)).toString('utf8')}`)
        .digest('hex');
      const a = Buffer.from(signature);
      const b = Buffer.from(expectedSig);
      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
        throw fail(401, 'Invalid webhook signature.');
      }
    } else if (apiKeySecret) {
      if (
        !suppliedApiKey ||
        suppliedApiKey.length !== apiKeySecret.length ||
        !crypto.timingSafeEqual(Buffer.from(suppliedApiKey), Buffer.from(apiKeySecret))
      ) {
        throw fail(401, 'Unauthorized');
      }
    } else if (hmacSecret) {
      throw fail(401, 'Missing webhook signature headers.');
    }

    if (!process.env.BANK_ACCOUNT) throw fail(503, 'Bank account is not configured.');
    await releaseExpiredReservations();

    const p = req.body || {};
    console.log('[SEPAY] webhook received, id=%s type=%s', p.id, p.transferType);
    const transactionId = String(p.id ?? '').trim();
    if (!/^\d+$/.test(transactionId)) throw fail(400, 'Invalid transaction ID.');
    if (transactionId === '0' || p.transferType !== 'in') return res.status(200).json({ success: true });

    const amount = Number(p.transferAmount);
    if (!Number.isSafeInteger(amount) || amount <= 0) throw fail(400, 'Invalid amount.');

    const expectedAcc = normAcc(process.env.BANK_ACCOUNT);
    const matchedAcc = [p.accountNumber, p.subAccount].map(normAcc).some(acc => acc && acc === expectedAcc);
    if (!matchedAcc) {
      console.warn(
        '[SEPAY] Wrong bank account: webhook accountNumber=%s subAccount=%s, BANK_ACCOUNT env=%s',
        p.accountNumber,
        p.subAccount || '',
        process.env.BANK_ACCOUNT
      );
      throw fail(400, 'Wrong bank account.');
    }

    const findCode = v => (String(v || '').toUpperCase().match(/(?:TOP|ORD)[A-Z0-9]{16}/) || [])[0] || '';
    const paymentCode =
      [p.code, p.content, p.description].map(findCode).find(Boolean) ||
      [p.content, p.description].map(v => findCode(String(v || '').replace(/[^A-Za-z0-9]/g, ''))).find(Boolean) ||
      '';

    console.log(
      '[SEPAY] id=%s amount=%s acc=%s sub=%s code=%s content=%s => paymentCode=%s',
      transactionId,
      amount,
      p.accountNumber,
      p.subAccount || '',
      p.code || '',
      clean(p.content),
      paymentCode || '(none)'
    );

    const eventRef = db.doc(`sepayEvents/${transactionId}`);
    await db.runTransaction(async tx => {
      const seen = await tx.get(eventRef);
      if (seen.exists) return;

      const eventBase = {
        transactionId,
        gateway: clean(p.gateway),
        accountNumber: String(p.accountNumber || ''),
        content: clean(p.content),
        transferAmount: amount,
        referenceCode: clean(p.referenceCode),
        transactionDate: clean(p.transactionDate),
        receivedAt: now()
      };

      if (!paymentCode) {
        tx.create(eventRef, { ...eventBase, status: 'unmatched', reason: 'No payment code', payload: p });
        return;
      }

      if (paymentCode.startsWith('TOP')) {
        const topRef = db.doc(`topups/${paymentCode}`);
        const topSnap = await tx.get(topRef);
        if (
          !topSnap.exists ||
          topSnap.get('method') !== 'bank' ||
          topSnap.get('status') !== 'pending' ||
          money(topSnap.get('amount')) !== amount
        ) {
          tx.create(eventRef, {
            ...eventBase,
            status: 'unmatched',
            reason: 'Topup not found/status/amount mismatch',
            paymentCode,
            payload: p
          });
          return;
        }
        const t = topSnap.data();
        const userRef = db.doc(`users/${t.uid}`);
        const userSnap = await tx.get(userRef);
        if (!userSnap.exists) {
          tx.create(eventRef, { ...eventBase, status: 'unmatched', reason: 'User not found', paymentCode, payload: p });
          return;
        }
        const before = money(userSnap.get('balance'));
        const after = before + amount;
        tx.update(userRef, { balance: after, updatedAt: now() });
        tx.update(topRef, {
          status: 'approved',
          approvedAt: now(),
          sepayTransactionId: transactionId,
          referenceCode: clean(p.referenceCode)
        });
        tx.set(db.collection('balanceLogs').doc(`SEPAY_${transactionId}`), {
          uid: t.uid,
          email: t.email || '',
          at: now(),
          delta: amount,
          before,
          after,
          reason: `SePay topup ${paymentCode}`,
          actor: 'sepay-webhook'
        });
        tx.create(eventRef, { ...eventBase, status: 'processed', paymentCode, payload: p });
        return;
      }

      const orderRef = db.doc(`orders/${paymentCode}`);
      const orderSnap = await tx.get(orderRef);
      if (!orderSnap.exists || orderSnap.get('payMethod') !== 'bank' || money(orderSnap.get('total')) !== amount) {
        tx.create(eventRef, {
          ...eventBase,
          status: 'unmatched',
          reason: 'Order not found or amount mismatch',
          paymentCode,
          payload: p
        });
        return;
      }

      const order = orderSnap.data();
      if (['expired', 'cancelled'].includes(order.status) || Number(order.expiresAt || 0) <= now()) {
        if (order.reserved === true && order.item?.id) {
          const productRef = db.doc(`products/${order.item.id}`);
          const product = await tx.get(productRef);
          if (product.exists) {
            tx.update(productRef, {
              reservedCount: Math.max(0, Number(product.get('reservedCount') || 0) - 1),
              updatedAt: now()
            });
          }
        }
        tx.update(orderRef, {
          status: 'paid_unfulfilled',
          paidAt: now(),
          reserved: false,
          latePayment: true,
          fulfillmentStatus: 'late_payment_manual_review'
        });
        tx.create(eventRef, {
          ...eventBase,
          status: 'paid_unfulfilled',
          paymentCode,
          reason: 'Late payment after order hold ended',
          payload: p
        });
        return;
      }

      if (!['pending', 'verifying'].includes(order.status)) {
        tx.create(eventRef, {
          ...eventBase,
          status: 'unmatched',
          reason: `Order status ${order.status}`,
          paymentCode,
          payload: p
        });
        return;
      }

      order.status = 'paid';
      order.paidAt = now();
      const productId = order.item?.id;
      const productRef = db.doc(`products/${productId}`);
      const secretRef = db.doc(`secrets/${productId}`);
      const [productSnap, secretSnap] = await Promise.all([tx.get(productRef), tx.get(secretRef)]);
      const accounts = secretSnap.exists && Array.isArray(secretSnap.get('accounts')) ? [...secretSnap.get('accounts')] : [];
      if (!productSnap.exists || !accounts.length) {
        if (productSnap.exists && order.reserved === true) {
          tx.update(productRef, {
            reservedCount: Math.max(0, Number(productSnap.get('reservedCount') || 0) - 1),
            updatedAt: now()
          });
        }
        tx.update(orderRef, {
          status: 'paid_unfulfilled',
          paidAt: order.paidAt,
          reserved: false,
          fulfillmentStatus: 'stock_unavailable'
        });
        tx.create(eventRef, { ...eventBase, status: 'paid_unfulfilled', paymentCode, payload: p });
        return;
      }

      await deliverInTransaction(tx, orderRef, order, 'sepay-webhook');
      tx.create(eventRef, { ...eventBase, status: 'processed', paymentCode, payload: p });
    });

    res.status(200).json({ success: true });
  } catch (e) {
    next(e);
  }
});

app.use((err, req, res, next) => {
  const status = Number(err.status) || (err.code === 5 ? 404 : 500);
  if (status >= 500) console.error(err);
  else if (req.path.startsWith('/webhooks/')) console.warn('[WEBHOOK REJECTED]', status, err.message);
  res.status(status).json({
    success: false,
    error: status >= 500 ? 'Lỗi máy chủ. Vui lòng thử lại.' : err.message
  });
});

const port = Number(process.env.PORT || 10000);
app.listen(port, () => console.log(`ARUS STORE API listening on ${port}`));
