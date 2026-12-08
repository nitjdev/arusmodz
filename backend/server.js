import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import admin from 'firebase-admin';
import crypto from 'node:crypto';

if (!process.env.FIREBASE_SERVICE_ACCOUNT) console.warn('[CONFIG] Missing environment variable: FIREBASE_SERVICE_ACCOUNT');
if (!process.env.SEPAY_WEBHOOK_SECRET && !process.env.SEPAY_API_KEY) console.warn('[CONFIG] Configure SEPAY_WEBHOOK_SECRET (recommended) or SEPAY_API_KEY.');
if (!process.env.BANK_ACCOUNT) console.warn('[CONFIG] Missing environment variable: BANK_ACCOUNT');

let serviceAccount;
try {
  const raw = process.env.FIREBASE_SERVICE_ACCOUNT || '{}';
  serviceAccount = JSON.parse(raw);
  admin.initializeApp({ credential: admin.credential.cert(serviceAccount) });
} catch (e) {
  console.error('Firebase Admin initialization failed. Check FIREBASE_SERVICE_ACCOUNT JSON.', e.message);
  process.exit(1);
}

const db = admin.firestore();
const auth = admin.auth();
const app = express();
app.set('trust proxy', 1);
app.use(helmet({ crossOriginResourcePolicy: { policy: 'cross-origin' } }));
const allowedOrigins = (process.env.ALLOWED_ORIGINS || '*').split(',').map(s => s.trim()).filter(Boolean);
app.use(cors({ origin(origin, cb) {
  if (!origin || allowedOrigins.includes('*') || allowedOrigins.includes(origin)) return cb(null, true);
  return cb(new Error('Origin not allowed'));
} }));
app.use(express.json({ limit: '10mb', verify: (req, res, buf) => { req.rawBody = Buffer.from(buf); } }));

const now = () => Date.now();
const money = n => Number.isSafeInteger(Number(n)) && Number(n) >= 0 ? Number(n) : 0;
const parseAmount = val => {
  if (typeof val === 'number') return Number.isSafeInteger(val) && val > 0 ? val : 0;
  const digits = String(val ?? '').replace(/[^\d-]/g, '');
  const n = Number(digits);
  return Number.isSafeInteger(n) && n > 0 ? n : 0;
};
const normAcc = s => String(s ?? '').replace(/[^A-Za-z0-9]/g, '').toUpperCase();
const isSameAccount = (receivedAcc, configuredAcc) => {
  const a = normAcc(receivedAcc);
  const b = normAcc(configuredAcc);
  if (!a || !b) return false;
  return a === b || a.endsWith(b) || b.endsWith(a);
};
const clean = s => String(s ?? '').trim().slice(0, 300);
const newId = prefix => `${prefix}${Date.now().toString(36).toUpperCase()}${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
const fail = (status, message) => Object.assign(new Error(message), { status });

async function requireUser(req, res, next) {
  try {
    const header = req.get('authorization') || '';
    const match = header.match(/^Bearer\s+(.+)$/i);
    if (!match) throw fail(401, 'Bạn cần đăng nhập.');
    req.user = await auth.verifyIdToken(match[1], true);
    const profile = await db.doc(`users/${req.user.uid}`).get();
    if (profile.exists && profile.get('locked') === true) throw fail(403, 'Tài khoản đang bị khóa.');
    next();
  } catch (e) { next(e.status ? e : fail(401, 'Phiên đăng nhập không hợp lệ hoặc đã hết hạn.')); }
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
      const orderRef = docSnap.ref, current = await tx.get(orderRef);
      if (!current.exists || current.get('status') !== 'pending' || Number(current.get('expiresAt') || 0) > now()) return;
      const order = current.data();
      if (order.payMethod === 'bank' && order.item?.id) {
        const productRef = db.doc(`products/${order.item.id}`), productSnap = await tx.get(productRef);
        if (productSnap.exists) tx.update(productRef, { reservedCount: Math.max(0, Number(productSnap.get('reservedCount') || 0) - 1), updatedAt: now() });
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
  const secret = { accUser: clean(picked.accUser), accPass: clean(picked.accPass), accNote: clean(picked.accNote) };
  tx.set(secretRef, { accounts, updatedAt: now() }, { merge: true });
  tx.update(productRef, {
    stockCount: accounts.length,
    reservedCount: order.reserved === true ? Math.max(0, Number(p.reservedCount || 0) - 1) : Number(p.reservedCount || 0),
    soldCount: Number(p.soldCount || 0) + 1,
    status: accounts.length ? 'available' : 'sold',
    updatedAt: now()
  });
  tx.update(orderRef, {
    status: 'done', paidAt: order.paidAt || now(), doneAt: now(),
    autoDelivered: true, deliveryVia: via, secret
  });
  return secret;
}

app.get('/health', async (req, res, next) => {
  try {
    await releaseExpiredReservations();
    res.json({ ok: true, service: 'arus-store-api', time: new Date().toISOString() });
  } catch (e) { next(e); }
});

app.get('/api/admin/sepay-events', ...adminApi, async (req, res, next) => {
  try {
    const snap = await db.collection('sepayEvents').orderBy('receivedAt', 'desc').limit(50).get();
    res.json({ success: true, events: snap.docs.map(d => ({ id: d.id, ...d.data() })) });
  } catch (e) { next(e); }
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
      const secret = { accUser: clean(picked.accUser), accPass: clean(picked.accPass), accNote: clean(picked.accNote) };
      const after = balance - price;
      const at = now();
      order = { id: orderRef.id, uid: req.user.uid, email: req.user.email || '', userName: clean(uSnap.get('name')), at,
        item: { id: productId, code: clean(p.code), name: clean(p.name), category: clean(p.category), price },
        total: price, payMethod: 'wallet', status: 'done', paidAt: at, doneAt: at,
        autoDelivered: true, deliveryVia: 'wallet-api', secret };
      tx.update(userRef, { balance: after, updatedAt: at });
      tx.set(db.collection('balanceLogs').doc(newId('BAL')), { uid: req.user.uid, email: req.user.email || '', at,
        delta: -price, before: balance, after, reason: `Thanh toán đơn ${orderRef.id}`, actor: 'system' });
      tx.set(db.collection('secrets').doc(productId), { accounts, updatedAt: at }, { merge: true });
      tx.update(productRef, { stockCount: accounts.length, soldCount: Number(p.soldCount || 0) + 1,
        status: accounts.length ? 'available' : 'sold', updatedAt: at });
      tx.create(orderRef, order);
    });
    res.json({ success: true, orderId: order.id });
  } catch (e) { next(e); }
});

app.post('/api/orders/bank', ...userApi, async (req, res, next) => {
  try {
    const productId = clean(req.body?.productId);
    if (!productId) throw fail(400, 'Thiếu productId.');
    if (!process.env.BANK_ACCOUNT) throw fail(503, 'Chưa cấu hình tài khoản ngân hàng trên backend.');
    const cfg = await db.doc('config/main').get();
    if (!isSameAccount(cfg.get('bankAcc'), process.env.BANK_ACCOUNT)) throw fail(503, 'Tài khoản ngân hàng trong cấu hình website không khớp backend.');
    await releaseExpiredReservations();
    const id = newId('ORD'), orderRef = db.doc(`orders/${id}`), productRef = db.doc(`products/${productId}`), userRef = db.doc(`users/${req.user.uid}`);
    let order;
    await db.runTransaction(async tx => {
      const [pSnap, userSnap] = await Promise.all([tx.get(productRef), tx.get(userRef)]);
      if (!pSnap.exists || pSnap.get('hidden') === true) throw fail(404, 'Sản phẩm không tồn tại.');
      const p = pSnap.data(), available = money(p.stockCount) - money(p.reservedCount);
      if (available <= 0 || !money(p.price)) throw fail(409, 'Sản phẩm đã hết hàng.');
      const at = now();
      order = { id, uid: req.user.uid, email: req.user.email || '', userName: clean(userSnap.get('name')),
        at, expiresAt: at + 30 * 60 * 1000, reserved: true,
        item: { id: productId, code: clean(p.code), name: clean(p.name), category: clean(p.category), price: money(p.price) },
        total: money(p.price), payMethod: 'bank', status: 'pending', secret: null, paymentMemo: id };
      tx.update(productRef, { reservedCount: money(p.reservedCount) + 1, updatedAt: at });
      tx.create(orderRef, order);
    });
    res.json({ success: true, orderId: id });
  } catch (e) { next(e); }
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
        const productRef = db.doc(`products/${order.item.id}`), product = await tx.get(productRef);
        if (product.exists) tx.update(productRef, { reservedCount: Math.max(0, Number(product.get('reservedCount') || 0) - 1), updatedAt: now() });
      }
      tx.update(ref, { status: 'cancelled', cancelledAt: now(), reserved: false, cancelReason: 'Khách hàng hủy' });
    });
    res.json({ success: true });
  } catch (e) { next(e); }
});

app.post('/api/topups/bank', ...userApi, async (req, res, next) => {
  try {
    const amount = Number(req.body?.amount);
    if (!Number.isSafeInteger(amount) || amount < 10000 || amount > 50000000) throw fail(400, 'Số tiền nạp phải từ 10.000đ đến 50.000.000đ.');
    if (!process.env.BANK_ACCOUNT) throw fail(503, 'Chưa cấu hình tài khoản ngân hàng trên backend.');
    const cfg = await db.doc('config/main').get();
    if (!isSameAccount(cfg.get('bankAcc'), process.env.BANK_ACCOUNT)) throw fail(503, 'Tài khoản ngân hàng trong cấu hình website không khớp backend.');
    const id = newId('TOP');
    const u = await db.doc(`users/${req.user.uid}`).get();
    await db.doc(`topups/${id}`).create({ id, uid: req.user.uid, email: req.user.email || '', userName: clean(u.get('name')),
      at: now(), amount, receiveAmount: amount, method: 'bank', memo: id, status: 'pending' });
    res.json({ success: true, topupId: id });
  } catch (e) { next(e); }
});

app.post('/api/topups/card', ...userApi, async (req, res, next) => {
  try {
    const telcos = ['Viettel', 'Mobifone', 'Vinaphone', 'Vietnamobile', 'Garena'];
    const denoms = [10000, 20000, 50000, 100000, 200000, 500000];
    const telco = clean(req.body?.telco), amount = Number(req.body?.amount);
    const serial = clean(req.body?.serial), pin = clean(req.body?.pin);
    if (!telcos.includes(telco) || !denoms.includes(amount) || serial.length < 6 || serial.length > 30 || pin.length < 6 || pin.length > 30) throw fail(400, 'Thông tin thẻ không hợp lệ.');
    const cfg = await db.doc('config/main').get();
    const discount = Math.min(90, Math.max(0, Number(cfg.get('cardDiscount') ?? 20)));
    const id = newId('TOP'), u = await db.doc(`users/${req.user.uid}`).get(), recv = Math.round(amount * (100 - discount) / 100);
    const batch = db.batch();
    batch.create(db.doc(`topups/${id}`), { id, uid: req.user.uid, email: req.user.email || '', userName: clean(u.get('name')),
      at: now(), amount, receiveAmount: recv, method: 'card', telco, memo: `${telco}-${id}`, status: 'pending' });
    batch.create(db.doc(`cardSecrets/${id}`), { serial, pin, createdAt: now() });
    await batch.commit();
    res.json({ success: true, topupId: id, receiveAmount: recv });
  } catch (e) { next(e); }
});

app.get('/api/admin/topups/:id/card', ...adminApi, async (req, res, next) => {
  try {
    const id = clean(req.params.id);
    const [t, c] = await Promise.all([db.doc(`topups/${id}`).get(), db.doc(`cardSecrets/${id}`).get()]);
    if (!t.exists || t.get('method') !== 'card') throw fail(404, 'Không tìm thấy dữ liệu thẻ.');
    let card = c.exists ? c.data() : { serial: t.get('serial'), pin: t.get('pin') };
    if (!c.exists && card.serial && card.pin) {
      await db.doc(`cardSecrets/${id}`).set({ serial: card.serial, pin: card.pin, migratedAt: now() });
      await db.doc(`topups/${id}`).update({ serial: admin.firestore.FieldValue.delete(), pin: admin.firestore.FieldValue.delete() });
    }
    if (!card.serial || !card.pin) throw fail(404, 'Dữ liệu thẻ đã được xóa hoặc chưa được lưu.');
    res.json({ success: true, telco: t.get('telco'), amount: t.get('amount'), serial: card.serial, pin: card.pin });
  } catch (e) { next(e); }
});

app.post('/api/admin/topups/:id/approve', ...adminApi, async (req, res, next) => {
  try {
    const id = clean(req.params.id), topRef = db.doc(`topups/${id}`);
    await db.runTransaction(async tx => {
      const tSnap = await tx.get(topRef);
      if (!tSnap.exists) throw fail(404, 'Không tìm thấy lệnh nạp.');
      const t = tSnap.data();
      if (t.status === 'approved') return;
      if (!['pending', 'verifying'].includes(t.status)) throw fail(409, 'Lệnh nạp không ở trạng thái chờ duyệt.');
      if (t.method === 'bank') throw fail(409, 'Lệnh chuyển khoản được cộng tiền tự động qua SePay webhook.');
      const userRef = db.doc(`users/${t.uid}`), uSnap = await tx.get(userRef);
      if (!uSnap.exists) throw fail(404, 'Không tìm thấy người dùng.');
      const before = money(uSnap.get('balance')), receive = money(t.receiveAmount ?? t.amount), after = before + receive;
      tx.update(userRef, { balance: after, updatedAt: now() });
      tx.update(topRef, { status: 'approved', approvedAt: now(), adminNote: `+${receive}đ`, serial: admin.firestore.FieldValue.delete(), pin: admin.firestore.FieldValue.delete() });
      tx.set(db.collection('balanceLogs').doc(newId('BAL')), { uid: t.uid, email: t.email || '', at: now(), delta: receive,
        before, after, reason: `Duyệt nạp thẻ ${id}`, actor: req.user.email || req.user.uid });
      tx.delete(db.doc(`cardSecrets/${id}`));
    });
    await writeLog(req.user.email || req.user.uid, `Duyệt nạp thẻ ${id}`);
    res.json({ success: true });
  } catch (e) { next(e); }
});
app.post('/api/admin/topups/:id/reject', ...adminApi, async (req, res, next) => {
  try {
    const id = clean(req.params.id), note = clean(req.body?.note || 'Từ chối');
    await db.runTransaction(async tx => {
      const ref = db.doc(`topups/${id}`), snap = await tx.get(ref);
      if (!snap.exists) throw fail(404, 'Không tìm thấy lệnh nạp.');
      if (!['pending', 'verifying'].includes(snap.get('status'))) throw fail(409, 'Lệnh nạp đã được xử lý.');
      tx.update(ref, { status: 'rejected', adminNote: note, rejectedAt: now(), serial: admin.firestore.FieldValue.delete(), pin: admin.firestore.FieldValue.delete() });
      tx.delete(db.doc(`cardSecrets/${id}`));
    });
    await writeLog(req.user.email || req.user.uid, `Từ chối nạp ${id}: ${note}`);
    res.json({ success: true });
  } catch (e) { next(e); }
});

app.post('/api/admin/orders/:id/confirm-deliver', ...adminApi, async (req, res, next) => {
  try {
    const id = clean(req.params.id), ref = db.doc(`orders/${id}`);
    await db.runTransaction(async tx => {
      const snap = await tx.get(ref);
      if (!snap.exists) throw fail(404, 'Không tìm thấy đơn.');
      const order = snap.data();
      if (order.status === 'done') return;
      if (!['pending', 'verifying', 'paid'].includes(order.status) || order.payMethod !== 'bank') throw fail(409, 'Chỉ xác nhận thủ công đơn chuyển khoản đang chờ.');
      if (order.status !== 'paid') { order.status = 'paid'; order.paidAt = now(); order.manualPaymentCheck = true; }
      const productRef = db.doc(`products/${order.item?.id}`), secretRef = db.doc(`secrets/${order.item?.id}`);
      const [product, secret] = await Promise.all([tx.get(productRef), tx.get(secretRef)]);
      const accounts = secret.exists && Array.isArray(secret.get('accounts')) ? secret.get('accounts') : [];
      if (!product.exists || !accounts.length) {
        if (product.exists && order.reserved === true) tx.update(productRef, { reservedCount: Math.max(0, Number(product.get('reservedCount') || 0) - 1), updatedAt: now() });
        tx.update(ref, { status: 'paid_unfulfilled', paidAt: order.paidAt, reserved: false, manualPaymentCheck: true, fulfillmentStatus: 'stock_unavailable' });
        return;
      }
      await deliverInTransaction(tx, ref, order, 'admin-confirmed');
    });
    await writeLog(req.user.email || req.user.uid, `Xác nhận và giao đơn ${id}`);
    res.json({ success: true });
  } catch (e) { next(e); }
});
app.post('/api/admin/orders/:id/deliver', ...adminApi, async (req, res, next) => {
  try {
    const id = clean(req.params.id), ref = db.doc(`orders/${id}`);
    await db.runTransaction(async tx => {
      const snap = await tx.get(ref);
      if (!snap.exists) throw fail(404, 'Không tìm thấy đơn.');
      if (!['paid', 'paid_unfulfilled'].includes(snap.get('status'))) throw fail(409, 'Chỉ giao đơn đã thanh toán.');
      await deliverInTransaction(tx, ref, snap.data(), 'admin');
    });
    await writeLog(req.user.email || req.user.uid, `Giao đơn ${id}`);
    res.json({ success: true });
  } catch (e) { next(e); }
});
app.post('/api/admin/orders/:id/cancel', ...adminApi, async (req, res, next) => {
  try {
    const id = clean(req.params.id), refund = req.body?.refund === true, ref = db.doc(`orders/${id}`);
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
        if (o.status !== 'done' || o.payMethod !== 'wallet') throw fail(409, 'Chỉ tự hoàn ví cho đơn đã giao bằng ví. Đơn chuyển khoản đã thu tiền cần đối soát hoàn ngân hàng thủ công.');
        const userRef = db.doc(`users/${o.uid}`), u = await tx.get(userRef);
        if (!u.exists) throw fail(404, 'Không tìm thấy người dùng.');
        const before = money(u.get('balance')), amount = money(o.total), after = before + amount;
        tx.update(userRef, { balance: after, updatedAt: now() });
        tx.update(ref, { status: 'refunded', refundedAt: now(), refundMethod: 'wallet' });
        tx.set(db.collection('balanceLogs').doc(newId('BAL')), { uid: o.uid, email: o.email || '', at: now(), delta: amount,
          before, after, reason: `Hoàn tiền đơn ${id}`, actor: req.user.email || req.user.uid });
      } else {
        if (!['pending', 'verifying'].includes(o.status)) throw fail(409, 'Chỉ hủy đơn chưa thanh toán.');
        if (o.payMethod === 'bank' && o.item?.id && o.reserved === true) {
          const productRef = db.doc(`products/${o.item.id}`), product = await tx.get(productRef);
          if (product.exists) tx.update(productRef, { reservedCount: Math.max(0, Number(product.get('reservedCount') || 0) - 1), updatedAt: now() });
        }
        tx.update(ref, { status: 'cancelled', cancelledAt: now(), reserved: false });
      }
    });
    await writeLog(req.user.email || req.user.uid, `${refund ? 'Hoàn ví' : 'Hủy'} đơn ${id}`);
    res.json({ success: true, refundPending });
  } catch (e) { next(e); }
});
app.post('/api/admin/orders/:id/refund-bank-confirm', ...adminApi, async (req, res, next) => {
  try {
    const id = clean(req.params.id), referenceCode = clean(req.body?.referenceCode);
    if (!referenceCode) throw fail(400, 'Nhập mã tham chiếu giao dịch hoàn ngân hàng.');
    const ref = db.doc(`orders/${id}`);
    await db.runTransaction(async tx => {
      const snap = await tx.get(ref);
      if (!snap.exists || snap.get('status') !== 'refund_pending' || snap.get('payMethod') !== 'bank') throw fail(409, 'Đơn không ở trạng thái chờ hoàn ngân hàng.');
      tx.update(ref, { status: 'refunded', refundedAt: now(), refundMethod: 'bank_manual', refundReferenceCode: referenceCode });
    });
    await writeLog(req.user.email || req.user.uid, `Xác nhận hoàn ngân hàng đơn ${id}`, { referenceCode });
    res.json({ success: true });
  } catch (e) { next(e); }
});

app.post('/api/admin/balance', ...adminApi, async (req, res, next) => {
  try {
    const uid = clean(req.body?.uid), delta = Number(req.body?.delta), reason = clean(req.body?.reason || 'Admin điều chỉnh');
    if (!uid || !Number.isSafeInteger(delta) || delta === 0) throw fail(400, 'Số tiền điều chỉnh không hợp lệ.');
    await db.runTransaction(async tx => {
      const ref = db.doc(`users/${uid}`), snap = await tx.get(ref);
      if (!snap.exists) throw fail(404, 'Không tìm thấy người dùng.');
      const before = money(snap.get('balance')), after = before + delta;
      if (after < 0) throw fail(409, 'Số dư không thể âm.');
      tx.update(ref, { balance: after, updatedAt: now() });
      tx.set(db.collection('balanceLogs').doc(newId('BAL')), { uid, email: snap.get('email') || '', at: now(), delta, before, after, reason, actor: req.user.email || req.user.uid });
    });
    await writeLog(req.user.email || req.user.uid, `Điều chỉnh số dư ${uid}: ${delta}`);
    res.json({ success: true });
  } catch (e) { next(e); }
});

app.post('/api/admin/products', ...adminApi, async (req, res, next) => {
  try {
    const { productId, code, name, category, price, old, desc, thumb, feat, vip, hidden, accounts } = req.body || {};
    const safeCode = clean(code), safeName = clean(name), safeCategory = clean(category), nPrice = Number(price);
    if (!safeCode || !safeName || !safeCategory || !Number.isSafeInteger(nPrice) || nPrice < 1000) throw fail(400, 'Thông tin sản phẩm không hợp lệ.');
    if (!Array.isArray(accounts) || accounts.length > 5000) throw fail(400, 'Danh sách tài khoản không hợp lệ.');
    const normalized = accounts.map(a => ({ accUser: clean(a.accUser), accPass: clean(a.accPass), accNote: clean(a.accNote) })).filter(a => a.accUser && a.accPass);
    if (normalized.length !== accounts.length) throw fail(400, 'Có dòng tài khoản thiếu tên đăng nhập hoặc mật khẩu.');
    const id = clean(productId) || newId('PRD'), pRef = db.doc(`products/${id}`), sRef = db.doc(`secrets/${id}`);
    await db.runTransaction(async tx => {
      const [pSnap, sSnap] = await Promise.all([tx.get(pRef), tx.get(sRef)]);
      const existing = pSnap.exists ? pSnap.data() : {};
      const soldCount = Number(existing.soldCount || 0);
      if (Number(existing.reservedCount || 0) > normalized.length) throw fail(409, 'Số tài khoản mới nhỏ hơn số lượng đang được giữ cho đơn chuyển khoản.');
      const at = existing.at || now();
      tx.set(pRef, { code: safeCode, name: safeName, category: safeCategory, price: nPrice,
        old: money(old), desc: clean(desc), imgs: thumb ? [clean(thumb)] : [], feat: feat === true,
        vip: vip === true, hidden: hidden === true, stockCount: normalized.length,
        soldCount, status: normalized.length ? 'available' : 'sold', at, updatedAt: now() }, { merge: true });
      tx.set(sRef, { accounts: normalized, updatedAt: now() }, { merge: true });
    });
    await writeLog(req.user.email || req.user.uid, `${productId ? 'Cập nhật' : 'Tạo'} sản phẩm ${safeCode}`);
    res.json({ success: true, productId: id });
  } catch (e) { next(e); }
});
app.get('/api/admin/products/:id/secrets', ...adminApi, async (req, res, next) => {
  try {
    const snap = await db.doc(`secrets/${clean(req.params.id)}`).get();
    res.json({ success: true, accounts: snap.exists ? (snap.get('accounts') || []) : [] });
  } catch (e) { next(e); }
});
app.delete('/api/admin/products/:id', ...adminApi, async (req, res, next) => {
  try {
    const id = clean(req.params.id);
    const relatedOrders = await db.collection('orders').where('item.id', '==', id).get();
    if (relatedOrders.docs.some(d => ['pending', 'verifying', 'paid', 'paid_unfulfilled', 'refund_pending'].includes(d.get('status')))) throw fail(409, 'Không thể xóa sản phẩm đang có đơn chưa xử lý.');
    const batch = db.batch();
    batch.delete(db.doc(`products/${id}`)); batch.delete(db.doc(`secrets/${id}`));
    await batch.commit();
    await writeLog(req.user.email || req.user.uid, `Xóa sản phẩm ${id}`);
    res.json({ success: true });
  } catch (e) { next(e); }
});
app.post('/api/admin/users/:uid/role', ...adminApi, async (req, res, next) => {
  try {
    const uid = clean(req.params.uid), makeAdmin = req.body?.admin === true;
    if (uid === req.user.uid) throw fail(400, 'Không thể tự thay đổi quyền của chính mình.');
    const target = await auth.getUser(uid);
    await auth.setCustomUserClaims(uid, { ...(target.customClaims || {}), admin: makeAdmin });
    if (!makeAdmin) await auth.revokeRefreshTokens(uid);
    await db.doc(`users/${uid}`).set({ role: makeAdmin ? 'admin' : 'user' }, { merge: true });
    await writeLog(req.user.email || req.user.uid, `Đổi quyền ${target.email || uid}: ${makeAdmin ? 'admin' : 'user'}`);
    res.json({ success: true });
  } catch (e) { next(e); }
});
app.post('/api/admin/users/:uid/lock', ...adminApi, async (req, res, next) => {
  try {
    const uid = clean(req.params.uid), locked = req.body?.locked === true;
    if (uid === req.user.uid) throw fail(400, 'Không thể tự khóa tài khoản đang dùng.');
    await db.doc(`users/${uid}`).set({ locked }, { merge: true });
    if (locked) await auth.revokeRefreshTokens(uid);
    await writeLog(req.user.email || req.user.uid, `${locked ? 'Khóa' : 'Mở khóa'} tài khoản ${uid}`);
    res.json({ success: true });
  } catch (e) { next(e); }
});

const BACKUP_COLLECTIONS = ['products', 'secrets', 'orders', 'topups', 'cardSecrets', 'users', 'adminLogs', 'balanceLogs', 'config', 'sepayEvents'];
app.get('/api/admin/backup', ...adminApi, async (req, res, next) => {
  try {
    const data = { exportedAt: new Date().toISOString(), projectId: process.env.FIREBASE_PROJECT_ID || serviceAccount.project_id, collections: {} };
    for (const name of BACKUP_COLLECTIONS) {
      const snap = await db.collection(name).get();
      data.collections[name] = snap.docs.map(d => ({ id: d.id, data: d.data() }));
    }
    res.json({ success: true, backup: data });
  } catch (e) { next(e); }
});
app.post('/api/admin/restore', ...adminApi, async (req, res, next) => {
  try {
    const backup = req.body?.backup;
    if (!backup || !backup.collections || typeof backup.collections !== 'object') throw fail(400, 'File backup không hợp lệ.');
    const allowed = new Set(BACKUP_COLLECTIONS);
    let batch = db.batch(), count = 0, total = 0;
    for (const [name, docs] of Object.entries(backup.collections)) {
      if (!allowed.has(name) || !Array.isArray(docs)) continue;
      for (const item of docs) {
        if (!item || typeof item.id !== 'string' || !item.data || typeof item.data !== 'object') continue;
        batch.set(db.collection(name).doc(item.id), item.data, { merge: false });
        count++; total++;
        if (count >= 400) { await batch.commit(); batch = db.batch(); count = 0; }
      }
    }
    if (count) await batch.commit();
    await writeLog(req.user.email || req.user.uid, `Khôi phục backup (${total} bản ghi)`);
    res.json({ success: true, restored: total, note: 'Dữ liệu được ghi đè theo ID trong file; bản ghi không có trong file không bị xóa.' });
  } catch (e) { next(e); }
});

app.post('/webhooks/sepay', async (req, res, next) => {
  try {
    const hmacSecret = process.env.SEPAY_WEBHOOK_SECRET || '';
    if (hmacSecret) {
      const signature = req.get('x-sepay-signature') || '';
      const timestamp = Number(req.get('x-sepay-timestamp') || 0);
      if (!timestamp || Math.abs(Math.floor(Date.now() / 1000) - timestamp) > 300) throw fail(401, 'Webhook timestamp expired.');
      const expected = 'sha256=' + crypto.createHmac('sha256', hmacSecret).update(`${timestamp}.${(req.rawBody || Buffer.alloc(0)).toString('utf8')}`).digest('hex');
      const a = Buffer.from(signature), b = Buffer.from(expected);
      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) throw fail(401, 'Invalid webhook signature.');
    } else {
      const expected = process.env.SEPAY_API_KEY || '';
      const actual = req.get('authorization') || '';
      const supplied = actual.startsWith('Apikey ') ? actual.slice(7).trim() : actual.trim();
      if (!expected || !supplied || supplied.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(supplied), Buffer.from(expected))) throw fail(401, 'Unauthorized');
    }
    if (!process.env.BANK_ACCOUNT) throw fail(503, 'Bank account is not configured.');
    await releaseExpiredReservations();
    const p = req.body || {};
    const transactionId = String(p.id ?? '').trim();
    if (!/^\d+$/.test(transactionId)) throw fail(400, 'Invalid transaction ID.');
    if (transactionId === '0' || p.transferType !== 'in') return res.status(200).json({ success: true });
    const amount = parseAmount(p.transferAmount);
    if (!amount) throw fail(400, 'Invalid amount.');
    if (!isSameAccount(p.accountNumber, process.env.BANK_ACCOUNT)) throw fail(400, 'Wrong bank account.');
    const rawMemo = `${p.code || ''} ${p.content || ''} ${p.description || ''}`.toUpperCase();
    const match = rawMemo.match(/(TOP[A-Z0-9]+|ORD[A-Z0-9]+)/);
    const paymentCode = match?.[1] || '';
    const eventRef = db.doc(`sepayEvents/${transactionId}`);
    await db.runTransaction(async tx => {
      const seen = await tx.get(eventRef);
      if (seen.exists) return;
      const eventBase = { transactionId, gateway: clean(p.gateway), accountNumber: String(p.accountNumber || ''),
        content: clean(p.content), transferAmount: amount, referenceCode: clean(p.referenceCode),
        transactionDate: clean(p.transactionDate), receivedAt: now() };
      if (!paymentCode) {
        tx.create(eventRef, { ...eventBase, status: 'unmatched', reason: 'No payment code', payload: p });
        return;
      }
      if (paymentCode.startsWith('TOP')) {
        const topRef = db.doc(`topups/${paymentCode}`), topSnap = await tx.get(topRef);
        if (!topSnap.exists) {
          tx.create(eventRef, { ...eventBase, status: 'unmatched', reason: 'Topup not found', paymentCode, payload: p });
          return;
        }
        const t = topSnap.data();
        if (t.method !== 'bank' || t.status !== 'pending') {
          tx.create(eventRef, { ...eventBase, status: 'unmatched', reason: `Topup status/method (${t.method}/${t.status})`, paymentCode, payload: p });
          return;
        }
        if (money(t.amount) !== amount) {
          tx.create(eventRef, { ...eventBase, status: 'unmatched', reason: `Amount mismatch: got ${amount}, expected ${money(t.amount)}`, paymentCode, payload: p });
          return;
        }
        const userRef = db.doc(`users/${t.uid}`), userSnap = await tx.get(userRef);
        if (!userSnap.exists) {
          tx.create(eventRef, { ...eventBase, status: 'unmatched', reason: 'User not found', paymentCode, payload: p });
          return;
        }
        const receive = money(t.receiveAmount ?? t.amount);
        const before = money(userSnap.get('balance')), after = before + receive;
        tx.update(userRef, { balance: after, updatedAt: now() });
        tx.update(topRef, { status: 'approved', approvedAt: now(), sepayTransactionId: transactionId, referenceCode: clean(p.referenceCode), adminNote: 'Tự động qua SePay' });
        tx.set(db.collection('balanceLogs').doc(`SEPAY_${transactionId}`), { uid: t.uid, email: t.email || '', at: now(), delta: receive, before, after, reason: `SePay topup ${paymentCode}`, actor: 'sepay-webhook' });
        tx.create(eventRef, { ...eventBase, status: 'processed', paymentCode, payload: p });
        return;
      }
      const orderRef = db.doc(`orders/${paymentCode}`), orderSnap = await tx.get(orderRef);
      if (!orderSnap.exists || orderSnap.get('payMethod') !== 'bank' || money(orderSnap.get('total')) !== amount) {
        tx.create(eventRef, { ...eventBase, status: 'unmatched', reason: 'Order not found or amount mismatch', paymentCode, payload: p });
        return;
      }
      const order = orderSnap.data();
      if (['expired', 'cancelled'].includes(order.status) || Number(order.expiresAt || 0) <= now()) {
        if (order.reserved === true && order.item?.id) {
          const productRef = db.doc(`products/${order.item.id}`), product = await tx.get(productRef);
          if (product.exists) tx.update(productRef, { reservedCount: Math.max(0, Number(product.get('reservedCount') || 0) - 1), updatedAt: now() });
        }
        tx.update(orderRef, { status: 'paid_unfulfilled', paidAt: now(), reserved: false, latePayment: true, fulfillmentStatus: 'late_payment_manual_review' });
        tx.create(eventRef, { ...eventBase, status: 'paid_unfulfilled', paymentCode, reason: 'Late payment after order hold ended', payload: p });
        return;
      }
      if (!['pending', 'verifying'].includes(order.status)) {
        tx.create(eventRef, { ...eventBase, status: 'unmatched', reason: `Order status ${order.status}`, paymentCode, payload: p });
        return;
      }
      order.status = 'paid'; order.paidAt = now();
      const productId = order.item?.id, productRef = db.doc(`products/${productId}`), secretRef = db.doc(`secrets/${productId}`);
      const [productSnap, secretSnap] = await Promise.all([tx.get(productRef), tx.get(secretRef)]);
      const accounts = secretSnap.exists && Array.isArray(secretSnap.get('accounts')) ? [...secretSnap.get('accounts')] : [];
      if (!productSnap.exists || !accounts.length) {
        if (productSnap.exists && order.reserved === true) tx.update(productRef, { reservedCount: Math.max(0, Number(productSnap.get('reservedCount') || 0) - 1), updatedAt: now() });
        tx.update(orderRef, { status: 'paid_unfulfilled', paidAt: order.paidAt, reserved: false, fulfillmentStatus: 'stock_unavailable' });
        tx.create(eventRef, { ...eventBase, status: 'paid_unfulfilled', paymentCode, payload: p });
        return;
      }
      await deliverInTransaction(tx, orderRef, order, 'sepay-webhook');
      tx.create(eventRef, { ...eventBase, status: 'processed', paymentCode, payload: p });
    });
    res.status(200).json({ success: true });
  } catch (e) { next(e); }
});

app.use((err, req, res, next) => {
  const status = Number(err.status) || (err.code === 5 ? 404 : 500);
  if (status >= 500) console.error(err);
  res.status(status).json({ success: false, error: status >= 500 ? 'Lỗi máy chủ. Vui lòng thử lại.' : err.message });
});

const port = Number(process.env.PORT || 10000);
app.listen(port, () => console.log(`ARUS STORE API listening on ${port}`));
```[cite: 8]

---

### 2. Bản vá cho `index.html` (tránh xoay tròn & tự cập nhật khi SePay cộng tiền)

Thay thế các hàm liên quan tới request API, modal QR nạp tiền, nút bấm thanh toán và cột duyệt của bảng **Nạp tiền** trong `index.html` bằng đoạn sau (hoặc dùng bản `index.html` đầy đủ bên dưới nếu bạn muốn):

```javascript
let TOPUP_QR_UNSUB = null;
function stopTopupQrWatch() {
  if (typeof TOPUP_QR_UNSUB === "function") {
    try { TOPUP_QR_UNSUB(); } catch {}
    TOPUP_QR_UNSUB = null;
  }
}

async function apiRequest(path, options = {}) {
  requireFirebase();
  if (!API_BASE_URL || API_BASE_URL.includes("YOUR-ARUS-API")) {
    throw new Error("Chưa cấu hình API_BASE_URL. Hãy deploy backend rồi dán URL vào file HTML.");
  }
  const user = window.FB.auth.currentUser;
  if (!user) throw new Error("Vui lòng đăng nhập.");
  const token = await user.getIdToken();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 65000);
  try {
    const response = await fetch(`${API_BASE_URL}${path}`, {
      method: options.method || "GET",
      headers: {
        "Content-Type": "application/json",
        "Authorization": `Bearer ${token}`,
        ...(options.headers || {})
      },
      body: options.body === undefined ? undefined : JSON.stringify(options.body),
      signal: controller.signal
    });
    let data = {};
    try { data = await response.json(); } catch {}
    if (!response.ok || data.success === false) {
      throw new Error(data.error || `API lỗi (${response.status})`);
    }
    return data;
  } catch (err) {
    if (err?.name === "AbortError") {
      throw new Error("Máy chủ phản hồi chậm (có thể đang khởi động lại). Vui lòng thử lại sau vài giây.");
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}
```[cite: 9]

Và trong `showTopupQr(id)`:

```javascript
async function showTopupQr(id) {
  stopTopupQrWatch();
  let t = S.topups.find(x => x.id === id);
  if (!t && window.FB?.ready) {
    try {
      const snap = await window.FB.fns.getDoc(window.FB.fns.doc(window.FB.db, "topups", id));
      if (snap.exists()) t = { id: snap.id, ...snap.data() };
    } catch (e) {}
  }
  if (!t) return toast("Không tìm thấy lệnh nạp", "error");

  if (t.method === "card") {
    openModal(`
      <h2>Lệnh nạp thẻ</h2>
      <p>Mã: <b>${esc(t.id)}</b> · <span class="pill ${t.status==="approved"?"ok":t.status==="rejected"?"err":"warn"}">${TOPUP_ST[t.status]||t.status}</span></p>
      <div class="panel" style="margin:10px 0;display:grid;gap:6px">
        <div>Nhà mạng: <b>${esc(t.telco||"")}</b></div>
        <div>Mệnh giá: <b>${vnd(t.amount)}</b> → nhận: <b style="color:var(--ac2)">${vnd(t.receiveAmount??t.amount)}</b></div>
      </div>
      <div class="note">Mã thẻ và số seri được lưu riêng, chỉ Admin có quyền xem để đối soát.</div>
      <button class="btn" data-act="close">Đóng</button>
    `, true);
    return;
  }

  const qr = buildVietQrUrl(t.amount, t.memo);
  const isApproved = t.status === "approved";
  openModal(`
    <h2>Chuyển Khoản Nạp Tiền</h2>
    <p>Mã: <b>${esc(t.id)}</b> · <span class="pill ${isApproved?"ok":"warn"}">${TOPUP_ST[t.status]||t.status}</span></p>
    ${!qr ? `<div class="note rd"><b>⚠️ Chưa cấu hình ngân hàng:</b> Vào Admin -> Thanh toán để nhập STK trước khi tạo QR.</div>` : ""}
    <div class="qr-box">
      ${qr ? `<img src="${esc(qr)}" alt="QR">` : `<div class="empty">Chưa cấu hình ngân hàng</div>`}
      <div style="display:grid;gap:6px;font-size:.9rem">
        <div>NH: <b>${esc(S.cfg.bankName)}</b></div>
        <div>STK: <b>${esc(S.cfg.bankAcc)}</b> <button class="btn sm" data-act="copy" data-id="${esc(S.cfg.bankAcc)}">Copy</button></div>
        <div>Chủ: <b>${esc(S.cfg.bankOwner)}</b></div>
        <div>Tiền: <b style="color:var(--ac)">${vnd(t.amount)}</b></div>
        <div>ND: <b style="color:var(--ac2)">${esc(t.memo)}</b> <button class="btn sm" data-act="copy" data-id="${esc(t.memo)}">Copy</button></div>
      </div>
    </div>
    ${isApproved
      ? `<div class="note ok"><i class="fa-solid fa-circle-check"></i> SePay đã xác nhận và cộng tiền tự động vào tài khoản của bạn!</div>`
      : `<div class="note" id="topup-live-status"><i class="fa-solid fa-circle-notch fa-spin"></i> Chuyển khoản xong hệ thống sẽ tự động cộng tiền qua SePay (không cần admin duyệt tay).</div>`
    }
    <div class="row">
      <button class="btn" data-act="close">Đóng</button>
    </div>
  `);

  if (!isApproved && window.FB?.ready) {
    const topRef = window.FB.fns.doc(window.FB.db, "topups", id);
    TOPUP_QR_UNSUB = window.FB.fns.onSnapshot(topRef, snap => {
      if (!snap.exists()) return;
      const cur = snap.data();
      if (cur.status === "approved") {
        stopTopupQrWatch();
        flashBalance();
        showSuccessEffect("SePay đã cộng tiền thành công!");
        toast("Đã nhận thanh toán và cộng tiền vào ví.", "success");
        setTimeout(() => {
          closeModal();
          render();
        }, 1200);
      }
    }, err => console.error("topup watch error", err));
  }
}
```[cite: 9]

Nhớ gọi `stopTopupQrWatch()` bên trong `closeModal()` để hủy listener khi đóng modal[cite: 9].

### Lưu ý khi chạy trên Render
Sau khi cập nhật `server.js` và push code lên GitHub, hãy kiểm tra lại trên Render xem biến `BANK_ACCOUNT` đã là số tài khoản nhận thật của bạn chưa, và đường dẫn webhook trên SePay đã trỏ đúng về `https://<domain-render-của-bạn>/webhooks/sepay` chưa[cite: 8]. Nếu giao dịch trước đó vẫn chưa tự cộng, bạn kiểm tra mục `sepayEvents` trên Firestore (hoặc gọi `/api/admin/sepay-events`) để xem chính xác giao dịch ngân hàng có gửi về hay bị lệch tham số nào nhé[cite: 8].
