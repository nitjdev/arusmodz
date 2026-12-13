import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import admin from 'firebase-admin';
import crypto from 'node:crypto';

if (!process.env.FIREBASE_SERVICE_ACCOUNT) console.warn('[CONFIG] Missing FIREBASE_SERVICE_ACCOUNT');
if (!process.env.SEPAY_WEBHOOK_SECRET && !process.env.SEPAY_API_KEY) console.warn('[CONFIG] Configure SEPAY_WEBHOOK_SECRET or SEPAY_API_KEY');
if (!process.env.BANK_ACCOUNT) console.warn('[CONFIG] Missing BANK_ACCOUNT');

let serviceAccount;
try {
  serviceAccount = JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT || '{}');
  admin.initializeApp({ credential: admin.credential.cert(serviceAccount) });
} catch (e) {
  console.error('Firebase Admin init failed:', e.message);
  process.exit(1);
}

const db = admin.firestore();
const auth = admin.auth();
const app = express();
app.set('trust proxy', 1);
app.use(helmet({ crossOriginResourcePolicy: { policy: 'cross-origin' } }));

const allowedOrigins = (process.env.ALLOWED_ORIGINS || '*').split(',').map(s => s.trim()).filter(Boolean);
app.use(cors({
  origin(origin, cb) {
    if (!origin || allowedOrigins.includes('*') || allowedOrigins.includes(origin)) return cb(null, true);
    return cb(new Error('Origin not allowed'));
  }
}));
app.use(express.json({ limit: '10mb', verify: (req, res, buf) => { req.rawBody = Buffer.from(buf); } }));

const now = () => Date.now();
const money = n => (Number.isSafeInteger(Number(n)) && Number(n) >= 0 ? Number(n) : 0);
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
    req.userProfile = profile.exists ? profile.data() : {};
    next();
  } catch (e) {
    next(e.status ? e : fail(401, 'Phiên đăng nhập không hợp lệ hoặc đã hết hạn.'));
  }
}

function requireAdmin(req, res, next) {
  const isClaimAdmin = req.user?.admin === true;
  const isEnvAdmin = process.env.ADMIN_UID && req.user?.uid === process.env.ADMIN_UID;
  const isDocAdmin = req.userProfile?.role === 'admin' || req.userProfile?.admin === true;
  if (isClaimAdmin || isEnvAdmin || isDocAdmin) return next();
  return next(fail(403, 'Bạn không có quyền quản trị.'));
}

const userApi = [requireUser];
const adminApi = [requireUser, requireAdmin];

function getAvailableCount(productData, accountsLen) {
  if (productData.unlimitedStock === true) return 999999;
  const baseStock = Math.max(0, Number(accountsLen ?? productData.stockCount ?? 0));
  return Math.max(0, baseStock - money(productData.reservedCount));
}

async function releaseExpiredReservations() {
  const expired = await db.collection('orders').where('status', '==', 'pending').limit(200).get();
  const currentTime = now();
  for (const docSnap of expired.docs.filter(d => Number(d.get('expiresAt') || 0) > 0 && Number(d.get('expiresAt') || 0) <= currentTime)) {
    await db.runTransaction(async tx => {
      const orderRef = docSnap.ref;
      const current = await tx.get(orderRef);
      if (!current.exists || current.get('status') !== 'pending') return;
      if (Number(current.get('expiresAt') || 0) > now()) return;
      const order = current.data();
      if (order.payMethod === 'bank' && order.item?.id && order.reserved === true) {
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

function parseAccountsInput(accounts, accListText, fallbackNote = '') {
  const note = clean(fallbackNote);
  if (Array.isArray(accounts)) {
    if (accounts.length > 5000) throw fail(400, 'Danh sách tài khoản tối đa 5000 dòng.');
    const normalized = accounts.map(a => ({
      accUser: clean(a?.accUser ?? a?.user ?? ''),
      accPass: clean(a?.accPass ?? a?.pass ?? ''),
      accNote: clean(a?.accNote ?? note)
    })).filter(a => a.accUser && a.accPass);
    if (normalized.length !== accounts.length) {
      throw fail(400, 'Có dòng tài khoản thiếu tên đăng nhập hoặc mật khẩu.');
    }
    return normalized;
  }
  if (typeof accListText === 'string') {
    const trimmed = accListText.trim();
    if (!trimmed) return [];
    const lines = trimmed.split(/\r?\n/).map(s => s.trim()).filter(Boolean);
    if (lines.length > 5000) throw fail(400, 'Danh sách tài khoản tối đa 5000 dòng.');
    return lines.map(line => {
      const idx = line.indexOf('|');
      if (idx === -1) throw fail(400, `Dòng sai định dạng (cần user|pass): ${line.slice(0, 40)}`);
      const accUser = clean(line.slice(0, idx));
      const accPass = clean(line.slice(idx + 1));
      if (!accUser || !accPass) throw fail(400, 'Có dòng thiếu tài khoản hoặc mật khẩu.');
      return { accUser, accPass, accNote: note };
    });
  }
  return null;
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
  if (!pSnap.exists) throw fail(409, 'Không tìm thấy sản phẩm.');
  const p = pSnap.data();

  if (p.unlimitedStock === true) {
    const secret = {
      accUser: clean(p.deliveryUser || p.code || 'KEY'),
      accPass: clean(p.deliveryPass || p.accNote || 'Đã kích hoạt'),
      accNote: clean(p.accNote || '')
    };
    tx.update(productRef, {
      reservedCount: order.reserved === true ? Math.max(0, Number(p.reservedCount || 0) - 1) : Number(p.reservedCount || 0),
      soldCount: Number(p.soldCount || 0) + 1,
      status: 'available',
      updatedAt: now()
    });
    tx.update(orderRef, {
      status: 'done',
      paidAt: order.paidAt || now(),
      doneAt: now(),
      reserved: false,
      autoDelivered: true,
      deliveryVia: via,
      secret
    });
    return secret;
  }

  const accounts = sSnap.exists && Array.isArray(sSnap.get('accounts')) ? [...sSnap.get('accounts')] : [];
  if (!accounts.length) throw fail(409, 'Kho đã hết tài khoản.');
  const index = crypto.randomInt(accounts.length);
  const [picked] = accounts.splice(index, 1);
  const secret = {
    accUser: clean(picked.accUser),
    accPass: clean(picked.accPass),
    accNote: clean(picked.accNote || p.accNote || '')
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
    reserved: false,
    autoDelivered: true,
    deliveryVia: via,
    secret
  });
  return secret;
}

app.get('/health', async (req, res, next) => {
  try {
    await releaseExpiredReservations();
    res.json({ ok: true, service: 'arus-store-api', time: new Date().toISOString() });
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
      if (!price) throw fail(409, 'Sản phẩm chưa cấu hình giá.');

      const balance = money(uSnap.get('balance'));
      if (balance < price) throw fail(409, 'Số dư ví không đủ.');

      const accounts = sSnap.exists && Array.isArray(sSnap.get('accounts')) ? [...sSnap.get('accounts')] : [];
      const available = getAvailableCount(p, p.unlimitedStock ? 999999 : accounts.length);
      if (available <= 0) throw fail(409, 'Sản phẩm đã hết hàng hoặc đang được giữ cho đơn chuyển khoản.');

      let secret;
      if (p.unlimitedStock === true) {
        secret = {
          accUser: clean(p.deliveryUser || p.code || 'KEY'),
          accPass: clean(p.deliveryPass || p.accNote || 'Đã kích hoạt'),
          accNote: clean(p.accNote || '')
        };
        tx.update(productRef, {
          soldCount: Number(p.soldCount || 0) + 1,
          status: 'available',
          updatedAt: now()
        });
      } else {
        const index = crypto.randomInt(accounts.length);
        const [picked] = accounts.splice(index, 1);
        secret = {
          accUser: clean(picked.accUser),
          accPass: clean(picked.accPass),
          accNote: clean(picked.accNote || p.accNote || '')
        };
        tx.set(secretRef, { accounts, updatedAt: now() }, { merge: true });
        tx.update(productRef, {
          stockCount: accounts.length,
          soldCount: Number(p.soldCount || 0) + 1,
          status: accounts.length ? 'available' : 'sold',
          updatedAt: now()
        });
      }

      const after = balance - price;
      const at = now();
      order = {
        id: orderRef.id,
        uid: req.user.uid,
        email: req.user.email || '',
        userName: clean(uSnap.get('name') || req.user.name || ''),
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
      tx.create(orderRef, order);
    });

    res.json({ success: true, orderId: order.id, order });
  } catch (e) { next(e); }
});

app.post('/api/orders/bank', ...userApi, async (req, res, next) => {
  try {
    const productId = clean(req.body?.productId);
    if (!productId) throw fail(400, 'Thiếu productId.');
    if (!process.env.BANK_ACCOUNT) throw fail(503, 'Chưa cấu hình tài khoản ngân hàng trên backend.');
    const cfg = await db.doc('config/main').get();
    if (cfg.exists && cfg.get('bankAcc') && String(cfg.get('bankAcc')).trim() !== String(process.env.BANK_ACCOUNT).trim()) {
      throw fail(503, 'Tài khoản ngân hàng trong cấu hình website không khớp backend.');
    }
    await releaseExpiredReservations();
    const id = newId('ORD');
    const orderRef = db.doc(`orders/${id}`);
    const productRef = db.doc(`products/${productId}`);
    const secretRef = db.doc(`secrets/${productId}`);
    const userRef = db.doc(`users/${req.user.uid}`);
    let order;

    await db.runTransaction(async tx => {
      const [pSnap, sSnap, userSnap] = await Promise.all([tx.get(productRef), tx.get(secretRef), tx.get(userRef)]);
      if (!pSnap.exists || pSnap.get('hidden') === true) throw fail(404, 'Sản phẩm không tồn tại hoặc đã ẩn.');
      const p = pSnap.data();
      const price = money(p.price);
      if (!price) throw fail(409, 'Sản phẩm chưa cấu hình giá.');

      const accounts = sSnap.exists && Array.isArray(sSnap.get('accounts')) ? sSnap.get('accounts') : [];
      const available = getAvailableCount(p, p.unlimitedStock ? 999999 : accounts.length);
      if (available <= 0) throw fail(409, 'Sản phẩm đã hết hàng.');

      const at = now();
      order = {
        id,
        uid: req.user.uid,
        email: req.user.email || '',
        userName: clean(userSnap.exists ? userSnap.get('name') : (req.user.name || '')),
        at,
        expiresAt: at + 30 * 60 * 1000,
        reserved: p.unlimitedStock !== true,
        item: { id: productId, code: clean(p.code), name: clean(p.name), category: clean(p.category), price },
        total: price,
        payMethod: 'bank',
        status: 'pending',
        secret: null,
        paymentMemo: id
      };
      if (p.unlimitedStock !== true) {
        tx.update(productRef, { reservedCount: money(p.reservedCount) + 1, updatedAt: at });
      }
      tx.create(orderRef, order);
    });

    res.json({ success: true, orderId: id, paymentMemo: id, order });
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
  } catch (e) { next(e); }
});

app.post('/api/topups/bank', ...userApi, async (req, res, next) => {
  try {
    const amount = Number(req.body?.amount);
    if (!Number.isSafeInteger(amount) || amount < 10000 || amount > 50000000) {
      throw fail(400, 'Số tiền nạp phải từ 10.000đ đến 50.000.000đ.');
    }
    if (!process.env.BANK_ACCOUNT) throw fail(503, 'Chưa cấu hình tài khoản ngân hàng trên backend.');
    const cfg = await db.doc('config/main').get();
    if (cfg.exists && cfg.get('bankAcc') && String(cfg.get('bankAcc')).trim() !== String(process.env.BANK_ACCOUNT).trim()) {
      throw fail(503, 'Tài khoản ngân hàng trong cấu hình website không khớp backend.');
    }
    const id = newId('TOP');
    const u = await db.doc(`users/${req.user.uid}`).get();
    await db.doc(`topups/${id}`).create({
      id,
      uid: req.user.uid,
      email: req.user.email || '',
      userName: clean(u.exists ? u.get('name') : (req.user.name || '')),
      at: now(),
      amount,
      receiveAmount: amount,
      method: 'bank',
      memo: id,
      status: 'pending'
    });
    res.json({ success: true, topupId: id, memo: id });
  } catch (e) { next(e); }
});

app.post('/api/topups/card', ...userApi, async (req, res, next) => {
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
    const id = newId('TOP');
    const u = await db.doc(`users/${req.user.uid}`).get();
    const recv = Math.round((amount * (100 - discount)) / 100);
    const batch = db.batch();
    batch.create(db.doc(`topups/${id}`), {
      id,
      uid: req.user.uid,
      email: req.user.email || '',
      userName: clean(u.exists ? u.get('name') : (req.user.name || '')),
      at: now(),
      amount,
      receiveAmount: recv,
      method: 'card',
      telco,
      memo: `${telco}-${id}`,
      status: 'pending'
    });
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
    const id = clean(req.params.id);
    const topRef = db.doc(`topups/${id}`);
    await db.runTransaction(async tx => {
      const tSnap = await tx.get(topRef);
      if (!tSnap.exists) throw fail(404, 'Không tìm thấy lệnh nạp.');
      const t = tSnap.data();
      if (t.status === 'approved') return;
      if (!['pending', 'verifying'].includes(t.status)) throw fail(409, 'Lệnh nạp không ở trạng thái chờ duyệt.');
      if (t.method === 'bank' && req.body?.forceBankApprove !== true) {
        throw fail(409, 'Lệnh chuyển khoản ưu tiên đối soát qua webhook SePay.');
      }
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
        adminNote: `+${receive.toLocaleString('vi-VN')}đ`,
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
        reason: `Duyệt nạp ${t.method === 'bank' ? 'CK' : 'thẻ'} ${id}`,
        actor: req.user.email || req.user.uid
      });
      tx.delete(db.doc(`cardSecrets/${id}`));
    });
    await writeLog(req.user.email || req.user.uid, `Duyệt lệnh nạp ${id}`);
    res.json({ success: true });
  } catch (e) { next(e); }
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
  } catch (e) { next(e); }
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
      const p = product.exists ? product.data() : null;
      const accounts = secret.exists && Array.isArray(secret.get('accounts')) ? secret.get('accounts') : [];
      if (!p || (p.unlimitedStock !== true && !accounts.length)) {
        if (p && order.reserved === true) {
          tx.update(productRef, { reservedCount: Math.max(0, Number(p.reservedCount || 0) - 1), updatedAt: now() });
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
  } catch (e) { next(e); }
});

app.post(['/api/admin/orders/:id/deliver', '/api/admin/orders/:id/approve'], ...adminApi, async (req, res, next) => {
  try {
    const id = clean(req.params.id);
    const ref = db.doc(`orders/${id}`);
    await db.runTransaction(async tx => {
      const snap = await tx.get(ref);
      if (!snap.exists) throw fail(404, 'Không tìm thấy đơn.');
      const order = snap.data();
      if (order.status === 'done') return;
      if (!['paid', 'paid_unfulfilled', 'pending', 'verifying'].includes(order.status)) {
        throw fail(409, `Không thể giao đơn ở trạng thái ${order.status}.`);
      }
      await deliverInTransaction(tx, ref, order, 'admin');
    });
    await writeLog(req.user.email || req.user.uid, `Giao đơn ${id}`);
    res.json({ success: true });
  } catch (e) { next(e); }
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
          throw fail(409, 'Chỉ tự hoàn ví cho đơn đã giao bằng ví. Đơn CK đã thu tiền cần đối soát hoàn ngân hàng thủ công.');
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
  } catch (e) { next(e); }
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
  } catch (e) { next(e); }
});

app.post(['/api/admin/balance', '/api/admin/users/:uid/balance'], ...adminApi, async (req, res, next) => {
  try {
    const uid = clean(req.params?.uid || req.body?.uid);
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
  } catch (e) { next(e); }
});

app.get(['/api/admin/products/:id/stock', '/api/admin/products/:id/secrets'], ...adminApi, async (req, res, next) => {
  try {
    const snap = await db.doc(`secrets/${clean(req.params.id)}`).get();
    const rawAccounts = snap.exists && Array.isArray(snap.get('accounts')) ? snap.get('accounts') : [];
    const accounts = rawAccounts.map((a, idx) => ({
      id: a.id || String(idx),
      accUser: clean(a.accUser ?? a.user ?? ''),
      accPass: clean(a.accPass ?? a.pass ?? ''),
      user: clean(a.accUser ?? a.user ?? ''),
      pass: clean(a.accPass ?? a.pass ?? ''),
      accNote: clean(a.accNote ?? '')
    }));
    res.json({ success: true, accounts });
  } catch (e) { next(e); }
});

app.post('/api/admin/products', ...adminApi, async (req, res, next) => {
  try {
    const {
      id: rawId,
      productId: rawProductId,
      code,
      name,
      category,
      price,
      old,
      desc,
      imgs,
      thumb,
      accNote,
      feat,
      flashSale,
      vip,
      hidden,
      accounts,
      accListText,
      stockCount: manualStockCount,
      unlimitedStock,
      deliveryUser,
      deliveryPass
    } = req.body || {};

    const safeCode = clean(code);
    const safeName = clean(name);
    const safeCategory = clean(category);
    const nPrice = Number(price);

    if (!safeName || !safeCategory || !Number.isFinite(nPrice) || nPrice < 0) {
      throw fail(400, 'Thông tin sản phẩm không hợp lệ.');
    }

    const fallbackNote = clean(accNote ?? '');
    const normalized = parseAccountsInput(accounts, accListText, fallbackNote);
    const id = clean(rawProductId || rawId) || newId('PRD');
    const pRef = db.doc(`products/${id}`);
    const sRef = db.doc(`secrets/${id}`);

    const resolvedImgs = Array.isArray(imgs) && imgs.length
      ? imgs.map(u => clean(u)).filter(Boolean)
      : (thumb ? [clean(thumb)] : []);

    await db.runTransaction(async tx => {
      const [pSnap, sSnap] = await Promise.all([tx.get(pRef), tx.get(sRef)]);
      const existing = pSnap.exists ? pSnap.data() : {};
      const existingAccounts = sSnap.exists && Array.isArray(sSnap.get('accounts')) ? sSnap.get('accounts') : [];

      const finalAccounts = normalized !== null ? normalized : existingAccounts;
      const isUnlimited = unlimitedStock === true || (!finalAccounts.length && Number(manualStockCount) === -1);
      const nextStockCount = isUnlimited
        ? -1
        : (normalized !== null ? finalAccounts.length : money(manualStockCount ?? existing.stockCount ?? existingAccounts.length ?? 0));

      const soldCount = Number(existing.soldCount || 0);
      if (!isUnlimited && Number(existing.reservedCount || 0) > Math.max(0, nextStockCount)) {
        throw fail(409, 'Số lượng tồn kho mới nhỏ hơn số lượng đang được giữ cho đơn chuyển khoản.');
      }

      const at = existing.at || now();
      tx.set(pRef, {
        code: safeCode || existing.code || id,
        name: safeName,
        category: safeCategory,
        price: nPrice,
        old: money(old ?? existing.old ?? 0),
        desc: clean(desc ?? existing.desc ?? ''),
        imgs: resolvedImgs.length ? resolvedImgs : (existing.imgs || []),
        accNote: fallbackNote,
        deliveryUser: clean(deliveryUser ?? existing.deliveryUser ?? ''),
        deliveryPass: clean(deliveryPass ?? existing.deliveryPass ?? ''),
        feat: feat === true,
        flashSale: flashSale === true,
        vip: vip === true,
        hidden: hidden === true,
        unlimitedStock: isUnlimited,
        stockCount: nextStockCount,
        soldCount,
        status: isUnlimited || nextStockCount > 0 ? 'available' : 'sold',
        at,
        updatedAt: now()
      }, { merge: true });

      if (normalized !== null) {
        tx.set(sRef, { accounts: normalized, updatedAt: now() }, { merge: true });
      }
    });

    await writeLog(req.user.email || req.user.uid, `${rawProductId || rawId ? 'Cập nhật' : 'Tạo'} sản phẩm ${safeCode || id}`);
    res.json({ success: true, productId: id });
  } catch (e) { next(e); }
});

app.post('/api/admin/products/:id/visibility', ...adminApi, async (req, res, next) => {
  try {
    const id = clean(req.params.id);
    const hidden = req.body?.hidden === true;
    const ref = db.doc(`products/${id}`);
    const snap = await ref.get();
    if (!snap.exists) throw fail(404, 'Không tìm thấy sản phẩm.');
    await ref.set({ hidden, updatedAt: now() }, { merge: true });
    await writeLog(req.user.email || req.user.uid, `${hidden ? 'Ẩn' : 'Hiện'} sản phẩm ${id}`);
    res.json({ success: true, hidden });
  } catch (e) { next(e); }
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
  } catch (e) { next(e); }
});

app.post('/api/admin/config', ...adminApi, async (req, res, next) => {
  try {
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    await db.doc('config/main').set({ ...body, updatedAt: now() }, { merge: true });
    await writeLog(req.user.email || req.user.uid, 'Cập nhật cấu hình website');
    res.json({ success: true });
  } catch (e) { next(e); }
});

app.post('/api/admin/users/:uid/role', ...adminApi, async (req, res, next) => {
  try {
    const uid = clean(req.params.uid);
    const makeAdmin = req.body?.admin === true;
    if (uid === req.user.uid) throw fail(400, 'Không thể tự thay đổi quyền của chính mình.');
    const target = await auth.getUser(uid);
    await auth.setCustomUserClaims(uid, { ...(target.customClaims || {}), admin: makeAdmin });
    if (!makeAdmin) await auth.revokeRefreshTokens(uid);
    await db.doc(`users/${uid}`).set({ role: makeAdmin ? 'admin' : 'user', admin: makeAdmin }, { merge: true });
    await writeLog(req.user.email || req.user.uid, `Đổi quyền ${target.email || uid}: ${makeAdmin ? 'admin' : 'user'}`);
    res.json({ success: true });
  } catch (e) { next(e); }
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
  } catch (e) { next(e); }
});

const BACKUP_COLLECTIONS = ['products', 'secrets', 'orders', 'topups', 'cardSecrets', 'users', 'adminLogs', 'balanceLogs', 'config', 'sepayEvents'];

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
    res.json({ success: true, restored: total });
  } catch (e) { next(e); }
});

app.post(['/webhooks/sepay', '/webhook/sepay'], async (req, res, next) => {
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
      const supplied = actual.startsWith('Apikey ') ? actual.slice(7) : '';
      if (!expected || !supplied || supplied.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(supplied), Buffer.from(expected))) {
        throw fail(401, 'Unauthorized');
      }
    }
    if (!process.env.BANK_ACCOUNT) throw fail(503, 'Bank account is not configured.');
    await releaseExpiredReservations();
    const p = req.body || {};
    const transactionId = String(p.id ?? '').trim();
    if (!/^\d+$/.test(transactionId)) throw fail(400, 'Invalid transaction ID.');
    if (transactionId === '0' || p.transferType !== 'in') return res.status(200).json({ success: true });
    const amount = Number(p.transferAmount);
    if (!Number.isSafeInteger(amount) || amount <= 0) throw fail(400, 'Invalid amount.');
    if (String(p.accountNumber || '') !== String(process.env.BANK_ACCOUNT)) {
      throw fail(400, 'Wrong bank account.');
    }
    const rawMemo = `${p.code || ''} ${p.content || ''}`.toUpperCase();
    const match = rawMemo.match(/\b(TOP[A-Z0-9]+|ORD[A-Z0-9]+)\b/);
    const paymentCode = match?.[1] || '';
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
        if (!topSnap.exists || topSnap.get('method') !== 'bank' || topSnap.get('status') !== 'pending' || money(topSnap.get('amount')) !== amount) {
          tx.create(eventRef, { ...eventBase, status: 'unmatched', reason: 'Topup mismatch', paymentCode, payload: p });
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
        tx.create(eventRef, { ...eventBase, status: 'unmatched', reason: 'Order mismatch', paymentCode, payload: p });
        return;
      }
      const order = orderSnap.data();
      if (['expired', 'cancelled'].includes(order.status) || (Number(order.expiresAt || 0) > 0 && Number(order.expiresAt || 0) <= now())) {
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
        tx.create(eventRef, { ...eventBase, status: 'paid_unfulfilled', paymentCode, reason: 'Late payment', payload: p });
        return;
      }
      if (!['pending', 'verifying'].includes(order.status)) {
        tx.create(eventRef, { ...eventBase, status: 'unmatched', reason: `Order status ${order.status}`, paymentCode, payload: p });
        return;
      }
      order.status = 'paid';
      order.paidAt = now();
      const productId = order.item?.id;
      const productRef = db.doc(`products/${productId}`);
      const secretRef = db.doc(`secrets/${productId}`);
      const [productSnap, secretSnap] = await Promise.all([tx.get(productRef), tx.get(secretRef)]);
      const pData = productSnap.exists ? productSnap.data() : null;
      const accounts = secretSnap.exists && Array.isArray(secretSnap.get('accounts')) ? secretSnap.get('accounts') : [];
      if (!pData || (pData.unlimitedStock !== true && !accounts.length)) {
        if (pData && order.reserved === true) {
          tx.update(productRef, {
            reservedCount: Math.max(0, Number(pData.reservedCount || 0) - 1),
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
  } catch (e) { next(e); }
});

app.use((err, req, res, next) => {
  const status = Number(err.status) || (err.code === 5 ? 404 : 500);
  if (status >= 500) console.error(err);
  res.status(status).json({ success: false, error: status >= 500 ? 'Lỗi máy chủ. Vui lòng thử lại.' : err.message });
});

const port = Number(process.env.PORT || 10000);
app.listen(port, () => console.log(`ARUS STORE API listening on ${port}`));
