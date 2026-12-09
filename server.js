const express = require("express");
const cors = require("cors");
const admin = require("firebase-admin");

const app = express();
const PORT = Number(process.env.PORT || 3000);

// Initialize Firebase Admin SDK from environment variable or application default credentials
function initFirebaseAdmin() {
  if (admin.apps.length) return admin.app();

  const rawServiceAccount =
    process.env.FIREBASE_SERVICE_ACCOUNT_JSON ||
    process.env.GOOGLE_CREDENTIALS_JSON ||
    "";

  if (rawServiceAccount.trim()) {
    const parsed = JSON.parse(rawServiceAccount);
    if (parsed.private_key && typeof parsed.private_key === "string") {
      parsed.private_key = parsed.private_key.replace(/\\n/g, "\n");
    }
    return admin.initializeApp({
      credential: admin.credential.cert(parsed)
    });
  }

  return admin.initializeApp({
    credential: admin.credential.applicationDefault()
  });
}

initFirebaseAdmin();

const db = admin.firestore();
const { FieldValue } = admin.firestore;

// CORS configuration for frontend origins
const allowedOrigins = (process.env.ALLOWED_ORIGINS || "")
  .split(",")
  .map(s => s.trim())
  .filter(Boolean);

app.use(
  cors({
    origin(origin, callback) {
      if (!origin) return callback(null, true);
      if (!allowedOrigins.length || allowedOrigins.includes(origin)) {
        return callback(null, true);
      }
      return callback(new Error("Origin not allowed by CORS"));
    },
    credentials: true
  })
);

app.use(express.json({ limit: "2mb" }));

function httpError(status, message) {
  const err = new Error(message);
  err.status = status;
  return err;
}

function generateId(prefix = "ID") {
  const rand = Math.random().toString(36).slice(2, 8).toUpperCase();
  const ts = Date.now().toString(36).toUpperCase();
  return `${prefix}${ts}${rand}`;
}

async function logAdminAction(actorEmail, action) {
  try {
    await db.collection("adminLogs").add({
      actor: actorEmail || "admin",
      action: String(action || ""),
      at: Date.now()
    });
  } catch (err) {
    console.error("Failed to write admin log:", err);
  }
}

// Middleware: Verify Firebase ID Token and attach user profile
async function requireAuth(req, res, next) {
  try {
    const authHeader = String(req.headers.authorization || "");
    const match = authHeader.match(/^Bearer\s+(.+)$/i);
    if (!match) {
      throw httpError(401, "Thiếu token xác thực đăng nhập.");
    }

    const decoded = await admin.auth().verifyIdToken(match[1].trim());
    const userRef = db.collection("users").doc(decoded.uid);
    const userSnap = await userRef.get();

    const profile = userSnap.exists ? userSnap.data() : {};
    if (profile.locked) {
      throw httpError(403, "Tài khoản của bạn đã bị khóa.");
    }

    req.authUser = {
      uid: decoded.uid,
      email: decoded.email || profile.email || "",
      name: profile.name || decoded.name || decoded.email || "Thành viên",
      role: profile.role || "user",
      admin: profile.admin === true || profile.role === "admin",
      balance: Number(profile.balance || 0),
      ref: userRef
    };

    return next();
  } catch (err) {
    return next(err.status ? err : httpError(401, "Token không hợp lệ hoặc đã hết hạn."));
  }
}

// Middleware: Require admin role
function requireAdmin(req, res, next) {
  if (!req.authUser || !req.authUser.admin) {
    return next(httpError(403, "Bạn không có quyền quản trị."));
  }
  return next();
}

const adminApi = [requireAuth, requireAdmin];

function normalizeAccountEntries(rawAccounts) {
  if (!Array.isArray(rawAccounts)) {
    throw httpError(400, "Danh sách tài khoản trong kho không hợp lệ.");
  }

  return rawAccounts.map((item, idx) => {
    if (typeof item === "string") {
      const parts = item.split("|");
      const accUser = String(parts[0] || "").trim();
      const accPass = String(parts[1] || "").trim();
      const accNote = String(parts[2] || "").trim();
      if (!accUser || !accPass) {
        throw httpError(400, `Dòng tài khoản thứ ${idx + 1} thiếu tên đăng nhập hoặc mật khẩu.`);
      }
      return { accUser, accPass, accNote };
    }

    if (item && typeof item === "object") {
      const accUser = String(item.accUser || "").trim();
      const accPass = String(item.accPass || "").trim();
      const accNote = String(item.accNote || "").trim();
      if (!accUser || !accPass) {
        throw httpError(400, `Tài khoản thứ ${idx + 1} thiếu tên đăng nhập hoặc mật khẩu.`);
      }
      return { accUser, accPass, accNote };
    }

    throw httpError(400, `Dữ liệu tài khoản thứ ${idx + 1} không hợp lệ.`);
  });
}

// Create or update a product and sync its secret stock in subcollection `secrets`
async function saveAdminProduct(req, res, next) {
  try {
    const body = req.body || {};
    const productIdParam = String(body.productId || req.params.id || "").trim();
    const isEdit = Boolean(productIdParam);

    const code = String(body.code || "").trim();
    const category = String(body.category || "").trim();
    const tabType = String(body.tabType || "auto").trim() || "auto";
    const downloadUrl = String(body.downloadUrl || "").trim();
    const name = String(body.name || "").trim();
    const price = Number(body.price);
    const oldPrice = Number(body.old || 0);
    const desc = String(body.desc || "").trim();
    const thumb = String(body.thumb || "").trim();
    const feat = Boolean(body.feat);
    const vip = Boolean(body.vip);
    const hidden = Boolean(body.hidden);

    if (!code || !category || !name) {
      throw httpError(400, "Vui lòng nhập đầy đủ mã sản phẩm, danh mục và tên sản phẩm.");
    }
    if (!Number.isFinite(price) || price < 0) {
      throw httpError(400, "Giá bán sản phẩm không hợp lệ.");
    }

    const normalizedAccounts = normalizeAccountEntries(body.accounts || []);
    const productRef = isEdit
      ? db.collection("products").doc(productIdParam)
      : db.collection("products").doc();

    const existingSnap = await productRef.get();
    if (isEdit && !existingSnap.exists) {
      throw httpError(404, "Không tìm thấy sản phẩm cần cập nhật.");
    }

    const existingData = existingSnap.exists ? existingSnap.data() : {};
    const soldCount = Number(existingData.soldCount || 0);
    const reservedCount = Number(existingData.reservedCount || 0);
    const stockCount = normalizedAccounts.length;

    const imgs = thumb ? [thumb] : Array.isArray(existingData.imgs) ? existingData.imgs : [];

    await productRef.set(
      {
        code,
        category,
        tabType,
        downloadUrl,
        name,
        price,
        old: Number.isFinite(oldPrice) && oldPrice > 0 ? oldPrice : 0,
        desc,
        imgs,
        feat,
        vip,
        hidden,
        stockCount,
        reservedCount,
        soldCount,
        status: stockCount - reservedCount > 0 ? "available" : "sold",
        at: existingData.at || Date.now(),
        updatedAt: Date.now()
      },
      { merge: true }
    );

    // Replace available secret items in `products/{id}/secrets`
    const secretsCol = productRef.collection("secrets");
    const oldSecretsSnap = await secretsCol.where("sold", "==", false).get();

    const batch = db.batch();
    oldSecretsSnap.docs.forEach(docSnap => {
      batch.delete(docSnap.ref);
    });

    normalizedAccounts.forEach((acc, index) => {
      const secretDocRef = secretsCol.doc();
      batch.set(secretDocRef, {
        accUser: acc.accUser,
        accPass: acc.accPass,
        accNote: acc.accNote,
        sold: false,
        orderId: null,
        order: index,
        createdAt: Date.now()
      });
    });

    await batch.commit();

    await logAdminAction(
      req.authUser.email,
      `${isEdit ? "Cập nhật" : "Thêm"} sản phẩm #${code} (${name}), kho: ${stockCount}`
    );

    return res.json({
      success: true,
      productId: productRef.id,
      stockCount
    });
  } catch (err) {
    return next(err);
  }
}

// Health check
app.get("/health", (req, res) => {
  res.json({ success: true, status: "ok", time: Date.now() });
});

// Admin: Get secret accounts for a product
app.get("/api/admin/products/:id/secrets", ...adminApi, async (req, res, next) => {
  try {
    const productId = String(req.params.id || "").trim();
    if (!productId) throw httpError(400, "Thiếu ID sản phẩm.");

    const productRef = db.collection("products").doc(productId);
    const snap = await productRef.get();
    if (!snap.exists) throw httpError(404, "Không tìm thấy sản phẩm.");

    const secretsSnap = await productRef.collection("secrets").where("sold", "==", false).get();
    const accounts = secretsSnap.docs
      .map(d => ({ id: d.id, ...d.data() }))
      .sort((a, b) => Number(a.order || 0) - Number(b.order || 0))
      .map(item => ({
        accUser: item.accUser || "",
        accPass: item.accPass || "",
        accNote: item.accNote || ""
      }));

    return res.json({ success: true, accounts });
  } catch (err) {
    return next(err);
  }
});

// Admin: Create or update product
app.post("/api/admin/products", ...adminApi, saveAdminProduct);
app.put("/api/admin/products/:id", ...adminApi, saveAdminProduct);

// Allocate one available secret account inside a Firestore transaction
async function allocateSecretForOrder(transaction, productRef, orderId) {
  const secretsQuery = productRef.collection("secrets").where("sold", "==", false).limit(1);
  const secretsSnap = await transaction.get(secretsQuery);

  if (secretsSnap.empty) {
    throw httpError(400, "Sản phẩm đã hết tài khoản/key trong kho.");
  }

  const secretDoc = secretsSnap.docs[0];
  const secretData = secretDoc.data();

  transaction.update(secretDoc.ref, {
    sold: true,
    orderId,
    soldAt: Date.now()
  });

  transaction.update(productRef, {
    stockCount: FieldValue.increment(-1),
    soldCount: FieldValue.increment(1),
    updatedAt: Date.now()
  });

  return {
    accUser: secretData.accUser || "",
    accPass: secretData.accPass || "",
    accNote: secretData.accNote || ""
  };
}

// User: Pay order using wallet balance and auto-deliver secret
app.post("/api/orders/wallet", requireAuth, async (req, res, next) => {
  try {
    const productId = String((req.body || {}).productId || "").trim();
    if (!productId) throw httpError(400, "Thiếu mã sản phẩm.");

    const cfgSnap = await db.collection("config").doc("main").get();
    if (cfgSnap.exists && cfgSnap.data().maint) {
      throw httpError(503, "Hệ thống đang bảo trì.");
    }

    const orderId = generateId("OD");
    const productRef = db.collection("products").doc(productId);
    const orderRef = db.collection("orders").doc(orderId);

    await db.runTransaction(async transaction => {
      const [userSnap, prodSnap] = await Promise.all([
        transaction.get(req.authUser.ref),
        transaction.get(productRef)
      ]);

      if (!prodSnap.exists) throw httpError(404, "Không tìm thấy sản phẩm.");
      const prod = prodSnap.data();
      if (prod.hidden) throw httpError(400, "Sản phẩm hiện đang ẩn.");

      const price = Number(prod.price || 0);
      const currentBalance = Number((userSnap.exists ? userSnap.data().balance : req.authUser.balance) || 0);

      if (currentBalance < price) {
        throw httpError(400, "Số dư ví không đủ để thanh toán đơn hàng.");
      }

      const secret = await allocateSecretForOrder(transaction, productRef, orderId);

      transaction.update(req.authUser.ref, {
        balance: FieldValue.increment(-price)
      });

      transaction.set(orderRef, {
        uid: req.authUser.uid,
        email: req.authUser.email,
        userName: req.authUser.name,
        productId,
        item: {
          code: prod.code || "",
          name: prod.name || "",
          category: prod.category || ""
        },
        total: price,
        payMethod: "wallet",
        status: "done",
        secret,
        at: Date.now(),
        deliveredAt: Date.now()
      });
    });

    return res.json({ success: true, orderId });
  } catch (err) {
    return next(err);
  }
});

// User: Create pending bank transfer order
app.post("/api/orders/bank", requireAuth, async (req, res, next) => {
  try {
    const productId = String((req.body || {}).productId || "").trim();
    if (!productId) throw httpError(400, "Thiếu mã sản phẩm.");

    const cfgSnap = await db.collection("config").doc("main").get();
    if (cfgSnap.exists && cfgSnap.data().maint) {
      throw httpError(503, "Hệ thống đang bảo trì.");
    }

    const prodSnap = await db.collection("products").doc(productId).get();
    if (!prodSnap.exists) throw httpError(404, "Không tìm thấy sản phẩm.");
    const prod = prodSnap.data();
    if (prod.hidden) throw httpError(400, "Sản phẩm hiện đang ẩn.");

    const orderId = generateId("OD");
    await db.collection("orders").doc(orderId).set({
      uid: req.authUser.uid,
      email: req.authUser.email,
      userName: req.authUser.name,
      productId,
      item: {
        code: prod.code || "",
        name: prod.name || "",
        category: prod.category || ""
      },
      total: Number(prod.price || 0),
      payMethod: "bank",
      status: "pending",
      at: Date.now()
    });

    return res.json({ success: true, orderId });
  } catch (err) {
    return next(err);
  }
});

// User: Cancel pending/verifying order
app.post("/api/orders/:id/cancel", requireAuth, async (req, res, next) => {
  try {
    const orderId = String(req.params.id || "").trim();
    const orderRef = db.collection("orders").doc(orderId);

    await db.runTransaction(async transaction => {
      const snap = await transaction.get(orderRef);
      if (!snap.exists) throw httpError(404, "Không tìm thấy đơn hàng.");
      const order = snap.data();

      if (order.uid !== req.authUser.uid && !req.authUser.admin) {
        throw httpError(403, "Bạn không có quyền hủy đơn hàng này.");
      }
      if (!["pending", "verifying"].includes(order.status)) {
        throw httpError(400, "Chỉ có thể hủy đơn đang chờ thanh toán hoặc chờ duyệt.");
      }

      transaction.update(orderRef, {
        status: "cancelled",
        cancelledAt: Date.now(),
        cancelledBy: req.authUser.email
      });
    });

    return res.json({ success: true });
  } catch (err) {
    return next(err);
  }
});

// Admin: Confirm and deliver order
app.post("/api/admin/orders/:id/confirm-deliver", ...adminApi, async (req, res, next) => {
  try {
    const orderId = String(req.params.id || "").trim();
    const orderRef = db.collection("orders").doc(orderId);

    await db.runTransaction(async transaction => {
      const orderSnap = await transaction.get(orderRef);
      if (!orderSnap.exists) throw httpError(404, "Không tìm thấy đơn hàng.");
      const order = orderSnap.data();

      if (!["pending", "verifying", "paid", "paid_unfulfilled"].includes(order.status)) {
        throw httpError(400, "Trạng thái đơn hàng không thể duyệt giao.");
      }

      const productRef = db.collection("products").doc(order.productId);
      const secret = await allocateSecretForOrder(transaction, productRef, orderId);

      transaction.update(orderRef, {
        status: "done",
        secret,
        deliveredAt: Date.now(),
        deliveredBy: req.authUser.email
      });
    });

    await logAdminAction(req.authUser.email, `Duyệt & giao đơn #${orderId}`);
    return res.json({ success: true });
  } catch (err) {
    return next(err);
  }
});

// Admin: Deliver paid order
app.post("/api/admin/orders/:id/deliver", ...adminApi, async (req, res, next) => {
  try {
    const orderId = String(req.params.id || "").trim();
    const orderRef = db.collection("orders").doc(orderId);

    await db.runTransaction(async transaction => {
      const orderSnap = await transaction.get(orderRef);
      if (!orderSnap.exists) throw httpError(404, "Không tìm thấy đơn hàng.");
      const order = orderSnap.data();

      const productRef = db.collection("products").doc(order.productId);
      const secret = await allocateSecretForOrder(transaction, productRef, orderId);

      transaction.update(orderRef, {
        status: "done",
        secret,
        deliveredAt: Date.now(),
        deliveredBy: req.authUser.email
      });
    });

    await logAdminAction(req.authUser.email, `Giao hàng đơn #${orderId}`);
    return res.json({ success: true });
  } catch (err) {
    return next(err);
  }
});

// Admin: Cancel order or refund wallet
app.post("/api/admin/orders/:id/cancel", ...adminApi, async (req, res, next) => {
  try {
    const orderId = String(req.params.id || "").trim();
    const refund = Boolean((req.body || {}).refund);
    const orderRef = db.collection("orders").doc(orderId);

    await db.runTransaction(async transaction => {
      const orderSnap = await transaction.get(orderRef);
      if (!orderSnap.exists) throw httpError(404, "Không tìm thấy đơn hàng.");
      const order = orderSnap.data();

      if (refund && order.status === "done" && order.payMethod === "wallet" && order.uid) {
        const buyerRef = db.collection("users").doc(order.uid);
        transaction.update(buyerRef, {
          balance: FieldValue.increment(Number(order.total || 0))
        });
        transaction.update(orderRef, {
          status: "refunded",
          refundedAt: Date.now(),
          refundedBy: req.authUser.email
        });
      } else {
        transaction.update(orderRef, {
          status: "cancelled",
          cancelledAt: Date.now(),
          cancelledBy: req.authUser.email
        });
      }
    });

    await logAdminAction(req.authUser.email, `${refund ? "Hoàn ví" : "Hủy"} đơn #${orderId}`);
    return res.json({ success: true });
  } catch (err) {
    return next(err);
  }
});

// Admin: Confirm bank refund
app.post("/api/admin/orders/:id/confirm-refund", ...adminApi, async (req, res, next) => {
  try {
    const orderId = String(req.params.id || "").trim();
    const refCode = String((req.body || {}).ref || "").trim();
    const orderRef = db.collection("orders").doc(orderId);

    await orderRef.update({
      status: "refunded",
      refundRef: refCode,
      refundedAt: Date.now(),
      refundedBy: req.authUser.email
    });

    await logAdminAction(req.authUser.email, `Xác nhận hoàn NH đơn #${orderId} (${refCode})`);
    return res.json({ success: true });
  } catch (err) {
    return next(err);
  }
});

// User: Create VietQR bank topup request
app.post("/api/topups/bank", requireAuth, async (req, res, next) => {
  try {
    const amount = Number((req.body || {}).amount);
    if (!Number.isSafeInteger(amount) || amount < 10000 || amount > 50000000) {
      throw httpError(400, "Số tiền nạp phải nằm trong khoảng 10.000 ₫ đến 50.000.000 ₫.");
    }

    const cfgSnap = await db.collection("config").doc("main").get();
    const prefix = String((cfgSnap.exists && cfgSnap.data().sepayPrefix) || "ARUS")
      .replace(/[^A-Za-z0-9]/g, "")
      .toUpperCase() || "ARUS";

    const topupId = generateId("TP");
    const uidShort = String(req.authUser.uid).replace(/[^A-Za-z0-9]/g, "").slice(0, 8).toUpperCase();
    const memo = `${prefix}${uidShort}`;

    await db.collection("topups").doc(topupId).set({
      uid: req.authUser.uid,
      email: req.authUser.email,
      userName: req.authUser.name,
      method: "bank",
      amount,
      receiveAmount: amount,
      memo,
      status: "pending",
      at: Date.now()
    });

    return res.json({ success: true, topupId, memo });
  } catch (err) {
    return next(err);
  }
});

// User: Create scratch card topup request
app.post("/api/topups/card", requireAuth, async (req, res, next) => {
  try {
    const body = req.body || {};
    const telco = String(body.telco || "").trim();
    const amount = Number(body.amount);
    const serial = String(body.serial || "").trim();
    const pin = String(body.pin || "").trim();

    if (!telco || !Number.isFinite(amount) || amount <= 0 || !serial || !pin) {
      throw httpError(400, "Vui lòng nhập đầy đủ loại thẻ, mệnh giá, số seri và mã thẻ.");
    }

    const cfgSnap = await db.collection("config").doc("main").get();
    const feeRate = cfgSnap.exists && Number.isFinite(Number(cfgSnap.data().cardDiscount))
      ? Math.min(90, Math.max(0, Number(cfgSnap.data().cardDiscount)))
      : 20;

    const receiveAmount = Math.round(amount * (100 - feeRate) / 100);
    const topupId = generateId("CD");

    await db.collection("topups").doc(topupId).set({
      uid: req.authUser.uid,
      email: req.authUser.email,
      userName: req.authUser.name,
      method: "card",
      telco,
      amount,
      receiveAmount,
      serial,
      pin,
      status: "verifying",
      at: Date.now()
    });

    return res.json({ success: true, topupId, receiveAmount });
  } catch (err) {
    return next(err);
  }
});

// Admin: Approve topup and credit user wallet
app.post("/api/admin/topups/:id/approve", ...adminApi, async (req, res, next) => {
  try {
    const topupId = String(req.params.id || "").trim();
    const topupRef = db.collection("topups").doc(topupId);

    await db.runTransaction(async transaction => {
      const snap = await transaction.get(topupRef);
      if (!snap.exists) throw httpError(404, "Không tìm thấy lệnh nạp.");
      const topup = snap.data();

      if (topup.status === "approved") {
        throw httpError(400, "Lệnh nạp này đã được duyệt trước đó.");
      }

      const credit = Number(topup.receiveAmount ?? topup.amount ?? 0);
      if (topup.uid && credit > 0) {
        const userRef = db.collection("users").doc(topup.uid);
        transaction.update(userRef, {
          balance: FieldValue.increment(credit)
        });
      }

      transaction.update(topupRef, {
        status: "approved",
        approvedAt: Date.now(),
        approvedBy: req.authUser.email
      });
    });

    await logAdminAction(req.authUser.email, `Duyệt lệnh nạp #${topupId}`);
    return res.json({ success: true });
  } catch (err) {
    return next(err);
  }
});

// Admin: Reject topup request
app.post("/api/admin/topups/:id/reject", ...adminApi, async (req, res, next) => {
  try {
    const topupId = String(req.params.id || "").trim();
    const note = String((req.body || {}).note || "Từ chối bởi quản trị viên").trim();
    const topupRef = db.collection("topups").doc(topupId);

    await topupRef.update({
      status: "rejected",
      adminNote: note,
      rejectedAt: Date.now(),
      rejectedBy: req.authUser.email
    });

    await logAdminAction(req.authUser.email, `Từ chối lệnh nạp #${topupId}: ${note}`);
    return res.json({ success: true });
  } catch (err) {
    return next(err);
  }
});

// Admin: Adjust user wallet balance
app.post("/api/admin/users/:id/balance", ...adminApi, async (req, res, next) => {
  try {
    const targetUid = String(req.params.id || "").trim();
    const delta = Number((req.body || {}).delta);
    const reason = String((req.body || {}).reason || "Admin điều chỉnh số dư").trim();

    if (!targetUid || !Number.isFinite(delta) || delta === 0) {
      throw httpError(400, "Số tiền điều chỉnh không hợp lệ.");
    }

    const userRef = db.collection("users").doc(targetUid);
    await db.runTransaction(async transaction => {
      const snap = await transaction.get(userRef);
      if (!snap.exists) throw httpError(404, "Không tìm thấy thành viên.");
      const current = Number(snap.data().balance || 0);
      if (current + delta < 0) {
        throw httpError(400, "Số dư sau điều chỉnh không thể nhỏ hơn 0.");
      }
      transaction.update(userRef, {
        balance: FieldValue.increment(delta)
      });
    });

    await logAdminAction(req.authUser.email, `Điều chỉnh số dư ${targetUid}: ${delta} (${reason})`);
    return res.json({ success: true });
  } catch (err) {
    return next(err);
  }
});

// Admin: Restore backup JSON
app.post("/api/admin/restore", ...adminApi, async (req, res, next) => {
  try {
    const payload = req.body || {};
    const collections = ["products", "orders", "topups", "users"];

    for (const colName of collections) {
      const rows = Array.isArray(payload[colName]) ? payload[colName] : [];
      for (const row of rows) {
        if (!row || !row.id) continue;
        const { id, ...rest } = row;
        await db.collection(colName).doc(String(id)).set(rest, { merge: true });
      }
    }

    if (payload.cfg && typeof payload.cfg === "object") {
      await db.collection("config").doc("main").set(payload.cfg, { merge: true });
    }

    await logAdminAction(req.authUser.email, "Khôi phục dữ liệu từ file sao lưu JSON");
    return res.json({ success: true });
  } catch (err) {
    return next(err);
  }
});

// Global error handler
app.use((err, req, res, next) => {
  const status = Number(err.status || 500);
  const message = err.message || "Lỗi hệ thống máy chủ.";
  if (status >= 500) {
    console.error("Server error:", err);
  }
  res.status(status).json({
    success: false,
    error: message
  });
});

app.listen(PORT, () => {
  console.log(`ARUS Store API server running on port ${PORT}`);
});
