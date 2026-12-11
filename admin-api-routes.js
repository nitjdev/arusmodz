/**
 * admin-api-routes.js
 * -------------------------------------------------------------------------
 * Gắn file này vào backend Express hiện có (arus-store-api) cùng cấp với
 * các route /api/orders/wallet, /api/orders/bank, /api/topups/... đã có.
 *
 * Toàn bộ action quản trị (duyệt đơn, duyệt nạp tiền, sửa số dư, sửa sản
 * phẩm, sửa cấu hình) đi qua các endpoint này — KHÔNG để client ghi thẳng
 * Firestore nữa. Mỗi request đều:
 *   1. Xác thực Firebase ID token (verifyIdToken)
 *   2. Kiểm tra custom claim decoded.admin === true
 *   3. Dùng Firebase Admin SDK để đọc/ghi (Admin SDK bỏ qua Firestore Rules,
 *      an toàn vì chính middleware này đã kiểm tra quyền).
 *
 * Yêu cầu: app đã admin.initializeApp(...) ở file chính của backend.
 */

const express = require("express");
const admin = require("firebase-admin");

const router = express.Router();
const db = admin.firestore();

// ---------------------------------------------------------------------------
// MIDDLEWARE: xác thực + bắt buộc admin thật (custom claim), không tin field
// admin/role trong Firestore vì field đó client có thể từng ghi được trước đây.
// ---------------------------------------------------------------------------
async function requireAdmin(req, res, next) {
  try {
    const authHeader = req.headers.authorization || "";
    const idToken = authHeader.startsWith("Bearer ") ? authHeader.slice(7) : null;
    if (!idToken) return res.status(401).json({ success: false, error: "Thiếu token xác thực." });

    const decoded = await admin.auth().verifyIdToken(idToken);
    if (decoded.admin !== true) {
      return res.status(403).json({ success: false, error: "Không có quyền quản trị." });
    }
    req.adminUid = decoded.uid;
    next();
  } catch (err) {
    return res.status(401).json({ success: false, error: "Token không hợp lệ hoặc đã hết hạn." });
  }
}

router.use(requireAdmin);

// ---------------------------------------------------------------------------
// PRODUCTS — accList được tách khỏi document public "products" sang
// collection riêng "productStock" (client không bao giờ đọc được, xem rules).
// ---------------------------------------------------------------------------

// Lấy accList hiện tại của 1 sản phẩm (cho form sửa / màn hình duyệt đơn)
router.get("/products/:id/stock", async (req, res) => {
  const snap = await db.collection("productStock").doc(req.params.id).get();
  const accounts = snap.exists ? (snap.data().accounts || []) : [];
  res.json({ success: true, accounts }); // mỗi account: { id, user, pass }
});

// Tạo / cập nhật sản phẩm
router.post("/products", async (req, res) => {
  const { id, name, code, category, price, desc, imgs, accNote, feat, vip, hidden,
          accListText, stockCount: manualStockCount, unlimitedStock } = req.body;

  // Parse textarea "user|pass" mỗi dòng -> gán id ổn định cho từng account
  const accounts = String(accListText || "")
    .split("\n").map(s => s.trim()).filter(Boolean)
    .map(line => {
      const idx = line.indexOf("|");
      const user = idx === -1 ? line : line.slice(0, idx).trim();
      const pass = idx === -1 ? "" : line.slice(idx + 1).trim();
      return { id: db.collection("_").doc().id, user, pass }; // id random ổn định
    });

  const isUnlimited = !accounts.length && !!unlimitedStock;
  const stockCount = accounts.length ? accounts.length
                    : isUnlimited ? -1
                    : Number(manualStockCount || 0);

  const productData = {
    name: String(name || "").trim(),
    code: String(code || "").trim(),
    category: String(category || "").trim(),
    price: Number(price || 0),
    desc: String(desc || "").trim(),
    imgs: Array.isArray(imgs) ? imgs : [],
    accNote: String(accNote || "").trim(),
    feat: !!feat,
    vip: !!vip,
    hidden: !!hidden,
    stockCount,
    unlimitedStock: isUnlimited,
    at: Date.now()
  };

  const productRef = id ? db.collection("products").doc(id) : db.collection("products").doc();
  const stockRef = db.collection("productStock").doc(productRef.id);

  const batch = db.batch();
  if (id) batch.update(productRef, productData);
  else batch.set(productRef, { ...productData, soldCount: 0 });
  // Chỉ ghi đè kho khi admin thực sự có nhập accListText (tránh xóa mất kho
  // cũ nếu form sửa không đụng tới phần accList)
  if (accListText !== undefined) batch.set(stockRef, { accounts }, { merge: false });

  await batch.commit();
  res.json({ success: true, productId: productRef.id });
});

router.patch("/products/:id/visibility", async (req, res) => {
  await db.collection("products").doc(req.params.id).update({ hidden: !!req.body.hidden });
  res.json({ success: true });
});

router.delete("/products/:id", async (req, res) => {
  const batch = db.batch();
  batch.delete(db.collection("products").doc(req.params.id));
  batch.delete(db.collection("productStock").doc(req.params.id));
  await batch.commit();
  res.json({ success: true });
});

// ---------------------------------------------------------------------------
// ORDERS
// ---------------------------------------------------------------------------

// Duyệt đơn: admin chọn CHÍNH XÁC 1 account bằng accountId lấy từ
// GET /products/:id/stock — không còn so khớp text user/pass như bản cũ,
// nên không còn rủi ro xóa nhầm account trong kho.
router.post("/orders/:id/approve", async (req, res) => {
  const orderId = req.params.id;
  const { accountId, accNote } = req.body;

  await db.runTransaction(async (tx) => {
    const orderRef = db.collection("orders").doc(orderId);
    const orderSnap = await tx.get(orderRef);
    if (!orderSnap.exists) throw new Error("Không tìm thấy đơn hàng.");
    const order = orderSnap.data();
    if (order.status === "done") throw new Error("Đơn đã được duyệt trước đó.");

    let secret = { accNote: String(accNote || "").trim() };

    if (order.productId) {
      const productRef = db.collection("products").doc(order.productId);
      const stockRef = db.collection("productStock").doc(order.productId);
      const stockSnap = await tx.get(stockRef);
      const accounts = stockSnap.exists ? (stockSnap.data().accounts || []) : [];

      if (accounts.length) {
        const idx = accountId ? accounts.findIndex(a => a.id === accountId) : 0;
        if (idx === -1) throw new Error("Tài khoản trong kho đã bị lấy bởi đơn khác, vui lòng thử lại.");
        const chosen = accounts[idx];
        secret.accUser = chosen.user;
        secret.accPass = chosen.pass;
        const remaining = accounts.filter((_, i) => i !== idx);
        tx.set(stockRef, { accounts: remaining });
        tx.update(productRef, { stockCount: remaining.length, soldCount: admin.firestore.FieldValue.increment(1) });
      } else {
        tx.update(productRef, { soldCount: admin.firestore.FieldValue.increment(1) });
      }
    }

    tx.update(orderRef, { status: "done", secret, completedAt: Date.now() });
  });

  res.json({ success: true });
});

router.post("/orders/:id/cancel", async (req, res) => {
  await db.collection("orders").doc(req.params.id).update({ status: "cancelled", cancelledAt: Date.now() });
  res.json({ success: true });
});

// ---------------------------------------------------------------------------
// TOPUPS — cộng tiền vào ví chỉ xảy ra ở đây, trong 1 transaction.
// ---------------------------------------------------------------------------
router.post("/topups/:id/approve", async (req, res) => {
  const topupId = req.params.id;

  await db.runTransaction(async (tx) => {
    const topupRef = db.collection("topups").doc(topupId);
    const topupSnap = await tx.get(topupRef);
    if (!topupSnap.exists) throw new Error("Không tìm thấy lệnh nạp.");
    const topup = topupSnap.data();
    if (topup.status === "approved") throw new Error("Lệnh nạp đã được duyệt trước đó.");

    const configSnap = await tx.get(db.collection("config").doc("main"));
    const feeRate = Number(configSnap.data()?.cardDiscount ?? 20);
    const credit = topup.method === "card"
      ? Math.round(Number(topup.amount || 0) * (100 - feeRate) / 100)
      : Number(topup.amount || 0);

    tx.update(topupRef, { status: "approved", approvedAt: Date.now(), credit });
    tx.update(db.collection("users").doc(topup.uid), { balance: admin.firestore.FieldValue.increment(credit) });
  });

  res.json({ success: true });
});

router.post("/topups/:id/reject", async (req, res) => {
  await db.collection("topups").doc(req.params.id).update({ status: "rejected", rejectedAt: Date.now() });
  res.json({ success: true });
});

// ---------------------------------------------------------------------------
// USERS — sửa số dư thủ công (ví dụ hoàn tiền) — chỉ admin, có log.
// ---------------------------------------------------------------------------
router.post("/users/:uid/balance", async (req, res) => {
  const balance = Number(req.body.balance || 0);
  if (!Number.isFinite(balance) || balance < 0) {
    return res.status(400).json({ success: false, error: "Số dư không hợp lệ." });
  }
  await db.collection("users").doc(req.params.uid).update({ balance });
  await db.collection("balanceAdjustLogs").add({
    uid: req.params.uid, newBalance: balance, byAdmin: req.adminUid, at: Date.now()
  });
  res.json({ success: true });
});

// ---------------------------------------------------------------------------
// CONFIG
// ---------------------------------------------------------------------------
router.post("/config", async (req, res) => {
  await db.collection("config").doc("main").set(req.body, { merge: true });
  res.json({ success: true });
});

module.exports = router;

/**
 * Trong file server chính (vd. index.js của arus-store-api), mount route này:
 *
 *   const adminRoutes = require("./admin-api-routes");
 *   app.use("/api/admin", adminRoutes);
 *
 * -> các endpoint cuối cùng: POST /api/admin/products,
 *    POST /api/admin/orders/:id/approve, POST /api/admin/topups/:id/approve, v.v.
 */
