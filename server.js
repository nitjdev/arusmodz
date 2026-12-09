require('dotenv').config();
const express = require('express');
const cors = require('cors');
const admin = require('firebase-admin');
const axios = require('axios');

// ==========================================
// 1. KHỞI TẠO FIREBASE ADMIN
// ==========================================
if (!admin.apps.length) {
  admin.initializeApp({
    credential: admin.credential.cert({
      projectId: process.env.FIREBASE_PROJECT_ID,
      clientEmail: process.env.FIREBASE_CLIENT_EMAIL,
      // Xử lý ký tự xuống dòng trong biến môi trường
      privateKey: process.env.FIREBASE_PRIVATE_KEY.replace(/\\n/g, '\n'),
    })
  });
}

const db = admin.firestore();
const app = express();

app.use(cors()); // Cho phép Frontend gọi API
app.use(express.json()); // Parse JSON body

// ==========================================
// 2. MIDDLEWARE XÁC THỰC (BẢO MẬT)
// ==========================================
// Hàm kiểm tra token Firebase gửi lên từ Frontend
const verifyToken = async (req, res, next) => {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ success: false, error: 'Không có token xác thực. Vui lòng đăng nhập.' });
  }

  const idToken = authHeader.split('Bearer ')[1];
  try {
    const decodedToken = await admin.auth().verifyIdToken(idToken);
    req.user = decodedToken; // Lưu thông tin user (uid, email) vào request
    next();
  } catch (error) {
    console.error('Lỗi xác thực token:', error);
    return res.status(401).json({ success: false, error: 'Phiên đăng nhập hết hạn hoặc không hợp lệ.' });
  }
};

// ==========================================
// 3. CÁC API ENDPOINTS
// ==========================================

/**
 * API: Xác thực Cloudflare Turnstile
 * Endpoint: POST /api/auth/turnstile/verify
 */
app.post('/api/auth/turnstile/verify', async (req, res) => {
  try {
    const { token, action } = req.body;
    if (!token) {
      return res.status(400).json({ success: false, error: 'Thiếu Turnstile token.' });
    }

    const response = await axios.post(
      'https://challenges.cloudflare.com/turnstile/v0/siteverify',
      new URLSearchParams({
        secret: process.env.TURNSTILE_SECRET_KEY,
        response: token,
        remoteip: req.ip
      }),
      { headers: { 'Content-Type': 'application/x-www-form-urlencoded' } }
    );

    if (!response.data.success) {
      return res.status(400).json({ success: false, error: 'Xác thực Cloudflare Turnstile thất bại.' });
    }
    
    // (Tùy chọn) Kiểm tra action có khớp không
    if (response.data.action !== action) {
      return res.status(400).json({ success: false, error: 'Hành động xác thực không khớp.' });
    }

    res.json({ success: true, message: 'Xác thực thành công' });
  } catch (error) {
    console.error('Lỗi Turnstile:', error.response?.data || error.message);
    res.status(500).json({ success: false, error: 'Lỗi server khi xác thực Turnstile.' });
  }
});

/**
 * API: Mua hàng bằng ví (Trừ tiền + Cấp Acc)
 * Endpoint: POST /api/orders/wallet
 */
app.post('/api/orders/wallet', verifyToken, async (req, res) => {
  const { productId } = req.body;
  const uid = req.user.uid;

  if (!productId) return res.status(400).json({ success: false, error: 'Thiếu mã sản phẩm.' });

  try {
    const result = await db.runTransaction(async (transaction) => {
      const userRef = db.collection('users').doc(uid);
      const productRef = db.collection('products').doc(productId);

      const userDoc = await transaction.get(userRef);
      const productDoc = await transaction.get(productRef);

      if (!userDoc.exists) throw new Error('Không tìm thấy thông tin người dùng.');
      if (!productDoc.exists) throw new Error('Sản phẩm không tồn tại.');

      const userData = userDoc.data();
      const productData = productDoc.data();

      if (productData.hidden || productData.status === 'sold') throw new Error('Sản phẩm đã ngừng bán.');
      
      const avail = Number(productData.stockCount || 0) - Number(productData.reservedCount || 0);
      if (avail <= 0) throw new Error('Sản phẩm đã hết hàng.');

      const price = Number(productData.price || 0);
      if (Number(userData.balance || 0) < price) throw new Error('Số dư ví không đủ.');

      // Trừ tiền user
      transaction.update(userRef, { balance: Number(userData.balance) - price });

      // Tăng số lượng đã bán, giảm kho
      transaction.update(productRef, { 
        soldCount: Number(productData.soldCount || 0) + 1,
        stockCount: Math.max(0, Number(productData.stockCount || 0) - 1)
      });

      // Tạo đơn hàng mới
      const orderRef = db.collection('orders').doc(); // Tự sinh ID
      const orderData = {
        uid: uid,
        item: { id: productId, code: productData.code, name: productData.name, price: price },
        total: price,
        status: 'done', // Thanh toán ví xong là done luôn
        payMethod: 'wallet',
        at: Date.now(),
        // LẤY THÔNG TIN ACC TỪ KHO (Giả lập: Lấy acc đầu tiên trong mảng. Thực tế bạn cần thiết kế DB chứa acc)
        secret: {
          accUser: 'acc_user_mau_' + Math.floor(Math.random() * 1000),
          accPass: 'pass_mau_123',
          accNote: 'Hướng dẫn sử dụng: Đổi mật khẩu ngay sau khi đăng nhập.'
        }
      };
      
      transaction.set(orderRef, orderData);

      return { orderId: orderRef.id };
    });

    res.json({ success: true, orderId: result.orderId, message: 'Mua hàng thành công.' });
  } catch (error) {
    console.error('Lỗi mua ví:', error);
    res.status(400).json({ success: false, error: error.message });
  }
});

/**
 * API: Tạo đơn hàng chuyển khoản (VietQR)
 * Endpoint: POST /api/orders/bank
 */
app.post('/api/orders/bank', verifyToken, async (req, res) => {
  const { productId } = req.body;
  const uid = req.user.uid;

  if (!productId) return res.status(400).json({ success: false, error: 'Thiếu mã sản phẩm.' });

  try {
    const productDoc = await db.collection('products').doc(productId).get();
    if (!productDoc.exists) return res.status(404).json({ success: false, error: 'Sản phẩm không tồn tại.' });
    
    const productData = productDoc.data();
    const avail = Number(productData.stockCount || 0) - Number(productData.reservedCount || 0);
    if (avail <= 0) return res.status(400).json({ success: false, error: 'Sản phẩm đã hết hàng.' });

    const orderRef = db.collection('orders').doc();
    await orderRef.set({
      uid: uid,
      item: { id: productId, code: productData.code, name: productData.name, price: Number(productData.price) },
      total: Number(productData.price),
      status: 'pending',
      payMethod: 'bank',
      at: Date.now()
    });

    // Tạm giữ hàng (Reserved)
    await db.collection('products').doc(productId).update({
      reservedCount: admin.firestore.FieldValue.increment(1)
    });

    res.json({ success: true, orderId: orderRef.id, message: 'Tạo đơn hàng thành công.' });
  } catch (error) {
    console.error('Lỗi tạo đơn bank:', error);
    res.status(500).json({ success: false, error: 'Lỗi server khi tạo đơn hàng.' });
  }
});

/**
 * API: Hủy đơn hàng
 * Endpoint: POST /api/orders/:id/cancel
 */
app.post('/api/orders/:id/cancel', verifyToken, async (req, res) => {
  const { id } = req.params;
  const uid = req.user.uid;

  try {
    const orderRef = db.collection('orders').doc(id);
    const orderDoc = await orderRef.get();

    if (!orderDoc.exists) return res.status(404).json({ success: false, error: 'Không tìm thấy đơn hàng.' });
    const orderData = orderDoc.data();

    if (orderData.uid !== uid) return res.status(403).json({ success: false, error: 'Không có quyền hủy đơn này.' });
    if (orderData.status !== 'pending') return res.status(400).json({ success: false, error: 'Chỉ có thể hủy đơn đang chờ thanh toán.' });

    // Cập nhật trạng thái đơn
    await orderRef.update({ status: 'cancelled', cancelledAt: Date.now() });

    // Hoàn lại kho (Giảm reservedCount)
    if (orderData.item && orderData.item.id) {
      await db.collection('products').doc(orderData.item.id).update({
        reservedCount: admin.firestore.FieldValue.increment(-1)
      });
    }

    res.json({ success: true, message: 'Đã hủy đơn hàng.' });
  } catch (error) {
    console.error('Lỗi hủy đơn:', error);
    res.status(500).json({ success: false, error: 'Lỗi server khi hủy đơn hàng.' });
  }
});

/**
 * API: Tạo lệnh nạp tiền qua Ngân hàng (SePay)
 * Endpoint: POST /api/topups/bank
 */
app.post('/api/topups/bank', verifyToken, async (req, res) => {
  const { amount } = req.body;
  const uid = req.user.uid;

  if (!amount || amount < 10000) return res.status(400).json({ success: false, error: 'Số tiền nạp tối thiểu là 10.000đ.' });

  try {
    const topupRef = db.collection('topups').doc();
    const memo = 'NAP' + topupRef.id.substring(0, 6).toUpperCase();
    
    await topupRef.set({
      uid: uid,
      amount: Number(amount),
      method: 'bank',
      status: 'pending',
      memo: memo,
      at: Date.now()
    });

    res.json({ success: true, topupId: topupRef.id, memo: memo });
  } catch (error) {
    console.error('Lỗi tạo nạp bank:', error);
    res.status(500).json({ success: false, error: 'Lỗi server khi tạo lệnh nạp.' });
  }
});

/**
 * API: Gửi thẻ cào
 * Endpoint: POST /api/topups/card
 */
app.post('/api/topups/card', verifyToken, async (req, res) => {
  const { telco, amount, serial, pin } = req.body;
  const uid = req.user.uid;

  if (!telco || !amount || !serial || !pin) return res.status(400).json({ success: false, error: 'Vui lòng nhập đầy đủ thông tin thẻ.' });

  try {
    // TODO: Tích hợp API gạch thẻ của bạn ở đây (ví dụ: thesieure.com, gachthe.vn)
    // Hiện tại mình giả lập trạng thái "verifying" (Chờ duyệt)
    
    const topupRef = db.collection('topups').doc();
    await topupRef.set({
      uid: uid,
      amount: Number(amount),
      telco: telco,
      serial: serial,
      pin: pin,
      method: 'card',
      status: 'verifying', // Chuyển sang verifying chờ admin duyệt hoặc webhook
      at: Date.now()
    });

    res.json({ success: true, topupId: topupRef.id, message: 'Đã gửi thẻ thành công, vui lòng chờ duyệt.' });
  } catch (error) {
    console.error('Lỗi gửi thẻ:', error);
    res.status(500).json({ success: false, error: 'Lỗi server khi gửi thẻ.' });
  }
});

// ==========================================
// 4. WEBHOOK SEPAY (TỰ ĐỘNG CỘNG TIỀN)
// ==========================================
/**
 * Bạn cần cài đặt Webhook trên Dashboard SePay trỏ về: https://domain-cua-ban.com/api/webhooks/sepay
 * API này KHÔNG dùng verifyToken vì SePay gọi trực tiếp, thay vào đó dùng API Key trong Header.
 */
app.post('/api/webhooks/sepay', async (req, res) => {
  try {
    // (Bảo mật) Kiểm tra API Key từ SePay gửi lên
    const authHeader = req.headers.authorization;
    const SEPAY_WEBHOOK_KEY = 'YOUR_SEPAY_WEBHOOK_API_KEY'; // Điền API key lấy từ SePay
    if (authHeader !== `Bearer ${SEPAY_WEBHOOK_KEY}`) {
      return res.status(401).json({ success: false, error: 'Unauthorized' });
    }

    const { content, transferAmount } = req.body;
    // content có dạng: "NAP123456" hoặc "NAP123456 chuyen tien"
    
    const match = content.match(/NAP([A-Z0-9]{6})/i);
    if (!match) return res.status(200).json({ success: true, message: 'Không phải lệnh nạp.' }); // Bỏ qua nếu không đúng cú pháp

    const memoCode = 'NAP' + match[1].toUpperCase();
    const amount = Number(transferAmount);

    // Tìm lệnh nạp tương ứng
    const topupsQuery = await db.collection('topups')
      .where('memo', '==', memoCode)
      .where('status', '==', 'pending')
      .where('method', '==', 'bank')
      .limit(1)
      .get();

    if (topupsQuery.empty) {
      return res.status(200).json({ success: true, message: 'Không tìm thấy lệnh nạp.' });
    }

    const topupDoc = topupsQuery.docs[0];
    const topupData = topupDoc.data();

    // Xử lý cộng tiền trong Transaction
    await db.runTransaction(async (transaction) => {
      const userRef = db.collection('users').doc(topupData.uid);
      const userDoc = await transaction.get(userRef);
      
      // Cộng tiền cho user
      transaction.update(userRef, { 
        balance: admin.firestore.FieldValue.increment(amount),
        totalTopup: admin.firestore.FieldValue.increment(amount)
      });
      
      // Cập nhật trạng thái lệnh nạp
      transaction.update(topupDoc.ref, {
        status: 'approved',
        approvedAt: Date.now(),
        credit: amount
      });
    });

    console.log(`Đã cộng ${amount}đ cho user ${topupData.uid} qua SePay webhook.`);
    res.status(200).json({ success: true });
  } catch (error) {
    console.error('Lỗi Webhook SePay:', error);
    res.status(500).json({ success: false, error: error.message });
  }
});

// ==========================================
// 5. KHỞI ĐỘNG SERVER
// ==========================================
const PORT = process.env.PORT || 8080;
app.listen(PORT, () => {
  console.log(`🚀 Server Backend đang chạy trên cổng ${PORT}`);
});
