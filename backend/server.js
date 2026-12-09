const express = require("express");
const cors = require("cors");
const crypto = require("crypto");
const admin = require("firebase-admin");

// Cấu hình Firebase Admin (Bạn cần tải file serviceAccountKey.json từ Firebase Console về và để cùng thư mục, hoặc dùng biến môi trường)
const serviceAccount = require("./serviceAccountKey.json"); // Thay bằng đường dẫn thực tế của bạn
admin.initializeApp({
  credential: admin.credential.cert(serviceAccount)
});
const db = admin.firestore();

const app = express();
app.use(cors());

// ⚠️ QUAN TRỌNG: SePay gửi Webhook dạng POST, ta cần parse dữ liệu JSON
app.use(express.json());

// Hàm API Verify Firebase (Giữ nguyên như cũ)
// ... (code xác thực token Firebase của bạn) ...

// ==========================================
// WEBHOOK SEPAY (Xử lý tự động cộng tiền)
// ==========================================
app.post("/api/webhooks/sepay", async (req, res) => {
  try {
    console.log("1. Đã nhận Webhook từ SePay!");
    console.log("2. Dữ liệu gốc:", JSON.stringify(req.body, null, 2)); // In ra để xem SePay gửi gì

    const payload = req.body;
    
    // SePay thường trả về trường 'content' hoặc 'description' làm nội dung CK
    let memo = payload.content || payload.description || "";
    
    // Cắt bỏ chữ "DH" nếu Frontend cũ còn sót lại (để tương thích ngược)
    memo = memo.replace(/^DH/, "").trim();
    
    // Lấy số tiền thực nhận (SePay dùng transferAmount)
    const amount = Number(payload.transferAmount);

    if (!memo) {
      console.log("❌ Lỗi: Nội dung chuyển khoản rỗng.");
      return res.status(200).json({ success: true, message: "Empty memo" });
    }

    console.log(`3. Đang tìm đơn hàng có mã: "${memo}" với số tiền: ${amount}`);

    // Tìm đơn nạp hoặc đơn mua trong Firestore
    const topupRef = db.collection("topups").doc(memo);
    const orderRef = db.collection("orders").doc(memo);

    const [topupSnap, orderSnap] = await Promise.all([topupRef.get(), orderRef.get()]);

    // --- TRƯỜNG HỢP 1: LÀ LỆNH NẠP TIỀN ---
    if (topupSnap.exists) {
      const topup = topupSnap.data();
      if (topup.status === "approved") {
        console.log("✅ Lệnh nạp này đã được duyệt trước đó rồi.");
        return res.status(200).json({ success: true });
      }

      if (amount < Number(topup.amount)) {
        console.log("❌ Lỗi: Số tiền chuyển khoản bị thiếu.");
        return res.status(200).json({ success: true, message: "Amount mismatch" });
      }

      // Tiến hành cộng tiền (Dùng Transaction để an toàn)
      await db.runTransaction(async (t) => {
        const userRef = db.collection("users").doc(topup.uid);
        const userSnap = await t.get(userRef);
        const currentBalance = Number(userSnap.data()?.balance || 0);

        // Cập nhật số dư
        t.update(userRef, { balance: currentBalance + amount });
        // Cập nhật trạng thái lệnh nạp
        t.update(topupRef, {
          status: "approved",
          approvedAt: Date.now(),
          adminNote: `SePay Webhook (Mã GD: ${payload.referenceCode || payload.id})`
        });
      });

      console.log(`✅ THÀNH CÔNG: Đã cộng ${amount}đ vào ví của user ${topup.uid}`);
      return res.status(200).json({ success: true });
    }

    // --- TRƯỜNG HỢP 2: LÀ ĐƠN MUA ACC (Chuyển khoản mua) ---
    if (orderSnap.exists) {
      const order = orderSnap.data();
      if (order.status === "done") {
        return res.status(200).json({ success: true });
      }
      
      // Nếu là đơn chờ thanh toán (pending)
      if (order.status === "pending") {
         // Cập nhật sang trạng thái chờ giao (do có thể hết kho, admin cần xử lý hoặc auto giao)
         // Ở đây backend của bạn nên có hàm tự động giao acc (giống code Cloud Function cũ)
         // Tạm thời mình sẽ update trạng thái thành paid_unfulfilled (Đã TT - Chờ giao)
         await orderRef.update({
             status: "paid_unfulfilled",
             paidAt: Date.now(),
             adminNote: `SePay xác nhận (Mã GD: ${payload.referenceCode || payload.id})`
         });
         console.log(`✅ Đơn mua acc ${memo} đã được thanh toán. Vào Admin để bấm Giao Acc.`);
         return res.status(200).json({ success: true });
      }
    }

    console.log(`❌ LỖI: Không tìm thấy Mã đơn "${memo}" trong Database (Firestore).`);
    return res.status(200).json({ success: true, message: "Not found" });

  } catch (error) {
    console.error("🚨 LỖI BACKEND KHI XỬ LÝ WEBHOOK:", error);
    return res.status(200).json({ success: true, message: "Internal Server Error" });
  }
});

app.get("/health", (req, res) => res.send("OK"));

const PORT = process.env.PORT || 10000;
app.listen(PORT, () => console.log(`ARUS STORE API listening on ${PORT}`));
