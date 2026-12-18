# Thiết kế Nhật ký kiểm toán (Audit Log) chống sửa xóa phục vụ thanh tra

> **Nhóm chuyên môn:** Tích hợp Web/App & Fintech Việt Nam | **Kho độc lập:** `vbc-official/fnt-audit-log-immutable-trail` | **Giấy phép:** MIT

Thiết kế hệ thống Nhật ký kiểm toán (Audit Log) bất biến (Append-Only), lưu vết đầy đủ ai đã làm gì, khi nào, thay đổi dữ liệu gì (Before/After diff), kèm chuỗi băm liên kết (Hash Chain) chống sửa xóa phục vụ kiểm toán và thanh tra.

---

## 1. Chức năng cốt lõi của Skill

Skill này giúp AI Agent và người dùng thực hiện trọn vẹn nghiệp vụ **Thiết kế Nhật ký kiểm toán (Audit Log) chống sửa xóa phục vụ thanh tra** theo quy trình chuẩn hóa:
1. **Kiểm tra & thu thập đủ đầu vào bắt buộc:** Tự động rà soát 4 trường dữ liệu đầu vào trước khi xử lý.
2. **Thực thi theo quy trình 5 bước chuẩn:** Dẫn dắt từng bước từ phân tích điều kiện, áp dụng căn cứ pháp lý đến hoàn thiện hồ sơ/kết quả đầu ra.
3. **Kiểm soát rủi ro & nghiệm thu:** Áp dụng các quy tắc kiểm soát bắt buộc, cảnh báo lỗi thường gặp và xuất checklist nghiệm thu 4 điểm.

## 2. Khi nào kích hoạt & Câu lệnh gọi mẫu

- Hệ thống tài chính, ví điện tử, kế toán, hóa đơn hoặc phần mềm y tế/nhân sự cần truy vết mọi thao tác nhạy cảm (sửa giá, duyệt rút tiền, phân quyền, xuất dữ liệu).
- Cần đáp ứng yêu cầu kiểm toán nội bộ, thanh tra thuế hoặc tiêu chuẩn bảo mật ISO 27001 / PCI-DSS.
- Cần phát hiện nếu có ai đó (kể cả quản trị viên DB) cố tình sửa hoặc xóa dòng nhật ký trong quá khứ.

**Ví dụ câu lệnh gọi AI Agent (Prompt mẫu):**
- *"Áp dụng skill `fnt-audit-log-immutable-trail` để thực hiện: Thiết kế Nhật ký kiểm toán (Audit Log) chống sửa xóa phục vụ thanh tra."*
- *"Kiểm tra dữ liệu đầu vào và lập checklist nghiệm thu cho nghiệp vụ Thiết kế Nhật ký kiểm toán (Audit Log) chống sửa xóa phục vụ thanh tra."*
- *"Hướng dẫn chi tiết từng bước và cảnh báo lỗi thường gặp khi làm Thiết kế Nhật ký kiểm toán (Audit Log) chống sửa xóa phục vụ thanh tra."*

## 3. Căn cứ pháp lý & Chuẩn nghiệp vụ

- Luật An toàn thông tin mạng, Luật Bảo vệ dữ liệu cá nhân 91/2025/QH15 & Nghị định 356/2025/NĐ-CP (kiểm soát truy cập và lưu vết xử lý dữ liệu nhạy cảm).
- Nguyên tắc Append-Only Log và Hash Chaining (mỗi bản ghi chứa `prev_hash` là mã SHA-256 của bản ghi liền trước, tương tự sổ cái mật mã).
- Phân quyền DB theo nguyên tắc Least Privilege: tài khoản ứng dụng chỉ có quyền `INSERT` và `SELECT` trên bảng audit_logs, thu hồi quyền `UPDATE` và `DELETE`.

## 4. Dữ liệu đầu vào cần chuẩn bị

| Trường dữ liệu | Mô tả & Yêu cầu cụ thể |
| :--- | :--- |
| **Danh sách sự kiện cần kiểm toán** | Các hành động quan trọng: LOGIN_FAILED, ROLE_CHANGED, WALLET_ADJUST, ORDER_REFUND, EXPORT_PII, CONFIG_UPDATED. |
| **Ngữ cảnh người thực hiện (Actor Context)** | actor_id, actor_role, tenant_id, ip_address, user_agent, request_id/trace_id. |
| **Chính sách che giấu dữ liệu nhạy cảm** | Danh sách trường cấm lưu plaintext vào audit log (password, token, secret_key, số thẻ đầy đủ). |
| **Thời gian lưu trữ (Retention Policy)** | Thời gian lưu nóng trên DB (ví dụ 12 tháng) và lưu trữ lạnh (S3/Object Lock WORM) cho 5-10 năm. |

**Mẫu JSON đầu vào (`input.json`):**
```json
{
  "Danh sách sự kiện cần kiểm toán": "<Các hành động quan trọng: LOGIN_FAILED, ROLE_CHA>",
  "Ngữ cảnh người thực hiện (Actor Context)": "<actor_id, actor_role, tenant_id, ip_address, use>",
  "Chính sách che giấu dữ liệu nhạy cảm": "<Danh sách trường cấm lưu plaintext vào audit log>",
  "Thời gian lưu trữ (Retention Policy)": "<Thời gian lưu nóng trên DB (ví dụ 12 tháng) và l>"
}
```

## 5. Quy trình thực hiện chi tiết từng bước

### Bước 1: Thiết kế bảng Audit Log phân vùng và khóa quyền sửa xóa
  - Tạo bảng `audit_logs` (partitioned theo tháng) với các cột: seq_id, tenant_id, actor_id, actor_type, action, resource_type, resource_id, old_values (JSONB), new_values (JSONB), metadata, prev_hash, row_hash, created_at.
  - Trên PostgreSQL, chạy `REVOKE UPDATE, DELETE ON audit_logs FROM app_user;` hoặc tạo Trigger chặn mọi lệnh UPDATE/DELETE để đảm bảo tính bất biến.

### Bước 2: Chuẩn hóa dữ liệu Diff và che giấu PII/Secret
  - Chỉ lưu các trường thực sự thay đổi (before/after diff) thay vì dump toàn bộ object khổng lồ.
  - Chạy hàm `redactSensitiveFields()` để tự động thay thế mật khẩu, API key, access token bằng `***REDACTED***` trước khi ghi log.

### Bước 3: Tính toán Hash Chain phát hiện giả mạo (Tamper-Evident)
  - Lấy `row_hash` của bản ghi gần nhất làm `prev_hash` cho bản ghi mới (hoặc tính theo từng ngày/partition để tránh bottleneck khóa toàn bảng).
  - Tính `row_hash = SHA-256(prev_hash + '|' + seq_id + '|' + actor_id + '|' + action + '|' + resource_id + '|' + canonical_json(new_values) + '|' + created_at)`.

### Bước 4: Tích hợp ghi Audit Log gắn liền với Transaction nghiệp vụ
  - Với các thao tác tài chính/phân quyền tối quan trọng, ghi audit log trong cùng DB Transaction với thay đổi dữ liệu để đảm bảo 'không có thay đổi nào thoát khỏi audit'.
  - Với các sự kiện đọc/xuất báo cáo tần suất cao, đẩy qua hàng đợi bất đồng bộ để không làm chậm trải nghiệm người dùng.

### Bước 5: Xây dựng công cụ kiểm chứng toàn vẹn và lưu trữ lạnh (Archive)
  - Viết script verifyAuditChain(fromSeq, toSeq) duyệt tuần tự và tính lại SHA-256 để chứng minh chuỗi log không bị chỉnh sửa hay đứt gãy.
  - Định kỳ xuất các partition cũ hơn 12 tháng sang Object Storage có bật chế độ WORM (Write-Once-Read-Many) để lưu trữ dài hạn tiết kiệm chi phí.

## 6. Công thức, Định mức & Quy tắc kiểm soát

- Nguyên tắc quyền DB: `app_user` chỉ được cấp `INSERT, SELECT` trên bảng `audit_logs`; nghiêm cấm `UPDATE, DELETE`.
- Công thức Hash Chain: `row_hash = SHA256(prev_hash + '|' + canonicalPayload)` đảm bảo sửa hoặc xóa 1 dòng giữa chừng sẽ làm gãy toàn bộ chuỗi hash phía sau.
- Tuyệt đối không lưu password, OTP, private key hoặc JWT token vào `old_values` / `new_values`.

## 7. Lỗi thường gặp & Checklist nghiệm thu

### Lỗi thực tế cần tránh
- [!] Ghi audit log bằng `console.log` ra file text rồi bị xoay vòng (log rotation) xóa mất sau 7 ngày, không truy vấn được khi có tranh chấp.
- [!] Lưu cả mật khẩu hoặc secret key mới đổi vào cột `new_values` tạo ra lỗ hổng bảo mật nghiêm trọng.
- [!] Dùng khóa toàn cục trên 1 dòng `prev_hash` cho toàn bộ hệ thống có traffic cực cao mà không chia theo partition/ngày gây nghẽn (lock contention).

### Checklist đầu ra bắt buộc
- [ ] Migration tạo bảng `audit_logs` (partitioned) kèm Trigger/Permission chặn UPDATE và DELETE.
- [ ] AuditLogger helper tự động tính diff before/after, redact trường nhạy cảm và gắn request_id.
- [ ] Hàm/Script kiểm tra tính toàn vẹn Hash Chain (verifyAuditIntegrity).
- [ ] Tài liệu quy trình tra cứu và xuất dữ liệu phục vụ thanh tra/kiểm toán.

## 8. Hướng dẫn Cài đặt & Cấu trúc Kho

### Cài đặt trực tiếp vào dự án / công cụ AI
```bash
git clone https://github.com/vbc-official/fnt-audit-log-immutable-trail.git
```

- **Antigravity Plugin:** chép thư mục này vào `%USERPROFILE%\.gemini\config\plugins\fnt-audit-log-immutable-trail` (Windows) hoặc `~/.gemini/config/plugins/fnt-audit-log-immutable-trail` (macOS/Linux).
- **Standalone Skill (Antigravity / Claude Code / Codex / Cursor / Gemini CLI):** chép `skills/fnt-audit-log-immutable-trail/` vào `.agents/skills/fnt-audit-log-immutable-trail` hoặc `.claude/skills/fnt-audit-log-immutable-trail`.

### Cấu trúc tệp trong Repository
```text
fnt-audit-log-immutable-trail/
├── SKILL.md                              # Hướng dẫn chuẩn cho AI Agent (YAML + 6 mục)
├── skills/fnt-audit-log-immutable-trail/SKILL.md         # Bản tương thích Plugin/Agents
├── plugin.json                           # Metadata Antigravity Plugin
├── README.md                             # Tài liệu hướng dẫn đầy đủ
└── assets/icon.svg
```

## Giấy phép

MIT License - Copyright (c) 2026 Vietnam Enterprise Community Development Co., Ltd. (VBC).
