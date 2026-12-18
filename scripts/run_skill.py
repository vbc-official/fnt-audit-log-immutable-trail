#!/usr/bin/env python3
"""Python runner and input validator for fnt-audit-log-immutable-trail."""

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

SKILL_SPEC: Dict[str, Any] = json.loads(r"""{
  "id": "422",
  "slug": "fnt-audit-log-immutable-trail",
  "title": "Thiết kế Nhật ký kiểm toán (Audit Log) chống sửa xóa phục vụ thanh tra",
  "description": "Thiết kế hệ thống Nhật ký kiểm toán (Audit Log) bất biến (Append-Only), lưu vết đầy đủ ai đã làm gì, khi nào, thay đổi dữ liệu gì (Before/After diff), kèm chuỗi băm liên kết (Hash Chain) chống sửa xóa phục vụ kiểm toán và thanh tra.",
  "category": "Tích hợp Web/App & Fintech Việt Nam",
  "language": "vi",
  "nd30Compliant": false,
  "inputsRequired": [
    {
      "field": "Danh sách sự kiện cần kiểm toán",
      "detail": "Các hành động quan trọng: LOGIN_FAILED, ROLE_CHANGED, WALLET_ADJUST, ORDER_REFUND, EXPORT_PII, CONFIG_UPDATED."
    },
    {
      "field": "Ngữ cảnh người thực hiện (Actor Context)",
      "detail": "actor_id, actor_role, tenant_id, ip_address, user_agent, request_id/trace_id."
    },
    {
      "field": "Chính sách che giấu dữ liệu nhạy cảm",
      "detail": "Danh sách trường cấm lưu plaintext vào audit log (password, token, secret_key, số thẻ đầy đủ)."
    },
    {
      "field": "Thời gian lưu trữ (Retention Policy)",
      "detail": "Thời gian lưu nóng trên DB (ví dụ 12 tháng) và lưu trữ lạnh (S3/Object Lock WORM) cho 5-10 năm."
    }
  ],
  "workflowSteps": [
    {
      "stepTitle": "Thiết kế bảng Audit Log phân vùng và khóa quyền sửa xóa",
      "actions": [
        "Tạo bảng `audit_logs` (partitioned theo tháng) với các cột: seq_id, tenant_id, actor_id, actor_type, action, resource_type, resource_id, old_values (JSONB), new_values (JSONB), metadata, prev_hash, row_hash, created_at.",
        "Trên PostgreSQL, chạy `REVOKE UPDATE, DELETE ON audit_logs FROM app_user;` hoặc tạo Trigger chặn mọi lệnh UPDATE/DELETE để đảm bảo tính bất biến."
      ]
    },
    {
      "stepTitle": "Chuẩn hóa dữ liệu Diff và che giấu PII/Secret",
      "actions": [
        "Chỉ lưu các trường thực sự thay đổi (before/after diff) thay vì dump toàn bộ object khổng lồ.",
        "Chạy hàm `redactSensitiveFields()` để tự động thay thế mật khẩu, API key, access token bằng `***REDACTED***` trước khi ghi log."
      ]
    },
    {
      "stepTitle": "Tính toán Hash Chain phát hiện giả mạo (Tamper-Evident)",
      "actions": [
        "Lấy `row_hash` của bản ghi gần nhất làm `prev_hash` cho bản ghi mới (hoặc tính theo từng ngày/partition để tránh bottleneck khóa toàn bảng).",
        "Tính `row_hash = SHA-256(prev_hash + '|' + seq_id + '|' + actor_id + '|' + action + '|' + resource_id + '|' + canonical_json(new_values) + '|' + created_at)`."
      ]
    },
    {
      "stepTitle": "Tích hợp ghi Audit Log gắn liền với Transaction nghiệp vụ",
      "actions": [
        "Với các thao tác tài chính/phân quyền tối quan trọng, ghi audit log trong cùng DB Transaction với thay đổi dữ liệu để đảm bảo 'không có thay đổi nào thoát khỏi audit'.",
        "Với các sự kiện đọc/xuất báo cáo tần suất cao, đẩy qua hàng đợi bất đồng bộ để không làm chậm trải nghiệm người dùng."
      ]
    },
    {
      "stepTitle": "Xây dựng công cụ kiểm chứng toàn vẹn và lưu trữ lạnh (Archive)",
      "actions": [
        "Viết script verifyAuditChain(fromSeq, toSeq) duyệt tuần tự và tính lại SHA-256 để chứng minh chuỗi log không bị chỉnh sửa hay đứt gãy.",
        "Định kỳ xuất các partition cũ hơn 12 tháng sang Object Storage có bật chế độ WORM (Write-Once-Read-Many) để lưu trữ dài hạn tiết kiệm chi phí."
      ]
    }
  ],
  "rules": [
    "Nguyên tắc quyền DB: `app_user` chỉ được cấp `INSERT, SELECT` trên bảng `audit_logs`; nghiêm cấm `UPDATE, DELETE`.",
    "Công thức Hash Chain: `row_hash = SHA256(prev_hash + '|' + canonicalPayload)` đảm bảo sửa hoặc xóa 1 dòng giữa chừng sẽ làm gãy toàn bộ chuỗi hash phía sau.",
    "Tuyệt đối không lưu password, OTP, private key hoặc JWT token vào `old_values` / `new_values`."
  ],
  "pitfalls": [
    "Ghi audit log bằng `console.log` ra file text rồi bị xoay vòng (log rotation) xóa mất sau 7 ngày, không truy vấn được khi có tranh chấp.",
    "Lưu cả mật khẩu hoặc secret key mới đổi vào cột `new_values` tạo ra lỗ hổng bảo mật nghiêm trọng.",
    "Dùng khóa toàn cục trên 1 dòng `prev_hash` cho toàn bộ hệ thống có traffic cực cao mà không chia theo partition/ngày gây nghẽn (lock contention)."
  ],
  "checklist": [
    "Migration tạo bảng `audit_logs` (partitioned) kèm Trigger/Permission chặn UPDATE và DELETE.",
    "AuditLogger helper tự động tính diff before/after, redact trường nhạy cảm và gắn request_id.",
    "Hàm/Script kiểm tra tính toàn vẹn Hash Chain (verifyAuditIntegrity).",
    "Tài liệu quy trình tra cứu và xuất dữ liệu phục vụ thanh tra/kiểm toán."
  ]
}""")


def build_template() -> Dict[str, str]:
    """Create starter JSON keyed by every required field."""
    return {item["field"]: "" for item in SKILL_SPEC["inputsRequired"]}


def validate_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Validate input JSON against required fields."""
    missing: List[str] = []
    present: List[str] = []
    for item in SKILL_SPEC["inputsRequired"]:
        field = item["field"]
        val = payload.get(field)
        if val is None or (isinstance(val, str) and not val.strip()):
            missing.append(field)
        else:
            present.append(field)
    total = len(SKILL_SPEC["inputsRequired"])
    score = round((len(present) / total) * 100, 1) if total else 100.0
    return {
        "skill": SKILL_SPEC["slug"],
        "ready": len(missing) == 0,
        "readinessPercent": score,
        "presentFields": present,
        "missingFields": missing,
    }


def render_runbook(payload: Dict[str, Any]) -> str:
    """Render structured Markdown runbook from supplied inputs."""
    lines = [
        f"# Runbook: [{SKILL_SPEC['id']}] {SKILL_SPEC['title']}",
        f"- Category: {SKILL_SPEC['category']}",
        "",
        "## Provided Inputs",
    ]
    for item in SKILL_SPEC["inputsRequired"]:
        field = item["field"]
        lines.append(f"- **{field}**: {payload.get(field, '<missing>')}")
    lines.append("")
    lines.append("## Workflow Steps")
    for idx, step in enumerate(SKILL_SPEC["workflowSteps"], start=1):
        lines.append(f"{idx}. **{step['stepTitle']}**")
        for act in step["actions"]:
            lines.append(f"   - {act}")
    lines.append("")
    lines.append("## Checklist")
    for chk in SKILL_SPEC["checklist"]:
        lines.append(f"- [ ] {chk}")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=f"Runner for {SKILL_SPEC['slug']}")
    parser.add_argument("--info", action="store_true")
    parser.add_argument("--checklist", action="store_true")
    parser.add_argument("--template", metavar="FILE")
    parser.add_argument("--validate", metavar="FILE")
    parser.add_argument("--runbook", metavar="FILE")
    args = parser.parse_args()

    if args.template:
        out_path = Path(args.template)
        out_path.write_text(json.dumps(build_template(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"Wrote starter input template to {out_path}")
        return 0
    if args.validate:
        data = json.loads(Path(args.validate).read_text(encoding="utf-8"))
        report = validate_payload(data)
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if report["ready"] else 2
    if args.runbook:
        data = json.loads(Path(args.runbook).read_text(encoding="utf-8"))
        print(render_runbook(data))
        return 0
    if args.checklist:
        for idx, chk in enumerate(SKILL_SPEC["checklist"], start=1):
            print(f"{idx}. [ ] {chk}")
        return 0

    print(json.dumps({
        "id": SKILL_SPEC["id"],
        "slug": SKILL_SPEC["slug"],
        "title": SKILL_SPEC["title"],
        "category": SKILL_SPEC["category"],
        "requiredInputCount": len(SKILL_SPEC["inputsRequired"]),
        "workflowStepCount": len(SKILL_SPEC["workflowSteps"]),
    }, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
