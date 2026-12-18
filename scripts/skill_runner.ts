import fs from "node:fs";
import path from "node:path";

export interface SkillInputSpec {
  field: string;
  detail: string;
}

export interface WorkflowStepSpec {
  stepTitle: string;
  actions: string[];
}

export interface SkillSpecification {
  id: string;
  slug: string;
  title: string;
  description: string;
  category: string;
  language: string;
  inputsRequired: SkillInputSpec[];
  workflowSteps: WorkflowStepSpec[];
  rules: string[];
  pitfalls: string[];
  checklist: string[];
}

export interface ValidationSummary {
  slug: string;
  ready: boolean;
  readinessPercent: number;
  presentFields: string[];
  missingFields: string[];
}

export const SKILL_SPEC: SkillSpecification = {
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
};

export function createInputTemplate(): Record<string, string> {
  const template: Record<string, string> = {};
  for (const item of SKILL_SPEC.inputsRequired) {
    template[item.field] = "";
  }
  return template;
}

export function validateSkillInput(payload: Record<string, unknown>): ValidationSummary {
  const presentFields: string[] = [];
  const missingFields: string[] = [];
  for (const item of SKILL_SPEC.inputsRequired) {
    const raw = payload[item.field];
    const hasValue = raw !== undefined && raw !== null && String(raw).trim().length > 0;
    if (hasValue) presentFields.push(item.field);
    else missingFields.push(item.field);
  }
  const total = SKILL_SPEC.inputsRequired.length;
  const readinessPercent = total > 0 ? Math.round((presentFields.length / total) * 1000) / 10 : 100;
  return { slug: SKILL_SPEC.slug, ready: missingFields.length === 0, readinessPercent, presentFields, missingFields };
}

export function buildDetailedAuditReport(payload: Record<string, unknown>): string {
  const summary = validateSkillInput(payload);
  const lines: string[] = [
    `# Audit Report: [${SKILL_SPEC.id}] ${SKILL_SPEC.title}`,
    `- Ready: ${summary.ready}`,
    `- Readiness: ${summary.readinessPercent}%`,
    `- Missing: ${summary.missingFields.join(", ") || "None"}`,
    "",
    "## Workflow Steps",
  ];
  SKILL_SPEC.workflowSteps.forEach((step, idx) => {
    lines.push(`${idx + 1}. **${step.stepTitle}**`);
    step.actions.forEach((a) => lines.push(`   - ${a}`));
  });
  lines.push("", "## Guardrails");
  SKILL_SPEC.rules.forEach((r) => lines.push(`- ${r}`));
  return lines.join("\n");
}

function runCli(): void {
  const args = process.argv.slice(2);
  if (args.includes("--checklist")) {
    console.log(SKILL_SPEC.checklist.map((item, idx) => `${idx + 1}. [ ] ${item}`).join("\n"));
    return;
  }
  const tplIdx = args.indexOf("--template");
  if (tplIdx !== -1 && args[tplIdx + 1]) {
    const outPath = path.resolve(args[tplIdx + 1]);
    fs.writeFileSync(outPath, JSON.stringify(createInputTemplate(), null, 2) + "\n", "utf8");
    console.log("Wrote template:", outPath);
    return;
  }
  const valIdx = args.indexOf("--validate");
  if (valIdx !== -1 && args[valIdx + 1]) {
    const parsed = JSON.parse(fs.readFileSync(path.resolve(args[valIdx + 1]), "utf8")) as Record<string, unknown>;
    const result = validateSkillInput(parsed);
    console.log(JSON.stringify(result, null, 2));
    if (!result.ready) process.exitCode = 2;
    return;
  }
  console.log(JSON.stringify({
    id: SKILL_SPEC.id,
    slug: SKILL_SPEC.slug,
    title: SKILL_SPEC.title,
    category: SKILL_SPEC.category,
    inputs: SKILL_SPEC.inputsRequired.map((x) => x.field),
  }, null, 2));
}

if (process.argv[1] && process.argv[1].endsWith("skill_runner.ts")) {
  runCli();
}
