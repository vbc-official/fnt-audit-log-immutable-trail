#!/usr/bin/env bash
set -euo pipefail

SKILL_ID="422"
SKILL_SLUG="fnt-audit-log-immutable-trail"
REPO_URL="https://github.com/vbc-official/fnt-audit-log-immutable-trail.git"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

show_help() {
  cat <<EOF
Usage: bash scripts/quickstart.sh [--info | --inputs | --checklist | --template FILE | --validate FILE | --install DIR]
Skill: [${SKILL_ID}] ${SKILL_SLUG}
EOF
}

show_info() {
  printf 'Skill ID: %s\n' "${SKILL_ID}"
  printf 'Slug:     %s\n' "${SKILL_SLUG}"
  printf 'Repo:     %s\n' "${REPO_URL}"
}

show_inputs() {
  printf 'Required inputs for %s:\n' "${SKILL_SLUG}"
  printf '  - %s: %s\n' "Danh sách sự kiện cần kiểm toán" "Các hành động quan trọng: LOGIN_FAILED, ROLE_CHANGED, WALLET_ADJUST, ORDER_REFUND, EXPORT_PII, CONFIG_UPDATED."
  printf '  - %s: %s\n' "Ngữ cảnh người thực hiện (Actor Context)" "actor_id, actor_role, tenant_id, ip_address, user_agent, request_id/trace_id."
  printf '  - %s: %s\n' "Chính sách che giấu dữ liệu nhạy cảm" "Danh sách trường cấm lưu plaintext vào audit log (password, token, secret_key, số thẻ đầy đủ)."
  printf '  - %s: %s\n' "Thời gian lưu trữ (Retention Policy)" "Thời gian lưu nóng trên DB (ví dụ 12 tháng) và lưu trữ lạnh (S3/Object Lock WORM) cho 5-10 năm."
}

show_checklist() {
  printf 'Verification checklist for %s:\n' "${SKILL_SLUG}"
  printf '%s\n' "1. [ ] Migration tạo bảng `audit_logs` (partitioned) kèm Trigger/Permission chặn UPDATE và DELETE."
  printf '%s\n' "2. [ ] AuditLogger helper tự động tính diff before/after, redact trường nhạy cảm và gắn request_id."
  printf '%s\n' "3. [ ] Hàm/Script kiểm tra tính toàn vẹn Hash Chain (verifyAuditIntegrity)."
  printf '%s\n' "4. [ ] Tài liệu quy trình tra cứu và xuất dữ liệu phục vụ thanh tra/kiểm toán."
}

MODE="${1:---info}"
case "${MODE}" in
  --help|-h) show_help ;;
  --info) show_info ;;
  --inputs) show_inputs ;;
  --checklist) show_checklist ;;
  --template)
    OUT_FILE="${2:-input-template.json}"
    if command -v python >/dev/null 2>&1; then python "${SCRIPT_DIR}/run_skill.py" --template "${OUT_FILE}"; else node "${SCRIPT_DIR}/validate_skill.js" --template "${OUT_FILE}"; fi
    ;;
  --validate)
    IN_FILE="${2:?Missing input JSON file path}"
    if command -v python >/dev/null 2>&1; then python "${SCRIPT_DIR}/run_skill.py" --validate "${IN_FILE}"; else node "${SCRIPT_DIR}/validate_skill.js" --validate "${IN_FILE}"; fi
    ;;
  --install)
    TARGET_DIR="${2:-.agents/skills/${SKILL_SLUG}}"
    git clone "${REPO_URL}" "${TARGET_DIR}"
    ;;
  *)
    show_help
    exit 1
    ;;
esac
