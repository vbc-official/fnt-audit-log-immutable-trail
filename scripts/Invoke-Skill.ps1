<#
.SYNOPSIS
PowerShell runner for standalone skill repository fnt-audit-log-immutable-trail.
#>
[CmdletBinding()]
param(
    [ValidateSet('Info', 'Checklist', 'Template', 'Validate', 'InstallLocal')]
    [string]$Mode = 'Info',
    [string]$Path = '',
    [string]$TargetDir = '.agents/skills/fnt-audit-log-immutable-trail'
)

$ErrorActionPreference = 'Stop'
$SkillId = '422'
$SkillSlug = 'fnt-audit-log-immutable-trail'
$RepoUrl = 'https://github.com/vbc-official/fnt-audit-log-immutable-trail.git'

$RequiredInputs = @(
    @{ Field = 'Danh sách sự kiện cần kiểm toán'; Detail = 'Các hành động quan trọng: LOGIN_FAILED, ROLE_CHANGED, WALLET_ADJUST, ORDER_REFUND, EXPORT_PII, CONFIG_UPDATED.' },
    @{ Field = 'Ngữ cảnh người thực hiện (Actor Context)'; Detail = 'actor_id, actor_role, tenant_id, ip_address, user_agent, request_id/trace_id.' },
    @{ Field = 'Chính sách che giấu dữ liệu nhạy cảm'; Detail = 'Danh sách trường cấm lưu plaintext vào audit log (password, token, secret_key, số thẻ đầy đủ).' },
    @{ Field = 'Thời gian lưu trữ (Retention Policy)'; Detail = 'Thời gian lưu nóng trên DB (ví dụ 12 tháng) và lưu trữ lạnh (S3/Object Lock WORM) cho 5-10 năm.' }
)
$Checklist = @(
    'Migration tạo bảng `audit_logs` (partitioned) kèm Trigger/Permission chặn UPDATE và DELETE.',
    'AuditLogger helper tự động tính diff before/after, redact trường nhạy cảm và gắn request_id.',
    'Hàm/Script kiểm tra tính toàn vẹn Hash Chain (verifyAuditIntegrity).',
    'Tài liệu quy trình tra cứu và xuất dữ liệu phục vụ thanh tra/kiểm toán.'
)

switch ($Mode) {
    'Info' {
        [PSCustomObject]@{
            Id = $SkillId
            Slug = $SkillSlug
            Title = 'Thiết kế Nhật ký kiểm toán (Audit Log) chống sửa xóa phục vụ thanh tra'
            Category = 'Tích hợp Web/App & Fintech Việt Nam'
            RequiredInputs = $RequiredInputs.Count
            ChecklistItems = $Checklist.Count
            CloneCommand = "git clone $RepoUrl $TargetDir"
        } | Format-List
    }
    'Checklist' {
        for ($i = 0; $i -lt $Checklist.Count; $i++) {
            Write-Output ("{0}. [ ] {1}" -f ($i + 1), $Checklist[$i])
        }
    }
    'Template' {
        $outPath = if ($Path) { $Path } else { "$SkillSlug-input.json" }
        $tpl = [ordered]@{}
        foreach ($item in $RequiredInputs) { $tpl[$item.Field] = '' }
        $tpl | ConvertTo-Json -Depth 4 | Set-Content -Path $outPath -Encoding UTF8
        Write-Output "Created template at $outPath"
    }
    'Validate' {
        if (-not $Path -or -not (Test-Path $Path)) { throw "Provide an existing JSON file via -Path." }
        $payload = Get-Content -Path $Path -Raw -Encoding UTF8 | ConvertFrom-Json
        $missing = @()
        $present = @()
        foreach ($item in $RequiredInputs) {
            $f = $item.Field
            $val = $payload.$f
            if ($null -eq $val -or [string]::IsNullOrWhiteSpace([string]$val)) { $missing += $f } else { $present += $f }
        }
        [PSCustomObject]@{ Skill = $SkillSlug; Ready = ($missing.Count -eq 0); Present = $present; Missing = $missing } | ConvertTo-Json -Depth 4
        if ($missing.Count -gt 0) { exit 2 }
    }
    'InstallLocal' {
        git clone $RepoUrl $TargetDir
    }
}
