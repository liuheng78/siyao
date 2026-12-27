// vault-approval-card · OpenCode Desktop GUI 插件（contract 1.22，实验性 API——坏了回退贴链接现状）
//
// 约定：agent 在发起取密批准请求后，输出一个 ```vault-approval 围栏代码块，内容是
// bw_request.sh 返回的 JSON：{cid, approval_url, target, agent, reason?, expires_in?, idempotent_reused?}
// 本插件把该块渲染成交互卡片；「打开批准页」按钮经系统浏览器完成 WebAuthn/生物识别
// （插件 JS 上下文无 WebAuthn API——批准本体永远在浏览器/系统层，这是硬设计不是偷懒）。

import plugin from "@opencode/plugin"
import ui from "@opencode/ui"

type ApprovalBlock = {
  cid?: string
  approval_url?: string
  target?: string
  agent?: string
  reason?: string
  expires_in?: number
  idempotent_reused?: boolean
}

function parseBlock(code: string): ApprovalBlock | null {
  try {
    const obj = JSON.parse(code)
    if (obj && typeof obj === "object" && (obj.cid || obj.approval_url)) return obj as ApprovalBlock
    return null
  } catch {
    return null // 非法 JSON → 返回 null → 宿主保留默认代码高亮渲染（降级不报错）
  }
}

function fmtExpiry(sec?: number): string {
  if (sec === undefined || sec === null) return ""
  if (sec <= 0) return "已过期"
  const m = Math.floor(sec / 60)
  const s = Math.round(sec % 60)
  return m > 0 ? `${m}m${s.toString().padStart(2, "0")}s` : `${s}s`
}

export default plugin.defineWindow((ctx) => {
  const System = ctx.GetService("System")
  const Toast = ctx.GetService("Toast")

  ctx.AddCodeBlock({
    id: "approval",
    languages: ["vault-approval"],
    render: (view, props) => {
      const data = parseBlock(props.code)
      if (!data) return null

      const url = String(data.approval_url || "")
      const cid = String(data.cid || "")
      const streaming = props.streaming === true

      const openPage = view.Handler(() => {
        if (!url) {
          Toast.Error("缺少批准页地址", "块里没有 approval_url——请让 agent 重新发起批准请求")
          return
        }
        System.OpenExternal(url) // 系统浏览器 → WebAuthn/Touch ID（硬要求：生物识别在系统层）
      })
      const copyCid = view.Handler(() => {
        if (!cid) return
        System.CopyText(cid)
        Toast.Info("已复制请求 ID", cid)
      })

      return ui.frame(
        { direction: "col", w: "full", gap: 8, pad: 14, fill: "surface-1", border: "border-weak", borderWidth: 1 },
        [
          ui.row({ gap: 8, align: "center" }, [
            ui.text("取密批准请求", { weight: "semibold", size: 15 }),
            ui.badge({ text: streaming ? "进行中" : "待批准", variant: "warning" }),
            data.idempotent_reused ? ui.badge({ text: "复用中", variant: "default" }) : null,
          ]),
          ui.row({ gap: 16 }, [
            ui.text(`目标：${data.target ?? "?"}`, { size: 13 }),
            ui.text(`请求方：${data.agent ?? "?"}`, { size: 13, color: "text-weak" }),
            data.expires_in !== undefined
              ? ui.text(`有效期：${fmtExpiry(data.expires_in)}`, { size: 13, color: "text-weak" })
              : null,
          ]),
          data.reason
            ? ui.text(`事由（agent 提供，未经验证）：${data.reason}`, { size: 12, color: "text-weak" })
            : null,
          ui.row({ gap: 8, align: "center" }, [
            ui.button({ text: "打开批准页（生物识别）", onPress: openPage, disabled: !url }),
            cid ? ui.button({ text: "复制请求 ID", size: "small", onPress: copyCid }) : null,
          ]),
          ui.text("批准在系统浏览器完成（WebAuthn/Touch ID）；批准后 agent 经 broker 注入取密，明文不经手。", {
            size: 11, color: "text-weak",
          }),
        ],
      )
    },
  })
})