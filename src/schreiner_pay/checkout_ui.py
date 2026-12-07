"""Zero-build self-hosted checkout HTML page for GET /pay/{checkout_id}.

Design system:
- Light ground #FCFCFC / Dark ground #08090A (respects prefers-color-scheme)
- Crisp hairline borders (--ln)
- Slate-blue accent #4F6782 (light) / #7A94B0 (dark)
- Muted green confirmation state #2F6A4C (light) / #93C2A6 (dark)
- Inter + monospace tabular-nums typography
- Pure-Python inline SVG QR code encoding EIP-681 / Solana Pay / Tron URIs
- Real-time Server-Sent Events confirmation bar via EventSource
- Zero purple/indigo/violet, zero emojis, zero em/en dashes
"""

from __future__ import annotations

import html
import json
from typing import Any

from schreiner_pay.chains import get_chain
from schreiner_pay.qr import render_qr_svg

_ICON_COPY = (
    '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" '
    'stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
    '<rect width="14" height="14" x="8" y="8" rx="2" ry="2"/>'
    '<path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/>'
    "</svg>"
)

_ICON_CHECK = (
    '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" '
    'stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
    '<path d="M20 6 9 17l-5-5"/>'
    "</svg>"
)

_ICON_EXTERNAL = (
    '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" '
    'stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
    '<path d="M15 3h6v6"/><path d="M10 14 21 3"/>'
    '<path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/>'
    "</svg>"
)

_ICON_SHIELD = (
    '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" '
    'stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
    '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/>'
    '<path d="m9 12 2 2 4-4"/>'
    "</svg>"
)

_ICON_CLOCK = (
    '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" '
    'stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
    '<circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/>'
    "</svg>"
)


def _truncate_middle(value: str, head: int = 8, tail: int = 6) -> str:
    if len(value) <= head + tail + 3:
        return value
    return f"{value[:head]}...{value[-tail:]}"


def render_checkout_html(
    checkout: dict[str, Any],
    merchant_name: str,
    *,
    demo_mode: bool = False,
) -> str:
    """Render the complete self-contained HTML page for a checkout."""
    spec = get_chain(checkout["chain"])
    token = spec.get_token(checkout["asset"])
    qr_svg = render_qr_svg(
        checkout["payment_uri"],
        border=4,
        dark_color="#111315",
        light_color="#FFFFFF",
        aria_label=f"{spec.name} {token.symbol} payment QR code",
    )

    checkout_id = str(checkout["id"])
    amount_usd = str(checkout["amount_usd"])
    deposit_address = str(checkout["deposit_address"])
    payment_uri = str(checkout["payment_uri"])
    solana_reference = checkout.get("solana_reference")
    status = str(checkout["status"])
    confirmations = int(checkout["confirmations"])
    required = int(checkout["required_confirmations"])
    tx_hash = checkout.get("tx_hash")
    explorer_url = spec.tx_explorer_link(tx_hash) if tx_hash else None
    token_explorer_url = spec.token_explorer_link(token.symbol)
    return_url = checkout.get("return_url")
    merchant_order_id = checkout.get("merchant_order_id")

    pct = (
        100
        if status == "confirmed"
        else min(95, int((confirmations / max(1, required)) * 100))
        if status == "confirming"
        else 0
    )

    initial_state_json = json.dumps(
        {
            "checkout_id": checkout_id,
            "status": status,
            "confirmations": confirmations,
            "required_confirmations": required,
            "tx_hash": tx_hash,
            "explorer_url": explorer_url,
            "expires_at": checkout["expires_at"],
            "return_url": return_url,
            "chain": spec.id,
            "asset": token.symbol,
        },
        separators=(",", ":"),
    ).replace("</", "<\\/")

    safe_merchant = html.escape(merchant_name)
    safe_chain = html.escape(spec.name)
    safe_asset = html.escape(token.symbol)
    safe_issuer = html.escape(token.issuer)
    safe_amount = html.escape(amount_usd)
    safe_address = html.escape(deposit_address)
    safe_uri = html.escape(payment_uri, quote=True)
    safe_id = html.escape(checkout_id)
    safe_contract_short = html.escape(_truncate_middle(token.contract_address, 8, 6))
    safe_token_url = html.escape(token_explorer_url, quote=True)

    order_row = ""
    if merchant_order_id:
        order_row = (
            f'<div class="meta-row">'
            f'<span class="meta-label">Order reference</span>'
            f'<span class="meta-value mono">{html.escape(str(merchant_order_id))}</span>'
            f"</div>"
        )

    solana_ref_block = ""
    if solana_reference:
        safe_ref = html.escape(str(solana_reference))
        solana_ref_block = (
            f'<div class="field-group">'
            f'<div class="field-header">'
            f'<span class="field-label">Solana Pay reference key</span>'
            f'<span class="field-hint">Auto-included in QR</span>'
            f"</div>"
            f'<div class="copy-box">'
            f'<code class="mono addr-text" id="ref-val">{safe_ref}</code>'
            f'<button type="button" class="copy-btn" data-copy="{safe_ref}" aria-label="Copy Solana reference">'
            f"{_ICON_COPY}<span>Copy</span>"
            f"</button>"
            f"</div>"
            f"</div>"
        )

    return_cta_html = ""
    if return_url:
        safe_ret = html.escape(str(return_url), quote=True)
        hidden_cls = "" if status == "confirmed" else " hidden"
        return_cta_html = (
            f'<a id="return-cta" class="primary-btn{hidden_cls}" href="{safe_ret}">'
            f"Return to {safe_merchant}</a>"
        )

    tx_hidden_cls = "" if tx_hash else " hidden"
    safe_tx_short = html.escape(_truncate_middle(str(tx_hash), 10, 8)) if tx_hash else ""
    safe_tx_url = html.escape(str(explorer_url), quote=True) if explorer_url else "#"

    demo_bar_html = ""
    demo_script_js = ""
    if demo_mode and status not in ("confirmed", "expired"):
        demo_bar_html = (
            '<div class="demo-bar" id="demo-bar">'
            '<span class="demo-label">Sandbox mode active</span>'
            '<button type="button" class="copy-btn" id="demo-sim-btn">'
            "Simulate on-chain settlement"
            "</button>"
            "</div>"
        )
        demo_script_js = """
      // Demo-mode on-chain settlement simulator
      const demoBtn = document.getElementById("demo-sim-btn");
      const demoBar = document.getElementById("demo-bar");
      if (demoBtn) {
        demoBtn.addEventListener("click", async function () {
          demoBtn.disabled = true;
          demoBtn.textContent = "Simulating...";
          try {
            const res = await fetch(
              "/api/v1/demo/checkouts/" + encodeURIComponent(state.checkout_id) + "/simulate",
              { method: "POST" }
            );
            if (res.ok) {
              const data = await res.json();
              Object.assign(state, data);
              renderState(state);
              updateCountdown();
              if (state.status === "confirmed" && demoBar) {
                demoBar.classList.add("hidden");
              }
            }
          } catch (e) {
          } finally {
            demoBtn.disabled = false;
            demoBtn.textContent = "Simulate on-chain settlement";
          }
        });
      }"""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Pay {safe_amount} {safe_asset} on {safe_chain} - {safe_merchant}</title>
  <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='6' fill='%2308090A'/%3E%3Cpath d='M16 6l8 3.5V16c0 5.1-3.4 8.6-8 10-4.6-1.4-8-4.9-8-10V9.5L16 6z' fill='none' stroke='%237A94B0' stroke-width='2'/%3E%3Cpath d='M12.5 16l2.5 2.5 4.5-5' fill='none' stroke='%2393C2A6' stroke-width='2' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E" />
  <style>
    :root {{
      --bg: #FCFCFC;
      --surface: #FFFFFF;
      --subtle: #F4F5F6;
      --ln: #E4E6EA;
      --ink: #111315;
      --muted: #5C6470;
      --ac: #4F6782;
      --ac-hover: #3F546C;
      --ac-fg: #FFFFFF;
      --ac-soft: rgba(79, 103, 130, 0.10);
      --good: #2F6A4C;
      --good-soft: rgba(47, 106, 76, 0.11);
      --warn: #8F6014;
      --warn-soft: rgba(143, 96, 20, 0.10);
      --danger: #A63232;
      --danger-soft: rgba(166, 50, 50, 0.10);
      --radius: 10px;
      --shadow: 0 1px 2px rgba(17, 19, 21, 0.04);
      --font-sans: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;
      --font-mono: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    }}
    @media (prefers-color-scheme: dark) {{
      :root {{
        --bg: #08090A;
        --surface: #101214;
        --subtle: #16191D;
        --ln: #22262C;
        --ink: #F2F4F7;
        --muted: #8E97A4;
        --ac: #7A94B0;
        --ac-hover: #90A8C2;
        --ac-fg: #08090A;
        --ac-soft: rgba(122, 148, 176, 0.14);
        --good: #93C2A6;
        --good-soft: rgba(147, 194, 166, 0.14);
        --warn: #D4A74A;
        --warn-soft: rgba(212, 167, 74, 0.14);
        --danger: #DF7A7A;
        --danger-soft: rgba(223, 122, 122, 0.14);
        --shadow: 0 1px 3px rgba(0, 0, 0, 0.35);
      }}
    }}
    *, *::before, *::after {{ box-sizing: border-box; }}
    html, body {{
      margin: 0;
      padding: 0;
      background: var(--bg);
      color: var(--ink);
      font-family: var(--font-sans);
      -webkit-font-smoothing: antialiased;
      line-height: 1.45;
    }}
    .shell {{
      min-height: 100vh;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      padding: 28px 16px;
    }}
    .card {{
      width: 100%;
      max-width: 460px;
      background: var(--surface);
      border: 1px solid var(--ln);
      border-radius: var(--radius);
      box-shadow: var(--shadow);
      overflow: hidden;
    }}
    .header {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding: 16px 20px;
      border-bottom: 1px solid var(--ln);
    }}
    .brand {{
      display: flex;
      flex-direction: column;
      gap: 2px;
      min-width: 0;
    }}
    .brand-name {{
      font-size: 14px;
      font-weight: 600;
      letter-spacing: -0.01em;
      color: var(--ink);
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }}
    .brand-id {{
      font-size: 11.5px;
      color: var(--muted);
    }}
    .network-pill {{
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 5px 10px;
      border: 1px solid var(--ln);
      border-radius: 999px;
      background: var(--subtle);
      font-size: 12px;
      font-weight: 500;
      color: var(--ink);
      white-space: nowrap;
    }}
    .network-dot {{
      width: 7px;
      height: 7px;
      border-radius: 50%;
      background: var(--ac);
    }}
    .body {{
      padding: 20px;
      display: flex;
      flex-direction: column;
      gap: 18px;
    }}
    .amount-block {{
      display: flex;
      align-items: baseline;
      justify-content: space-between;
      gap: 12px;
      flex-wrap: wrap;
    }}
    .amount-main {{
      display: flex;
      align-items: baseline;
      gap: 8px;
    }}
    .amount-num {{
      font-size: 30px;
      font-weight: 650;
      letter-spacing: -0.025em;
      font-variant-numeric: tabular-nums;
      color: var(--ink);
    }}
    .amount-asset {{
      font-size: 14px;
      font-weight: 600;
      color: var(--muted);
    }}
    .timer-pill {{
      display: inline-flex;
      align-items: center;
      gap: 5px;
      font-size: 12px;
      font-variant-numeric: tabular-nums;
      color: var(--muted);
      padding: 4px 8px;
      border-radius: 6px;
      background: var(--subtle);
      border: 1px solid var(--ln);
    }}
    .contract-bar {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      padding: 9px 12px;
      border-radius: 8px;
      background: var(--subtle);
      border: 1px solid var(--ln);
      font-size: 12px;
      color: var(--muted);
    }}
    .contract-left {{
      display: inline-flex;
      align-items: center;
      gap: 6px;
      color: var(--good);
      font-weight: 500;
    }}
    .contract-link {{
      display: inline-flex;
      align-items: center;
      gap: 4px;
      color: var(--ac);
      text-decoration: none;
      font-family: var(--font-mono);
      font-size: 11.5px;
    }}
    .contract-link:hover {{ text-decoration: underline; }}
    .qr-section {{
      display: flex;
      flex-direction: column;
      align-items: center;
      gap: 10px;
    }}
    .qr-frame {{
      width: 216px;
      height: 216px;
      padding: 10px;
      background: #FFFFFF;
      border: 1px solid var(--ln);
      border-radius: 10px;
      display: flex;
      align-items: center;
      justify-content: center;
    }}
    .qr-caption {{
      font-size: 12px;
      color: var(--muted);
      text-align: center;
    }}
    .field-group {{
      display: flex;
      flex-direction: column;
      gap: 6px;
    }}
    .field-header {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      font-size: 12px;
    }}
    .field-label {{
      color: var(--muted);
      font-weight: 500;
    }}
    .field-hint {{
      color: var(--muted);
      font-size: 11.5px;
    }}
    .copy-box {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      padding: 9px 10px 9px 12px;
      border: 1px solid var(--ln);
      border-radius: 8px;
      background: var(--subtle);
    }}
    .mono {{
      font-family: var(--font-mono);
      font-variant-numeric: tabular-nums;
    }}
    .addr-text {{
      font-size: 12.5px;
      color: var(--ink);
      word-break: break-all;
      line-height: 1.4;
    }}
    .copy-btn {{
      flex-shrink: 0;
      display: inline-flex;
      align-items: center;
      gap: 5px;
      padding: 6px 10px;
      border-radius: 6px;
      border: 1px solid var(--ln);
      background: var(--surface);
      color: var(--ink);
      font-family: var(--font-sans);
      font-size: 12px;
      font-weight: 500;
      cursor: pointer;
      transition: border-color 120ms ease, color 120ms ease;
    }}
    .copy-btn:hover {{ border-color: var(--ac); color: var(--ac); }}
    .copy-btn.copied {{ border-color: var(--good); color: var(--good); }}
    .actions-row {{
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 10px;
    }}
    .secondary-btn, .primary-btn {{
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 6px;
      padding: 10px 14px;
      border-radius: 8px;
      font-family: var(--font-sans);
      font-size: 13px;
      font-weight: 550;
      text-decoration: none;
      cursor: pointer;
      transition: background 120ms ease, border-color 120ms ease;
    }}
    .primary-btn {{
      background: var(--ac);
      border: 1px solid var(--ac);
      color: var(--ac-fg);
    }}
    .primary-btn:hover {{ background: var(--ac-hover); border-color: var(--ac-hover); }}
    .secondary-btn {{
      background: var(--surface);
      border: 1px solid var(--ln);
      color: var(--ink);
    }}
    .secondary-btn:hover {{ border-color: var(--ac); color: var(--ac); }}
    .status-panel {{
      padding: 14px;
      border-radius: 8px;
      border: 1px solid var(--ln);
      background: var(--subtle);
      display: flex;
      flex-direction: column;
      gap: 10px;
    }}
    .status-top {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
    }}
    .status-badge {{
      display: inline-flex;
      align-items: center;
      gap: 7px;
      font-size: 13px;
      font-weight: 600;
      color: var(--ink);
    }}
    .status-dot {{
      width: 8px;
      height: 8px;
      border-radius: 50%;
      background: var(--ac);
    }}
    .status-panel[data-status="confirmed"] .status-dot {{ background: var(--good); }}
    .status-panel[data-status="confirmed"] .status-badge {{ color: var(--good); }}
    .status-panel[data-status="expired"] .status-dot {{ background: var(--danger); }}
    .status-panel[data-status="expired"] .status-badge {{ color: var(--danger); }}
    .status-panel[data-status="underpaid"] .status-dot {{ background: var(--warn); }}
    .status-panel[data-status="underpaid"] .status-badge {{ color: var(--warn); }}
    .conf-count {{
      font-size: 12px;
      font-variant-numeric: tabular-nums;
      color: var(--muted);
    }}
    .progress-track {{
      width: 100%;
      height: 6px;
      border-radius: 999px;
      background: var(--ln);
      overflow: hidden;
    }}
    .progress-fill {{
      height: 100%;
      width: {pct}%;
      border-radius: 999px;
      background: var(--ac);
      transition: width 260ms ease, background 200ms ease;
    }}
    .status-panel[data-status="confirmed"] .progress-fill {{ background: var(--good); }}
    .status-panel[data-status="expired"] .progress-fill {{ background: var(--danger); }}
    .tx-row {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      font-size: 12px;
      color: var(--muted);
    }}
    .meta-row {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      font-size: 12px;
      color: var(--muted);
    }}
    .meta-value {{ color: var(--ink); }}
    details.accel {{
      border-top: 1px solid var(--ln);
      padding-top: 12px;
    }}
    details.accel summary {{
      font-size: 12px;
      color: var(--muted);
      cursor: pointer;
      list-style: none;
      user-select: none;
    }}
    details.accel summary:hover {{ color: var(--ink); }}
    .accel-form {{
      margin-top: 10px;
      display: flex;
      gap: 8px;
    }}
    .accel-input {{
      flex: 1;
      min-width: 0;
      padding: 8px 10px;
      border: 1px solid var(--ln);
      border-radius: 6px;
      background: var(--surface);
      color: var(--ink);
      font-family: var(--font-mono);
      font-size: 12px;
    }}
    .accel-input:focus {{
      outline: 2px solid var(--ac-soft);
      border-color: var(--ac);
    }}
    .accel-msg {{
      margin-top: 8px;
      font-size: 12px;
      color: var(--muted);
    }}
    .accel-msg.error {{ color: var(--danger); }}
    .accel-msg.ok {{ color: var(--good); }}
    .demo-bar {{
      margin-top: 12px;
      width: 100%;
      max-width: 460px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      padding: 10px 14px;
      border-radius: 10px;
      border: 1px dashed var(--ln);
      background: var(--surface);
      font-size: 12px;
      color: var(--muted);
    }}
    .demo-label {{
      font-family: var(--font-mono);
      font-size: 11.5px;
    }}
    .footer {{
      padding: 13px 20px;
      border-top: 1px solid var(--ln);
      background: var(--subtle);
      font-size: 11.5px;
      color: var(--muted);
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
    }}
    .hidden {{ display: none !important; }}
  </style>
</head>
<body>
  <main class="shell">
    <section class="card" aria-label="Self-custodial crypto checkout">
      <header class="header">
        <div class="brand">
          <span class="brand-name">{safe_merchant}</span>
          <span class="brand-id mono">{safe_id}</span>
        </div>
        <span class="network-pill">
          <span class="network-dot"></span>
          <span>{safe_chain} / {safe_asset}</span>
        </span>
      </header>

      <div class="body">
        <div class="amount-block">
          <div class="amount-main">
            <span class="amount-num" id="amount-display">{safe_amount}</span>
            <span class="amount-asset">{safe_asset}</span>
          </div>
          <span class="timer-pill" id="countdown-pill" aria-live="off">
            {_ICON_CLOCK}
            <span id="countdown-text">--:--</span>
          </span>
        </div>

        <div class="contract-bar">
          <span class="contract-left">
            {_ICON_SHIELD}
            <span>Pinned {safe_issuer} {safe_asset}</span>
          </span>
          <a class="contract-link" href="{safe_token_url}" target="_blank" rel="noopener noreferrer">
            <span>{safe_contract_short}</span>
            {_ICON_EXTERNAL}
          </a>
        </div>

        <div class="qr-section">
          <div class="qr-frame">{qr_svg}</div>
          <div class="qr-caption">Scan with any {safe_chain} wallet to prefill contract, address, and amount</div>
        </div>

        <div class="field-group">
          <div class="field-header">
            <span class="field-label">Deposit address ({safe_chain})</span>
            <span class="field-hint">Send only {safe_asset}</span>
          </div>
          <div class="copy-box">
            <code class="mono addr-text" id="deposit-address">{safe_address}</code>
            <button type="button" class="copy-btn" data-copy="{safe_address}" aria-label="Copy deposit address">
              {_ICON_COPY}<span>Copy</span>
            </button>
          </div>
        </div>

        {solana_ref_block}

        <div class="actions-row">
          <button type="button" class="secondary-btn" data-copy="{safe_amount}" aria-label="Copy exact amount">
            {_ICON_COPY}<span>Copy {safe_amount}</span>
          </button>
          <a class="primary-btn" href="{safe_uri}">Open in Wallet</a>
        </div>

        <div class="status-panel" id="status-panel" data-status="{html.escape(status)}">
          <div class="status-top">
            <span class="status-badge" id="status-label">
              <span class="status-dot"></span>
              <span id="status-text">Awaiting transfer</span>
            </span>
            <span class="conf-count mono" id="conf-count">{confirmations} / {required} conf</span>
          </div>
          <div class="progress-track" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="{pct}" id="progress-bar-role">
            <div class="progress-fill" id="progress-fill"></div>
          </div>
          <div class="tx-row{tx_hidden_cls}" id="tx-row">
            <span>Transaction</span>
            <a class="contract-link" id="tx-link" href="{safe_tx_url}" target="_blank" rel="noopener noreferrer">
              <span id="tx-short">{safe_tx_short}</span>
              {_ICON_EXTERNAL}
            </a>
          </div>
          {order_row}
        </div>

        {return_cta_html}

        <details class="accel" id="accel-drawer">
          <summary>Already broadcast? Submit transaction hash to verify immediately</summary>
          <form class="accel-form" id="accel-form">
            <input
              type="text"
              class="accel-input"
              id="accel-input"
              placeholder="Paste transaction hash or signature"
              autocomplete="off"
              spellcheck="false"
              required
            />
            <button type="submit" class="copy-btn">Verify</button>
          </form>
          <div class="accel-msg" id="accel-msg" aria-live="polite"></div>
        </details>
      </div>

      <footer class="footer">
        <span>Self-custodial watch-only checkout</span>
        <span>Zero server keys</span>
      </footer>
    </section>
    {demo_bar_html}
  </main>

  <script>
    (function () {{
      const state = {initial_state_json};
      const panel = document.getElementById("status-panel");
      const statusText = document.getElementById("status-text");
      const confCount = document.getElementById("conf-count");
      const progressFill = document.getElementById("progress-fill");
      const progressRole = document.getElementById("progress-bar-role");
      const txRow = document.getElementById("tx-row");
      const txLink = document.getElementById("tx-link");
      const txShort = document.getElementById("tx-short");
      const countdownText = document.getElementById("countdown-text");
      const returnCta = document.getElementById("return-cta");

      function shortHash(h) {{
        if (!h || h.length <= 20) return h || "";
        return h.slice(0, 10) + "..." + h.slice(-8);
      }}

      function renderState(s) {{
        panel.setAttribute("data-status", s.status);
        const confs = Number(s.confirmations || 0);
        const req = Math.max(1, Number(s.required_confirmations || 1));
        confCount.textContent = confs + " / " + req + " conf";

        let label = "Awaiting transfer";
        let pct = 0;
        if (s.status === "confirming") {{
          label = "Confirming on-chain";
          pct = Math.max(15, Math.min(95, Math.round((confs / req) * 100)));
        }} else if (s.status === "confirmed") {{
          label = "Payment confirmed";
          pct = 100;
          if (returnCta) returnCta.classList.remove("hidden");
        }} else if (s.status === "expired") {{
          label = "Checkout expired";
          pct = 0;
        }} else if (s.status === "underpaid") {{
          label = "Underpaid transfer detected";
          pct = 40;
        }}
        statusText.textContent = label;
        progressFill.style.width = pct + "%";
        progressRole.setAttribute("aria-valuenow", String(pct));

        if (s.tx_hash) {{
          txRow.classList.remove("hidden");
          txShort.textContent = shortHash(s.tx_hash);
          if (s.explorer_url) txLink.href = s.explorer_url;
        }}
      }}

      function updateCountdown() {{
        if (state.status === "confirmed") {{
          countdownText.textContent = "Settled";
          return;
        }}
        if (state.status === "expired") {{
          countdownText.textContent = "Expired";
          return;
        }}
        const diffMs = Date.parse(state.expires_at) - Date.now();
        if (diffMs <= 0) {{
          countdownText.textContent = "00:00";
          return;
        }}
        const totalSec = Math.floor(diffMs / 1000);
        const mins = Math.floor(totalSec / 60);
        const secs = totalSec % 60;
        countdownText.textContent =
          String(mins).padStart(2, "0") + ":" + String(secs).padStart(2, "0");
      }}

      renderState(state);
      updateCountdown();
      setInterval(updateCountdown, 1000);

      // Copy buttons
      const checkSvg = `{_ICON_CHECK}`;
      const copySvg = `{_ICON_COPY}`;
      document.querySelectorAll("[data-copy]").forEach(function (btn) {{
        btn.addEventListener("click", function () {{
          const val = btn.getAttribute("data-copy") || "";
          const labelSpan = btn.querySelector("span");
          const prevLabel = labelSpan ? labelSpan.textContent : "Copy";
          if (navigator.clipboard && navigator.clipboard.writeText) {{
            navigator.clipboard.writeText(val).catch(function () {{}});
          }}
          btn.classList.add("copied");
          btn.innerHTML = checkSvg + "<span>Copied</span>";
          setTimeout(function () {{
            btn.classList.remove("copied");
            btn.innerHTML = copySvg + "<span>" + prevLabel + "</span>";
          }}, 1600);
        }});
      }});

      // Real-time Server-Sent Events stream
      if (state.status !== "confirmed" && state.status !== "expired" && typeof EventSource !== "undefined") {{
        const es = new EventSource("/api/v1/checkouts/" + encodeURIComponent(state.checkout_id) + "/stream");
        function onEvent(evt) {{
          try {{
            const next = JSON.parse(evt.data);
            Object.assign(state, next);
            renderState(state);
            updateCountdown();
            if (state.status === "confirmed" || state.status === "expired") {{
              es.close();
            }}
          }} catch (e) {{}}
        }}
        es.addEventListener("checkout.state", onEvent);
        es.addEventListener("checkout.update", onEvent);
      }}

      // Optional TX hash accelerator
      const form = document.getElementById("accel-form");
      const input = document.getElementById("accel-input");
      const msg = document.getElementById("accel-msg");
      if (form) {{
        form.addEventListener("submit", async function (evt) {{
          evt.preventDefault();
          const txHash = (input.value || "").trim();
          if (!txHash) return;
          msg.className = "accel-msg";
          msg.textContent = "Verifying on-chain...";
          try {{
            const res = await fetch("/api/v1/checkouts/" + encodeURIComponent(state.checkout_id) + "/tx", {{
              method: "POST",
              headers: {{ "Content-Type": "application/json" }},
              body: JSON.stringify({{ tx_hash: txHash }})
            }});
            const data = await res.json();
            if (!res.ok) {{
              msg.className = "accel-msg error";
              msg.textContent = data.detail || "Verification failed";
              return;
            }}
            Object.assign(state, data);
            renderState(state);
            updateCountdown();
            msg.className = "accel-msg ok";
            msg.textContent = data.status === "confirmed" ? "Transfer confirmed." : "Transfer detected and tracking confirmations.";
          }} catch (err) {{
            msg.className = "accel-msg error";
            msg.textContent = "Network error while verifying transaction.";
          }}
        }});
      }}
      {demo_script_js}
    }})();
  </script>
</body>
</html>
"""
