"""Zero-build interactive sandbox UI for GET /sandbox.

Lets developers evaluating Schreiner Payment System spin up live watch-only
checkouts across all configured chains and inspect derived HD paths, SVG QR
codes, and SSE settlement flows right from the browser.

Design system:
- Neutral ground #FCFCFC (light) / #08090A (dark)
- Hairline borders (--ln), slate-blue accent #4F6782 / #7A94B0, muted green #2F6A4C / #93C2A6
- Inter + monospace tabular-nums
- Zero purple/indigo/violet, zero emojis, zero em/en dashes
"""

from __future__ import annotations

import html
import json
from typing import Any

from schreiner_pay.chains import CHAINS
from schreiner_pay.config import Settings

_ICON_SHIELD = (
    '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" '
    'stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
    '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/>'
    '<path d="m9 12 2 2 4-4"/>'
    "</svg>"
)

_ICON_ARROW = (
    '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" '
    'stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
    '<path d="M5 12h14"/><path d="m12 5 7 7-7 7"/>'
    "</svg>"
)

_ICON_EXTERNAL = (
    '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" '
    'stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
    '<path d="M15 3h6v6"/><path d="M10 14 21 3"/>'
    '<path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/>'
    "</svg>"
)


def _truncate(val: str, head: int = 8, tail: int = 6) -> str:
    if len(val) <= head + tail + 3:
        return val
    return f"{val[:head]}...{val[-tail:]}"


def render_sandbox_html(
    settings: Settings,
    recent_checkouts: list[dict[str, Any]],
) -> str:
    """Render the self-contained interactive sandbox page."""
    chains_payload: list[dict[str, Any]] = []
    for cid, spec in CHAINS.items():
        chains_payload.append(
            {
                "id": cid,
                "name": spec.name,
                "family": spec.family,
                "enabled": settings.is_chain_enabled(cid),
                "required_confirmations": spec.required_confirmations,
                "tokens": list(spec.tokens.keys()),
            }
        )

    chains_json = json.dumps(chains_payload, separators=(",", ":")).replace("</", "<\\/")
    safe_merchant = html.escape(settings.merchant_name)
    demo_pill = (
        '<span class="pill pill-good">Demo simulator ON</span>'
        if settings.demo_mode
        else '<span class="pill">Live RPC watcher</span>'
    )

    rows_html_parts: list[str] = []
    for chk in recent_checkouts[:12]:
        cid = html.escape(str(chk["id"]))
        chain_spec = CHAINS.get(str(chk["chain"]))
        chain_name = html.escape(chain_spec.name if chain_spec else str(chk["chain"]))
        asset = html.escape(str(chk["asset"]))
        amt = html.escape(str(chk["amount_usd"]))
        addr = html.escape(_truncate(str(chk["deposit_address"]), 8, 6))
        path = html.escape(str(chk.get("derivation_path") or "watch-only"))
        st = html.escape(str(chk["status"]))
        st_cls = (
            "st-good"
            if st == "confirmed"
            else "st-ac"
            if st == "confirming"
            else "st-danger"
            if st in ("expired", "underpaid")
            else "st-muted"
        )
        rows_html_parts.append(
            f"<tr>"
            f'<td><a class="row-link mono" href="/pay/{cid}">{cid}</a>'
            f'<div class="row-sub">{chain_name} / {path}</div></td>'
            f'<td class="mono tabular">{amt} {asset}</td>'
            f'<td class="mono muted">{addr}</td>'
            f'<td><span class="st-badge {st_cls}">{st}</span></td>'
            f'<td class="right"><a class="open-link" href="/pay/{cid}">Open {_ICON_EXTERNAL}</a></td>'
            f"</tr>"
        )

    if not rows_html_parts:
        rows_html = (
            '<tr><td colspan="5" class="empty-cell">'
            "No checkouts yet. Create a watch-only checkout on the left to test QR generation and SSE streaming."
            "</td></tr>"
        )
    else:
        rows_html = "\n".join(rows_html_parts)

    api_key_field = ""
    if settings.api_key:
        api_key_field = (
            '<div class="field">'
            '<label for="sb-apikey">Merchant API Key (server has SCHREINER_PAY_API_KEY set)</label>'
            '<input id="sb-apikey" type="password" placeholder="Enter Bearer / X-API-Key" autocomplete="off" />'
            "</div>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Schreiner Payment System - Watch-Only Sandbox</title>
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
      --danger: #A63232;
      --danger-soft: rgba(166, 50, 50, 0.10);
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
        --danger: #DF7A7A;
        --danger-soft: rgba(223, 122, 122, 0.14);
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
    .wrap {{
      max-width: 1080px;
      margin: 0 auto;
      padding: 28px 20px 56px;
    }}
    .topbar {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 14px;
      padding-bottom: 20px;
      border-bottom: 1px solid var(--ln);
    }}
    .title-group h1 {{
      margin: 0;
      font-size: 20px;
      font-weight: 650;
      letter-spacing: -0.025em;
    }}
    .title-sub {{
      margin-top: 4px;
      font-size: 13px;
      color: var(--muted);
    }}
    .nav-pills {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
    }}
    .pill {{
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 5px 10px;
      border-radius: 999px;
      border: 1px solid var(--ln);
      background: var(--surface);
      font-size: 12px;
      font-weight: 500;
      color: var(--muted);
      text-decoration: none;
    }}
    .pill:hover {{ color: var(--ink); border-color: var(--ac); }}
    .pill-good {{ color: var(--good); background: var(--good-soft); border-color: transparent; }}
    .grid {{
      margin-top: 24px;
      display: grid;
      grid-template-columns: 380px 1fr;
      gap: 20px;
      align-items: start;
    }}
    @media (max-width: 860px) {{
      .grid {{ grid-template-columns: 1fr; }}
    }}
    .panel {{
      background: var(--surface);
      border: 1px solid var(--ln);
      border-radius: 10px;
      overflow: hidden;
    }}
    .panel-head {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 14px 18px;
      border-bottom: 1px solid var(--ln);
      font-size: 13px;
      font-weight: 600;
    }}
    .panel-body {{
      padding: 18px;
      display: flex;
      flex-direction: column;
      gap: 15px;
    }}
    .field {{
      display: flex;
      flex-direction: column;
      gap: 6px;
    }}
    .field label {{
      font-size: 12px;
      font-weight: 500;
      color: var(--muted);
    }}
    .field input {{
      width: 100%;
      padding: 9px 11px;
      border-radius: 7px;
      border: 1px solid var(--ln);
      background: var(--subtle);
      color: var(--ink);
      font-size: 13.5px;
      font-family: var(--font-mono);
      outline: none;
    }}
    .field input:focus {{ border-color: var(--ac); }}
    .chain-grid {{
      display: grid;
      grid-template-columns: repeat(2, 1fr);
      gap: 7px;
    }}
    .chain-btn {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 8px 10px;
      border-radius: 7px;
      border: 1px solid var(--ln);
      background: var(--subtle);
      color: var(--ink);
      font-size: 12.5px;
      font-weight: 500;
      cursor: pointer;
      text-align: left;
    }}
    .chain-btn.active {{
      border-color: var(--ac);
      background: var(--ac-soft);
      color: var(--ink);
    }}
    .chain-btn:disabled {{
      opacity: 0.42;
      cursor: not-allowed;
    }}
    .chain-tag {{
      font-family: var(--font-mono);
      font-size: 10.5px;
      color: var(--muted);
    }}
    .asset-row {{
      display: flex;
      gap: 8px;
    }}
    .asset-btn {{
      flex: 1;
      padding: 8px 10px;
      border-radius: 7px;
      border: 1px solid var(--ln);
      background: var(--subtle);
      color: var(--ink);
      font-family: var(--font-mono);
      font-size: 12.5px;
      font-weight: 600;
      cursor: pointer;
    }}
    .asset-btn.active {{
      border-color: var(--ac);
      background: var(--ac-soft);
    }}
    .submit-btn {{
      width: 100%;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 8px;
      padding: 11px 14px;
      border-radius: 8px;
      border: 1px solid var(--ac);
      background: var(--ac);
      color: var(--ac-fg);
      font-size: 13.5px;
      font-weight: 600;
      cursor: pointer;
    }}
    .submit-btn:hover {{ background: var(--ac-hover); }}
    .submit-btn:disabled {{ opacity: 0.6; cursor: wait; }}
    .error-msg {{
      font-size: 12.5px;
      color: var(--danger);
      min-height: 16px;
    }}
    .table-wrap {{
      overflow-x: auto;
    }}
    table {{
      width: 100%;
      border-collapse: collapse;
      font-size: 13px;
    }}
    th {{
      text-align: left;
      padding: 10px 14px;
      font-family: var(--font-mono);
      font-size: 11px;
      font-weight: 500;
      color: var(--muted);
      background: var(--subtle);
      border-bottom: 1px solid var(--ln);
    }}
    td {{
      padding: 11px 14px;
      border-bottom: 1px solid var(--ln);
      vertical-align: middle;
    }}
    tr:last-child td {{ border-bottom: none; }}
    .row-link {{
      color: var(--ink);
      text-decoration: none;
      font-weight: 500;
    }}
    .row-link:hover {{ color: var(--ac); text-decoration: underline; }}
    .row-sub {{
      margin-top: 2px;
      font-size: 11.5px;
      color: var(--muted);
    }}
    .open-link {{
      display: inline-flex;
      align-items: center;
      gap: 4px;
      color: var(--ac);
      text-decoration: none;
      font-size: 12px;
      font-weight: 500;
    }}
    .open-link:hover {{ text-decoration: underline; }}
    .st-badge {{
      display: inline-block;
      padding: 3px 8px;
      border-radius: 999px;
      font-family: var(--font-mono);
      font-size: 11px;
      font-weight: 500;
    }}
    .st-good {{ background: var(--good-soft); color: var(--good); }}
    .st-ac {{ background: var(--ac-soft); color: var(--ac); }}
    .st-danger {{ background: var(--danger-soft); color: var(--danger); }}
    .st-muted {{ background: var(--subtle); color: var(--muted); border: 1px solid var(--ln); }}
    .empty-cell {{
      padding: 32px 18px;
      text-align: center;
      color: var(--muted);
      font-size: 13px;
    }}
    .mono {{ font-family: var(--font-mono); }}
    .tabular {{ font-variant-numeric: tabular-nums; }}
    .muted {{ color: var(--muted); }}
    .right {{ text-align: right; }}
  </style>
</head>
<body>
  <div class="wrap">
    <header class="topbar">
      <div class="title-group">
        <h1>Schreiner Payment System - Watch-Only Sandbox</h1>
        <div class="title-sub">Merchant: {safe_merchant} | Strictly zero private keys on disk or in memory</div>
      </div>
      <nav class="nav-pills" aria-label="Sandbox links">
        <span class="pill pill-good">{_ICON_SHIELD} 0 server keys</span>
        {demo_pill}
        <a class="pill" href="/docs">OpenAPI Docs</a>
        <a class="pill" href="/metrics">Metrics</a>
      </nav>
    </header>

    <div class="grid">
      <section class="panel" aria-label="Create checkout">
        <div class="panel-head">
          <span>Create Watch-Only Checkout</span>
          <span class="mono muted" style="font-size:11px">POST /api/v1/checkouts</span>
        </div>
        <form class="panel-body" id="sandbox-form">
          <div class="field">
            <label>Settlement Network</label>
            <div class="chain-grid" id="chain-grid"></div>
          </div>

          <div class="field">
            <label>Official Stablecoin Contract</label>
            <div class="asset-row" id="asset-row"></div>
          </div>

          <div class="field">
            <label for="sb-amount">Exact Amount (USD)</label>
            <input id="sb-amount" type="text" value="49.00" required />
          </div>

          <div class="field">
            <label for="sb-order">Merchant Order Reference (optional)</label>
            <input id="sb-order" type="text" value="ORD-2026-1001" />
          </div>

          {api_key_field}

          <button type="submit" class="submit-btn" id="sb-submit">
            <span>Create &amp; Open Checkout Page</span>
            {_ICON_ARROW}
          </button>
          <div class="error-msg" id="sb-error" role="alert"></div>
        </form>
      </section>

      <section class="panel" aria-label="Recent checkouts">
        <div class="panel-head">
          <span>Recent Watch-Only Checkouts</span>
          <span class="mono muted" style="font-size:11px">SQLite WAL</span>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Checkout / Path</th>
                <th>Amount</th>
                <th>Derived Address</th>
                <th>Status</th>
                <th class="right">Hosted UI</th>
              </tr>
            </thead>
            <tbody>
              {rows_html}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  </div>

  <script>
    (function () {{
      const chains = {chains_json};
      const firstEnabled = chains.find(function (c) {{ return c.enabled; }}) || chains[0];
      let selectedChain = firstEnabled ? firstEnabled.id : "base";
      let selectedAsset = firstEnabled && firstEnabled.tokens.length ? firstEnabled.tokens[0] : "USDC";

      const chainGrid = document.getElementById("chain-grid");
      const assetRow = document.getElementById("asset-row");
      const form = document.getElementById("sandbox-form");
      const errEl = document.getElementById("sb-error");
      const submitBtn = document.getElementById("sb-submit");

      function renderChains() {{
        chainGrid.innerHTML = "";
        chains.forEach(function (c) {{
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "chain-btn" + (c.id === selectedChain ? " active" : "");
          btn.disabled = !c.enabled;
          btn.innerHTML =
            "<span>" + c.name + "</span>" +
            '<span class="chain-tag">' + (c.enabled ? c.required_confirmations + "c" : "off") + "</span>";
          btn.addEventListener("click", function () {{
            selectedChain = c.id;
            if (c.tokens.indexOf(selectedAsset) === -1) {{
              selectedAsset = c.tokens[0] || "USDC";
            }}
            renderChains();
            renderAssets();
          }});
          chainGrid.appendChild(btn);
        }});
      }}

      function renderAssets() {{
        assetRow.innerHTML = "";
        const spec = chains.find(function (c) {{ return c.id === selectedChain; }});
        const tokens = spec ? spec.tokens : ["USDC"];
        tokens.forEach(function (sym) {{
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "asset-btn" + (sym === selectedAsset ? " active" : "");
          btn.textContent = sym;
          btn.addEventListener("click", function () {{
            selectedAsset = sym;
            renderAssets();
          }});
          assetRow.appendChild(btn);
        }});
      }}

      renderChains();
      renderAssets();

      form.addEventListener("submit", async function (evt) {{
        evt.preventDefault();
        errEl.textContent = "";
        submitBtn.disabled = true;
        try {{
          const amount = (document.getElementById("sb-amount").value || "").trim();
          const order = (document.getElementById("sb-order").value || "").trim() || null;
          const headers = {{ "Content-Type": "application/json" }};
          const apiKeyEl = document.getElementById("sb-apikey");
          if (apiKeyEl && apiKeyEl.value.trim()) {{
            headers["X-API-Key"] = apiKeyEl.value.trim();
          }}
          const res = await fetch("/api/v1/checkouts", {{
            method: "POST",
            headers: headers,
            body: JSON.stringify({{
              chain: selectedChain,
              asset: selectedAsset,
              amount_usd: amount,
              merchant_order_id: order,
              return_url: window.location.origin + "/sandbox"
            }})
          }});
          const data = await res.json();
          if (!res.ok) {{
            errEl.textContent = data.detail || "Failed to create checkout";
            submitBtn.disabled = false;
            return;
          }}
          window.location.href = "/pay/" + encodeURIComponent(data.id);
        }} catch (e) {{
          errEl.textContent = "Network error while creating checkout";
          submitBtn.disabled = false;
        }}
      }});
    }})();
  </script>
</body>
</html>
"""
