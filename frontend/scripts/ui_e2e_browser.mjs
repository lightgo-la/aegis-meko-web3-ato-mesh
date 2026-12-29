import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";

const UI_URL = process.env.UI_URL || "http://127.0.0.1:3000";

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      srv.close(() => resolve(addr.port));
    });
  });
}

function findBrowser() {
  const candidates = [
    "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
    "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
    "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe",
  ];
  for (const p of candidates) {
    if (fs.existsSync(p)) return p;
  }
  throw new Error("No headless Edge or Chrome binary found");
}

async function waitForJson(url, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(url);
      if (res.ok) return await res.json();
    } catch {
      // Retry until ready
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`Timed out waiting for ${url}`);
}

class CdpClient {
  constructor(wsUrl) {
    this.ws = new WebSocket(wsUrl);
    this.nextId = 1;
    this.pending = new Map();
    this.events = [];
    this.ready = new Promise((resolve, reject) => {
      this.ws.addEventListener("open", () => resolve());
      this.ws.addEventListener("error", (e) => reject(e));
    });
    this.ws.addEventListener("message", (msg) => {
      const data = JSON.parse(msg.data);
      if (data.id && this.pending.has(data.id)) {
        const { resolve, reject } = this.pending.get(data.id);
        this.pending.delete(data.id);
        if (data.error) reject(new Error(JSON.stringify(data.error)));
        else resolve(data.result);
      } else if (data.method) {
        this.events.push(data);
      }
    });
  }

  async send(method, params = {}) {
    await this.ready;
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  async evalJs(expression) {
    const res = await this.send("Runtime.evaluate", {
      expression,
      returnByValue: true,
      awaitPromise: true,
    });
    if (res.exceptionDetails) {
      throw new Error(`JS Eval Error: ${JSON.stringify(res.exceptionDetails)}`);
    }
    return res.result?.value;
  }

  close() {
    try {
      this.ws.close();
    } catch {
      // ignore
    }
  }
}

async function waitForCondition(cdp, fnExpr, desc, timeoutMs = 15000) {
  try {
    const ok = await cdp.evalJs(fnExpr);
    if (ok) return ok;
  } catch {
    // Retry until loaded
  }
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const ok = await cdp.evalJs(fnExpr);
    if (ok) return ok;
    await new Promise((r) => setTimeout(r, 200));
  }
  const preview = await cdp.evalJs(`document.querySelector("main") ? document.querySelector("main").innerText.slice(-900) : ""`);
  const httpErrs = cdp.events
    .filter((e) => e.method === "Network.responseReceived" && e.params?.response?.status >= 400)
    .map((e) => `${e.params.response.status} ${e.params.response.url}`);
  const apiSeen = cdp.events
    .filter((e) => e.method === "Network.responseReceived" && (e.params?.response?.url || "").includes("/api/"))
    .map((e) => `${e.params.response.status} ${e.params.response.url}`);
  throw new Error(`Condition timed out: ${desc} | httpErrs=${JSON.stringify(httpErrs)} | apiSeen=${JSON.stringify(apiSeen)} | mainTail=${preview}`);
}

async function run() {
  const browserBin = findBrowser();
  const cdpPort = await getFreePort();
  const profileDir = fs.mkdtempSync(path.join(os.tmpdir(), "aegis_cdp_"));
  const proc = spawn(
    browserBin,
    [
      "--headless=new",
      "--remote-debugging-address=127.0.0.1",
      `--remote-debugging-port=${cdpPort}`,
      `--user-data-dir=${profileDir}`,
      "--disable-gpu",
      "--no-sandbox",
      "--no-first-run",
      "--no-default-browser-check",
      "about:blank",
    ],
    { stdio: "ignore" }
  );

  let cdp = null;
  try {
    const targets = await waitForJson(`http://127.0.0.1:${cdpPort}/json/list`);
    const pageTarget = targets.find((t) => t.type === "page") || targets[0];
    if (!pageTarget?.webSocketDebuggerUrl) {
      throw new Error("No CDP page target found");
    }

    cdp = new CdpClient(pageTarget.webSocketDebuggerUrl);
    await cdp.send("Page.enable");
    await cdp.send("Runtime.enable");
    await cdp.send("Network.enable");
    await cdp.send("Emulation.setDeviceMetricsOverride", {
      width: 1440,
      height: 900,
      deviceScaleFactor: 1,
      mobile: false,
    });

    await cdp.send("Page.navigate", { url: UI_URL });
    await waitForCondition(
      cdp,
      `document.body && (document.body.textContent || "").includes("100% Prevented") && (document.body.textContent || "").includes("$194,421")`,
      "KPI cards with 100% Prevented and $194,421 loaded"
    );

    const desktopMetrics = await cdp.evalJs(`(() => ({
      scrollW: document.documentElement.scrollWidth,
      clientW: document.documentElement.clientWidth,
      hasHangul: /[\\u1100-\\u11FF\\u3130-\\u318F\\uAC00-\\uD7AF]/.test(document.body.innerText),
    }))()`);
    if (desktopMetrics.scrollW > desktopMetrics.clientW + 2) {
      throw new Error(`Desktop horizontal overflow: ${desktopMetrics.scrollW} > ${desktopMetrics.clientW}`);
    }
    if (desktopMetrics.hasHangul) {
      throw new Error("Rendered DOM contains Hangul text");
    }

    const a11yTabsOk = await cdp.evalJs(`(() => {
      const tablist = document.querySelector('[role="tablist"]');
      const tabs = Array.from(document.querySelectorAll('[role="tab"]'));
      const panel = document.querySelector('[role="tabpanel"]');
      return Boolean(tablist && panel && tabs.length === 5 && tabs[0].getAttribute("aria-selected") === "true");
    })()`);
    if (!a11yTabsOk) {
      throw new Error("Missing or invalid WAI-ARIA tablist/tab/tabpanel attributes");
    }

    await cdp.evalJs(`(() => {
      const toggleBtn = document.querySelector("tbody tr button[aria-expanded]");
      if (!toggleBtn) throw new Error("No accessible expand button found inside case row");
      if (toggleBtn.getAttribute("aria-expanded") !== "false") {
        throw new Error("Desktop table toggle missing aria-expanded=false");
      }
      toggleBtn.focus();
      toggleBtn.click();
    })()`);
    await waitForCondition(
      cdp,
      `document.querySelector("tbody tr button[aria-expanded]")?.getAttribute("aria-expanded") === "true" && (document.body.textContent || "").includes("Without Meko (Isolated Agents)") && (document.body.textContent || "").includes("With Meko Collective Memory")`,
      "Inline Before/After case comparison drawer via accessible row button"
    );

    await cdp.evalJs(`(() => {
      const tabs = Array.from(document.querySelectorAll('[role="tab"]'));
      tabs[0].dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowRight", bubbles: true }));
    })()`);
    await waitForCondition(
      cdp,
      `(document.body.textContent || "").includes("Login Agent") && (document.body.textContent || "").includes("1. Cross-Channel Block")`,
      "Replay Mesh rendered"
    );

    await cdp.evalJs(`(() => {
      const btn = Array.from(document.querySelectorAll("button")).find((b) => (b.textContent || "").includes("Decision Trace Audit"));
      if (!btn) throw new Error("Missing Trace tab");
      btn.click();
    })()`);
    await waitForCondition(
      cdp,
      `(document.body.textContent || "").includes("Risk Score Composition")`,
      "Trace Inspector rendered"
    );

    await cdp.evalJs(`(() => {
      const btn = Array.from(document.querySelectorAll("button")).find((b) => (b.textContent || "").includes("Meko Self-Learning"));
      if (!btn) throw new Error("Missing Telemetry tab");
      btn.click();
    })()`);
    await waitForCondition(
      cdp,
      `(document.body.textContent || "").includes("Verify Improvement") && (document.body.textContent || "").includes("Meko Tokens Saved") && (document.body.textContent || "").includes("6 Context Pillars Active Across Dual-Datapacks") && (document.body.textContent || "").includes("3-Tier Neuro-Symbolic Gate")`,
      "Meko Self-Learning panel rendered with 6 Context Pillars & 3-Tier Gate"
    );
    await cdp.evalJs(`(() => {
      const btn = Array.from(document.querySelectorAll("button")).find((b) => (b.textContent || "").includes("Verify Improvement"));
      if (!btn) throw new Error("Missing Verify Improvement button");
      btn.click();
    })()`);
    await waitForCondition(
      cdp,
      `(document.body.textContent || "").includes("Live Meko selflearning_verify Replay Results")`,
      "Live Meko selflearning_verify replay results rendered",
      25000
    );

    await cdp.evalJs(`(() => {
      const tab = document.getElementById("tab-sandbox");
      if (!tab) throw new Error("Missing Live Sandbox tab");
      tab.click();
    })()`);
    await waitForCondition(
      cdp,
      `(document.body.textContent || "").includes("Live Web3 Defense Sandbox") && (document.body.textContent || "").includes("trader_alpha.eth") && (document.body.textContent || "").includes("Evaluate Live Signal") && (document.body.textContent || "").includes("EIP-1193 Pre-Sign JSON-RPC Firewall")`,
      "Live Web3 Defense Sandbox tab rendered with sandbox accounts and EIP-1193 RPC Firewall"
    );
    await cdp.evalJs(`(() => {
      const btn = Array.from(document.querySelectorAll("button")).find((b) => (b.textContent || "").includes("Seaport Dutch-Zero NFT Drain"));
      if (!btn) throw new Error("Missing Seaport Dutch-Zero NFT Drain RPC preset button");
      btn.click();
    })()`);
    await waitForCondition(
      cdp,
      `(document.body.textContent || "").includes("eth_signTypedData_v4") && (document.body.textContent || "").includes("Seaport")`,
      "Live EIP-1193 RPC Firewall Seaport Dutch-Zero dry-run intercepted"
    );

    await cdp.evalJs(`(() => {
      const btn = Array.from(document.querySelectorAll("button")).find((b) => (b.textContent || "").includes("AI Copilot"));
      if (!btn) throw new Error("Missing AI Copilot header button");
      btn.click();
    })()`);
    await waitForCondition(
      cdp,
      `(document.body.textContent || "").includes("AEGIS AI Security Copilot") && (document.body.textContent || "").includes("Teach HITL Rule") && (document.body.textContent || "").includes("OpenCode") && (document.body.textContent || "").includes("OpenAI")`,
      "AI Copilot drawer opened with Claude/OpenCode/OpenAI engine selector"
    );
    const copilotDialogOk = await cdp.evalJs(`(() => {
      const dlg = document.querySelector('[role="dialog"][aria-modal="true"][aria-labelledby="copilot-drawer-title"]');
      return Boolean(dlg);
    })()`);
    if (!copilotDialogOk) {
      throw new Error("AI Copilot drawer missing role=dialog / aria-modal=true");
    }
    await cdp.evalJs(`(() => {
      const btn = Array.from(document.querySelectorAll("button")).find((b) => (b.textContent || "").includes("Teach HITL Rule"));
      btn.click();
    })()`);
    await waitForCondition(
      cdp,
      `(document.body.textContent || "").includes("Promote Analyst Threat Rule")`,
      "Teach HITL Rule panel opened"
    );
    await cdp.send("Input.dispatchKeyEvent", {
      type: "keyDown",
      windowsVirtualKeyCode: 27,
      nativeVirtualKeyCode: 27,
      key: "Escape",
      code: "Escape",
    });
    await cdp.send("Input.dispatchKeyEvent", {
      type: "keyUp",
      windowsVirtualKeyCode: 27,
      nativeVirtualKeyCode: 27,
      key: "Escape",
      code: "Escape",
    });
    await waitForCondition(
      cdp,
      `!document.querySelector('[aria-labelledby="copilot-drawer-title"]')`,
      "AI Copilot drawer closed via Escape key"
    );

    await cdp.evalJs(`(() => {
      const btn = Array.from(document.querySelectorAll("button")).find((b) => b.getAttribute("aria-label") === "Appearance Settings");
      if (!btn) throw new Error("Missing Settings button");
      btn.click();
    })()`);
    await waitForCondition(
      cdp,
      `Boolean(document.querySelector('[role="dialog"][aria-modal="true"][aria-labelledby="settings-drawer-title"]')) && (document.body.textContent || "").includes("AI Engines & UI/UX Appearance") && (document.body.textContent || "").includes("OpenCode Zen API") && (document.body.textContent || "").includes("OpenAI API") && (document.body.textContent || "").includes("20 Curated Background Gradients") && (document.body.textContent || "").includes("Solar Flare")`,
      "Settings Drawer rendered with role=dialog, Claude/OpenCode/OpenAI and 20 gradient presets"
    );
    await cdp.evalJs(`(() => {
      const ocBtn = Array.from(document.querySelectorAll("button")).find((b) => (b.textContent || "").includes("OpenCode Zen API"));
      if (!ocBtn) throw new Error("Missing OpenCode Zen API provider card");
      ocBtn.click();
    })()`);
    await waitForCondition(
      cdp,
      `(document.body.textContent || "").includes("opencode/gpt-5-5") && Array.from(document.querySelectorAll("input")).some((el) => el.value === "https://opencode.ai/zen/v1")`,
      "OpenCode Zen API endpoint and default model loaded in Settings"
    );
    await cdp.evalJs(`(() => {
      const gradBtn = Array.from(document.querySelectorAll("button")).find((b) => (b.textContent || "").includes("Aurora Mesh"));
      if (!gradBtn) throw new Error("Missing Aurora Mesh gradient swatch");
      gradBtn.click();
      const texBtn = Array.from(document.querySelectorAll("button")).find((b) => (b.textContent || "").includes("SOC Blueprint"));
      if (!texBtn) throw new Error("Missing SOC Blueprint texture");
      texBtn.click();
      const sheerBtn = Array.from(document.querySelectorAll("button")).find((b) => b.textContent.trim() === "Sheer");
      if (!sheerBtn) throw new Error("Missing Sheer surface button");
      sheerBtn.click();
    })()`);
    await waitForCondition(
      cdp,
      `document.body.dataset.cardSurface === "sheer" && document.body.style.backgroundImage.includes("20, 184, 166")`,
      "Body gradient background and sheer card surface applied live"
    );
    const settingsFocusOk = await cdp.evalJs(`(() => {
      const dlg = document.querySelector('[aria-labelledby="settings-drawer-title"]');
      return Boolean(dlg && dlg.contains(document.activeElement));
    })()`);
    if (!settingsFocusOk) {
      throw new Error("SettingsDrawer modal focus trap did not retain focus inside dialog");
    }
    await cdp.evalJs(`(() => {
      const resetBtn = Array.from(document.querySelectorAll("button")).find((b) => b.getAttribute("title") === "Reset Appearance Defaults");
      if (resetBtn) resetBtn.click();
      const closeBtn = Array.from(document.querySelectorAll("button")).find((b) => b.getAttribute("title") === "Close Settings");
      if (closeBtn) closeBtn.click();
    })()`);

    await cdp.evalJs(`(() => {
      const btn = Array.from(document.querySelectorAll("button")).find((b) => b.getAttribute("aria-label") === "Export Results");
      if (!btn) throw new Error("Missing Export Results button");
      btn.click();
    })()`);
    await waitForCondition(
      cdp,
      `Boolean(document.querySelector('[role="menu"]')) && document.querySelectorAll('[role="menuitem"]').length === 15 && (document.body.textContent || "").includes("Download PDF Report (.pdf)") && (document.body.textContent || "").includes("Download Text Report (.txt)") && (document.body.textContent || "").includes("Download CSV (.csv)") && (document.body.textContent || "").includes("Download JSON (.json)") && (document.body.textContent || "").includes("Download XML (.xml)")`,
      "Export Results PDF / TXT / CSV / JSON / XML role=menu dropdown rendered"
    );
    await cdp.evalJs(`(() => {
      const btn = Array.from(document.querySelectorAll('[role="menuitem"]')).find((b) => (b.textContent || "").includes("Download PDF Report (.pdf)"));
      btn.click();
    })()`);
    await waitForCondition(
      cdp,
      `(document.body.textContent || "").includes("Exported aegis_meko_full.pdf")`,
      "PDF export status banner confirmed"
    );
    await cdp.evalJs(`(() => {
      const btn = Array.from(document.querySelectorAll("button")).find((b) => b.getAttribute("aria-label") === "Export Results");
      btn.click();
    })()`);
    await waitForCondition(
      cdp,
      `Boolean(document.querySelector('[role="menu"]'))`,
      "Export menu reopened for TXT export"
    );
    await cdp.evalJs(`(() => {
      const btn = Array.from(document.querySelectorAll('[role="menuitem"]')).find((b) => (b.textContent || "").includes("Download Text Report (.txt)"));
      btn.click();
    })()`);
    await waitForCondition(
      cdp,
      `(document.body.textContent || "").includes("Exported aegis_meko_full.txt")`,
      "Text report export status banner confirmed"
    );
    const exportPayloadsOk = await cdp.evalJs(`(async () => {
      const pdfRes = await fetch("http://127.0.0.1:8080/api/export?format=pdf&scope=full");
      const pdfBuf = new Uint8Array(await pdfRes.arrayBuffer());
      const pdfHead = String.fromCharCode(...pdfBuf.slice(0, 8));
      const txtRes = await fetch("http://127.0.0.1:8080/api/export?format=txt&scope=full");
      const txtBody = await txtRes.text();
      return pdfRes.ok && pdfHead.startsWith("%PDF-1.4") && txtRes.ok && txtBody.includes("EXECUTIVE BENCHMARK SUMMARY");
    })()`);
    if (!exportPayloadsOk) {
      throw new Error("Live browser fetch of PDF or TXT audit export failed content validation");
    }

    await cdp.evalJs(`(() => {
      const tabs = Array.from(document.querySelectorAll('[role="tab"]'));
      if (tabs[0]) tabs[0].click();
    })()`);
    await cdp.send("Emulation.setDeviceMetricsOverride", {
      width: 390,
      height: 844,
      deviceScaleFactor: 2,
      mobile: true,
    });
    await new Promise((r) => setTimeout(r, 300));
    const mobileMetrics = await cdp.evalJs(`(() => {
      const mobileCards = document.querySelectorAll("article").length;
      return {
        scrollW: document.documentElement.scrollWidth,
        clientW: document.documentElement.clientWidth,
        mobileCards,
      };
    })()`);
    if (mobileMetrics.scrollW > mobileMetrics.clientW + 2) {
      throw new Error(`Mobile horizontal overflow: ${mobileMetrics.scrollW} > ${mobileMetrics.clientW}`);
    }
    if (mobileMetrics.mobileCards < 5) {
      throw new Error(`Expected mobile ATO case cards on 390px viewport, found ${mobileMetrics.mobileCards}`);
    }

    const consoleErrors = cdp.events
      .filter((e) => e.method === "Runtime.consoleAPICalled" && e.params?.type === "error")
      .map((e) => JSON.stringify(e.params));
    const pageExceptions = cdp.events
      .filter((e) => e.method === "Runtime.exceptionThrown")
      .map((e) => JSON.stringify(e.params));
    const failedResponses = cdp.events
      .filter((e) => e.method === "Network.responseReceived" && e.params?.response?.status >= 400)
      .map((e) => `${e.params.response.status} ${e.params.response.url}`);

    if (consoleErrors.length || pageExceptions.length || failedResponses.length) {
      throw new Error(
        `Runtime errors detected: consoleErrors=${JSON.stringify(consoleErrors)} exceptions=${JSON.stringify(pageExceptions)} httpErrors=${JSON.stringify(failedResponses)}`
      );
    }

    console.log(
      JSON.stringify(
        {
          suite: "ui_e2e_browser_cdp",
          status: "PASSED",
          desktop_viewport: desktopMetrics,
          mobile_viewport: mobileMetrics,
          tabs_verified: [
            "ATO Case Comparison + Inline Drawer",
            "4-Agent Signal Replay",
            "Decision Trace Audit",
            "Meko Self-Learning + Live Verify Replay",
            "AI Security Copilot + HITL Toggle",
            "Appearance Settings (20 Gradients + Wallpapers + Sheer Surface)",
            "Export Results (PDF / TXT / CSV / JSON / XML)",
          ],
          console_errors: 0,
          page_exceptions: 0,
          http_4xx_5xx_errors: 0,
        },
        null,
        2
      )
    );
  } finally {
    if (cdp) cdp.close();
    if (proc.pid) {
      try {
        if (process.platform === "win32") {
          execFileSync("taskkill", ["/PID", String(proc.pid), "/T", "/F"], { stdio: "ignore" });
        } else {
          proc.kill("SIGKILL");
        }
      } catch {
        // ignore
      }
    }
    try {
      fs.rmSync(profileDir, { recursive: true, force: true });
    } catch {
      // ignore
    }
  }
}

run().catch((err) => {
  console.error("UI E2E FAILED:", err);
  process.exit(1);
});
