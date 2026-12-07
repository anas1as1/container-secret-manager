// Windows Chromium smoke test. All credentials are disposable input on stdin.
import { spawn } from "node:child_process";
import { mkdir, mkdtemp, readFile, realpath, rm, writeFile } from "node:fs/promises";
import { get } from "node:https";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { setTimeout as wait } from "node:timers/promises";

const chunks = [];
for await (const chunk of process.stdin) chunks.push(chunk);
const config = JSON.parse(Buffer.concat(chunks).toString("utf8"));
const tmp = await realpath(tmpdir());
const profile = await mkdtemp(join(tmp, "csm-edge-"));
const browser = spawn("C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe", [
  "--headless=new", "--disable-gpu", "--disable-extensions", "--disable-background-networking",
  "--no-first-run", "--remote-debugging-address=127.0.0.1", "--remote-debugging-port=0",
  "--user-data-dir=" + profile, "--ignore-certificate-errors-spki-list=" + config.pinned_key,
  "about:blank",
], { windowsHide: true, stdio: "ignore" });

async function until(operation, description, timeout = 12000) {
  const end = Date.now() + timeout;
  while (Date.now() < end) {
    try {
      const result = await operation();
      if (result) return result;
    } catch { /* A navigation can replace the execution context. */ }
    await wait(120);
  }
  throw new Error(description);
}

function verifyWindowsTls(url) {
  return new Promise((resolve, reject) => {
    const request = get(url + "/login", { ca: config.trusted_ca, rejectUnauthorized: true }, (response) => {
      response.resume();
      if (response.statusCode !== 200 || !response.socket.authorized) {
        reject(new Error("Windows failed certificate verification"));
      } else {
        resolve();
      }
    });
    request.setTimeout(8000, () => request.destroy(new Error("Windows loopback timed out")));
    request.on("error", reject);
  });
}

let connection;
try {
  await verifyWindowsTls(config.url);
  const port = await until(async () => (await readFile(join(profile, "DevToolsActivePort"), "utf8")).split("\n")[0],
                           "Edge debugging channel did not start");
  const targets = await (await fetch("http://127.0.0.1:" + port + "/json/list")).json();
  connection = new WebSocket(targets.find((target) => target.type === "page").webSocketDebuggerUrl);
  await new Promise((resolve, reject) => {
    connection.addEventListener("open", resolve, { once: true });
    connection.addEventListener("error", reject, { once: true });
  });
  let nextId = 0;
  const pending = new Map();
  let jsErrors = 0;
  connection.addEventListener("message", ({ data }) => {
    const response = JSON.parse(data);
    if (response.method === "Runtime.exceptionThrown") jsErrors++;
    const callback = pending.get(response.id);
    if (callback) {
      pending.delete(response.id);
      if (response.error) callback.reject(new Error("CDP operation failed"));
      else callback.resolve(response.result);
    }
  });
  function cdp(method, params = {}) {
    const id = ++nextId;
    return new Promise((resolve, reject) => {
      pending.set(id, { resolve, reject });
      connection.send(JSON.stringify({ id, method, params }));
    });
  }
  async function evaluate(expression) {
    const result = await cdp("Runtime.evaluate", { expression, returnByValue: true });
    if (result.exceptionDetails) throw new Error("Page evaluation failed");
    return result.result.value;
  }
  async function appeared(text) {
    try {
      await until(() => evaluate("document.readyState === 'complete' && document.body.textContent.includes("
        + JSON.stringify(text) + ")"), "Expected browser content did not appear");
    } catch {
      const location = await evaluate("location.pathname");
      const heading = await evaluate("document.querySelector('h1')?.textContent");
      const notice = await evaluate("document.querySelector('[role=alert], main.login-panel p')?.textContent?.trim()");
      throw new Error("Missing browser content: " + text + " [" + location + ", " + heading + ", " + notice + "]");
    }
  }
  async function visit(path, title) {
    await cdp("Page.navigate", { url: config.url + path });
    await until(() => evaluate("location.pathname === " + JSON.stringify(path)
      + " && document.readyState === 'complete' && document.querySelector('h1')?.textContent === "
      + JSON.stringify(title)), "Navigation failed: " + path);
  }
  async function submit(action, values) {
    await evaluate("(" + ((path, fields) => {
      const form = document.querySelector('form[action="' + path + '"]');
      for (const [name, value] of Object.entries(fields)) {
        if (typeof value === "boolean") form.elements[name].checked = value;
        else form.elements[name].value = value;
      }
      form.requestSubmit(form.querySelector('[type="submit"]'));
    }).toString() + ")(" + JSON.stringify(action) + "," + JSON.stringify(values) + ")");
  }
  async function screenshot(name) {
    if (!config.screenshots) return;
    await mkdir(config.screenshots, { recursive: true });
    const result = await cdp("Page.captureScreenshot", { format: "png" });
    await writeFile(join(config.screenshots, name + ".png"), Buffer.from(result.data, "base64"));
  }
  async function viewport(width, height) {
    await cdp("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile: false });
  }

  await cdp("Page.enable");
  await cdp("Runtime.enable");
  await viewport(1440, 960);
  await visit("/login", "Container Secret Manager");
  await screenshot("01-login");
  await submit("/login", { username: "admin", password: config.password });
  await appeared("Состояние хранилища и последние обращения");
  await screenshot("02-dashboard");
  await visit("/secrets", "Секреты");
  await appeared("Зашифрованное значение");
  await screenshot("03-secrets");
  await visit("/services", "Сервисы");
  await appeared("other-client");
  await visit("/policies", "Политики доступа");
  await screenshot("04-policies");
  await visit("/audit", "Журнал аудита");
  await appeared("no_policy");
  await screenshot("05-audit");
  await visit("/vault", "Хранилище");
  await submit("/vault/seal", { confirm: true });
  await appeared("Для новой выдачи секретов введи мастер-пароль");
  await screenshot("06-sealed");
  await submit("/vault/unseal", { password: "wrong-browser-test" });
  await appeared("Неверный мастер-пароль.");
  await submit("/vault/unseal", { password: config.master });
  await appeared("Manager готов выдавать секреты");
  await viewport(420, 820);
  for (const [path, title] of [["/", "Обзор"], ["/secrets", "Секреты"], ["/policies", "Политики доступа"],
                                ["/audit", "Журнал аудита"], ["/vault", "Хранилище"]]) {
    await visit(path, title);
    if (!await evaluate("document.documentElement.scrollWidth <= innerWidth + 2")) {
      throw new Error("Horizontal viewport overflow on " + path);
    }
  }
  if (jsErrors) throw new Error("Unexpected JavaScript exception");
  console.log("Windows Edge PASS: CA verified, login, routes, confirmation, errors, 1440/420px, zero JS exceptions.");
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
} finally {
  connection?.close();
  browser.kill();
  await wait(500);
  const target = await realpath(profile);
  if (dirname(target) === tmp) await rm(target, { recursive: true, force: true, maxRetries: 8, retryDelay: 200 });
}
