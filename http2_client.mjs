// Клиент HTTP/2 для аудита: тот же стек, которым к gateway обращается Claude Code
// (node:http2), поэтому защита перед сервисом видит привычного ей клиента и не
// подменяет ответ проверкой. Python-часть запускает файл на каждый запрос.
//
// Протокол обмена: на stdin — JSON {url, method, headers, body_b64, timeout_ms,
// insecure}; на stdout — одна строка JSON {status, reason, headers, body_b64,
// http_version} либо {error}.

import http2 from "node:http2";

function readStdin() {
  return new Promise((resolve, reject) => {
    const chunks = [];
    process.stdin.on("data", (c) => chunks.push(c));
    process.stdin.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    process.stdin.on("error", reject);
  });
}

function done(payload) {
  process.stdout.write(JSON.stringify(payload) + "\n");
  process.exit(0);
}

const raw = await readStdin();
let input;
try {
  input = JSON.parse(raw);
} catch (exc) {
  done({ error: `stdin не разобран: ${exc.message}` });
}

const url = new URL(input.url);
const timeout = Number(input.timeout_ms) || 60000;
const body = input.body_b64 ? Buffer.from(input.body_b64, "base64") : null;

let client;
try {
  client = http2.connect(url.origin, { rejectUnauthorized: !input.insecure });
} catch (exc) {
  done({ error: `${exc.code || "ConnectError"}: ${exc.message}` });
}

let finished = false;
const fail = (exc) => {
  if (finished) return;
  finished = true;
  try {
    client.close();
  } catch {}
  done({ error: `${exc.code || exc.name || "Error"}: ${exc.message}` });
};

client.on("error", fail);
client.setTimeout(timeout, () => fail(new Error("таймаут соединения")));

const outHeaders = { ":method": input.method || "POST", ":path": url.pathname + url.search };
for (const [name, value] of Object.entries(input.headers || {})) {
  outHeaders[name.toLowerCase()] = value;
}
if (body) {
  outHeaders["content-length"] = String(body.length);
}

const req = client.request(outHeaders);
req.on("error", fail);
req.setTimeout(timeout, () => fail(new Error("таймаут запроса")));

let status = 0;
const headers = [];
const chunks = [];

req.on("response", (received) => {
  for (const [name, value] of Object.entries(received)) {
    if (name === ":status") {
      status = Number(value);
      continue;
    }
    if (name.startsWith(":")) continue;
    for (const one of Array.isArray(value) ? value : [value]) {
      headers.push([name, String(one)]);
    }
  }
});
req.on("data", (chunk) => chunks.push(chunk));
req.on("end", () => {
  if (finished) return;
  finished = true;
  const payload = {
    status,
    reason: "",
    headers,
    body_b64: Buffer.concat(chunks).toString("base64"),
    http_version: "HTTP/2",
  };
  try {
    client.close();
  } catch {}
  done(payload);
});

if (body) {
  req.end(body);
} else {
  req.end();
}
