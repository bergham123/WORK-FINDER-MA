
const API = "https://api.github.com";

const cors = {
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
};

function json(data, status = 200, origin = "") {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Access-Control-Allow-Origin": origin,
      "Vary": "Origin",
      ...cors
    }
  });
}

function b64(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function decode64(s) {
  const raw = atob(s.replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(raw, c => c.charCodeAt(0));
}

async function hashPassword(password, salt) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const result = await crypto.subtle.deriveBits({
    name: "PBKDF2",
    salt: decode64(salt),
    iterations: 310000,
    hash: "SHA-256"
  }, key, 256);

  return b64(new Uint8Array(result));
}

async function sign(payload, secret) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const body = b64(new TextEncoder().encode(JSON.stringify(payload)));
  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(body)
  );

  return body + "." + b64(new Uint8Array(signature));
}

async function verify(token, secret) {
  try {
    const [body, signature] = token.split(".");
    if (!body || !signature) return null;

    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(secret),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["verify"]
    );

    const valid = await crypto.subtle.verify(
      "HMAC",
      key,
      decode64(signature),
      new TextEncoder().encode(body)
    );

    if (!valid) return null;

    const payload = JSON.parse(
      new TextDecoder().decode(decode64(body))
    );

    if (payload.exp < Date.now()) return null;
    return payload;
  } catch {
    return null;
  }
}

function slug(value) {
  return String(value || "").toLowerCase().trim();
}

function validFolder(value) {
  return /^[a-z0-9-]{2,40}$/.test(value);
}

async function github(env, path, method = "GET", body = null) {
  const url = `${API}/repos/${env.GITHUB_OWNER}/${env.GITHUB_REPO}/contents/${path}`;

  const headers = {
    "Authorization": `Bearer ${env.GITHUB_TOKEN}`,
    "Accept": "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28"
  };

  const options = { method, headers };

  if (body) {
    headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(body);
  }

  const res = await fetch(url, options);

  if (res.status === 404) return null;

  const data = await res.json();

  if (!res.ok) {
    throw new Error(`GitHub error ${res.status}`);
  }

  return data;
}

async function readJSON(env, path, defaultValue = []) {
  const file = await github(env, path);

  if (!file) return { value: defaultValue, sha: null };

  const binary = atob(file.content.replace(/\n/g, ""));
  const bytes = Uint8Array.from(binary, c => c.charCodeAt(0));
  const content = new TextDecoder().decode(bytes);

  return {
    value: JSON.parse(content),
    sha: file.sha
  };
}

async function writeJSON(env, path, value, sha = null) {
  const content = b64(
    new TextEncoder().encode(
      JSON.stringify(value, null, 2)
    )
  );

  return github(env, path, "PUT", {
    message: `Update ${path}`,
    content,
    branch: env.GITHUB_BRANCH || "main",
    ...(sha ? { sha } : {})
  });
}

async function appendJSON(env, path, item) {
  const file = await readJSON(env, path, []);
  file.value.push(item);
  await writeJSON(env, path, file.value, file.sha);
  return file.value;
}

export default {
  async fetch(request, env) {
    const origin = request.headers.get("Origin") || "";

    if (origin !== env.ALLOWED_ORIGIN) {
      return json({ success: false, error: "Origin not allowed" }, 403, env.ALLOWED_ORIGIN);
    }

    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          ...cors,
          "Access-Control-Allow-Origin": env.ALLOWED_ORIGIN
        }
      });
    }

    if (request.method !== "POST") {
      return json({ success: false, error: "POST only" }, 405, env.ALLOWED_ORIGIN);
    }

    try {
      const body = await request.json();
      const action = body.action;

      // USER REGISTER
      if (action === "user_register") {
        const city = slug(body.city);

        const allowedCities = ["oujda", "rabat"];

        if (!allowedCities.includes(city)) {
          return json({ success: false, error: "Invalid city" }, 400, env.ALLOWED_ORIGIN);
        }

        const user = {
          id: crypto.randomUUID(),
          name: String(body.name || "").trim().slice(0, 100),
          phone: String(body.phone || "").trim(),
          whatsapp: String(body.whatsapp || "").trim(),
          city,
          latitude: Number(body.latitude),
          longitude: Number(body.longitude),
          age: Number(body.age),
          skills: Array.isArray(body.skills) ? body.skills.slice(0, 15) : [],
          photo: null,
          notes: String(body.notes || "").slice(0, 500),
          createdAt: new Date().toISOString()
        };

        if (
          !user.name ||
          !/^[+0-9\s-]{8,20}$/.test(user.phone) ||
          !Number.isInteger(user.age) ||
          user.age < 18 || user.age > 80 ||
          !Number.isFinite(user.latitude) ||
          !Number.isFinite(user.longitude) ||
          user.latitude < -90 || user.latitude > 90 ||
          user.longitude < -180 || user.longitude > 180 ||
          body.consent !== true
        ) {
          return json({ success: false, error: "Invalid user data or missing consent" }, 400, env.ALLOWED_ORIGIN);
        }

        await appendJSON(env, `data/${city}/users.json`, user);

        return json({
          success: true,
          message: "User registered",
          id: user.id
        }, 201, env.ALLOWED_ORIGIN);
      }

      // COMPANY REGISTER
      if (action === "admin_register") {
        const username = slug(body.username);
        const folder = username;
        const password = String(body.password || "");
        const gmail = String(body.gmail || "").trim().toLowerCase();
        const companyName = String(body.companyName || "").trim();

        if (
          !validFolder(username) ||
          password.length < 10 ||
          !gmail.includes("@") ||
          !companyName
        ) {
          return json({ success: false, error: "Invalid registration data" }, 400, env.ALLOWED_ORIGIN);
        }

        const file = await readJSON(env, "company.json", { companies: [] });
        const companies = file.value.companies || [];

        if (companies.some(c => c.username === username || c.gmail === gmail)) {
          return json({ success: false, error: "Company already exists" }, 409, env.ALLOWED_ORIGIN);
        }

        const salt = b64(crypto.getRandomValues(new Uint8Array(16)));
        const passwordHash = await hashPassword(password, salt);

        const company = {
          id: crypto.randomUUID(),
          username,
          companyName,
          gmail,
          passwordHash,
          salt,
          folder,
          points: 0,
          createdAt: new Date().toISOString()
        };

        companies.push(company);

        await writeJSON(env, "company.json", { companies }, file.sha);
        await writeJSON(env, `${folder}/logs.json`, []);

        return json({
          success: true,
          message: "Company registered"
        }, 201, env.ALLOWED_ORIGIN);
      }

      // ADMIN LOGIN
      if (action === "admin_login") {
        const username = slug(body.username);
        const password = String(body.password || "");

        const file = await readJSON(env, "company.json", { companies: [] });
        const company = (file.value.companies || []).find(
          c => c.username === username
        );

        if (!company) {
          return json({ success: false, error: "Invalid credentials" }, 401, env.ALLOWED_ORIGIN);
        }

        const hash = await hashPassword(password, company.salt);

        if (hash !== company.passwordHash) {
          return json({ success: false, error: "Invalid credentials" }, 401, env.ALLOWED_ORIGIN);
        }

        const token = await sign({
          username: company.username,
          folder: company.folder,
          exp: Date.now() + 8 * 60 * 60 * 1000
        }, env.SESSION_SECRET);

        return json({
          success: true,
          token,
          company: company.companyName,
          points: company.points
        }, 200, env.ALLOWED_ORIGIN);
      }

      // ADD COMPANY LOG
      if (action === "add_log") {
        const auth = request.headers.get("Authorization") || "";
        const token = auth.replace(/^Bearer\s+/i, "");
        const session = await verify(token, env.SESSION_SECRET);

        if (!session || !validFolder(session.folder)) {
          return json({ success: false, error: "Unauthorized" }, 401, env.ALLOWED_ORIGIN);
        }

        const log = {
          id: crypto.randomUUID(),
          type: String(body.type || "activity").slice(0, 40),
          details: String(body.details || "").slice(0, 500),
          createdAt: new Date().toISOString()
        };

        await appendJSON(env, `${session.folder}/logs.json`, log);

        return json({ success: true, message: "Log saved" }, 201, env.ALLOWED_ORIGIN);
      }

      return json({ success: false, error: "Unknown action" }, 400, env.ALLOWED_ORIGIN);

    } catch (error) {
      return json({
        success: false,
        error: "Server error"
      }, 500, env.ALLOWED_ORIGIN);
    }
  }
};
