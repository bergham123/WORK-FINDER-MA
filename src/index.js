const GITHUB_API = "https://api.github.com";

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...extraHeaders
    }
  });
}

function b64(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function unb64(text) {
  const binary = atob(text.replace(/\s/g, ""));
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

function b64url(bytes) {
  return b64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function unb64url(text) {
  const padded = text.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - text.length % 4) % 4);
  return unb64(padded);
}

async function passwordHash(password, salt) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits({
    name: "PBKDF2",
    salt,
    iterations: 310000,
    hash: "SHA-256"
  }, key, 256);
  return new Uint8Array(bits);
}

async function signSession(payload, secret) {
  const body = b64url(new TextEncoder().encode(JSON.stringify(payload)));
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const signature = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(body));
  return `${body}.${b64url(new Uint8Array(signature))}`;
}

async function verifySession(token, secret) {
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
    const ok = await crypto.subtle.verify(
      "HMAC",
      key,
      unb64url(signature),
      new TextEncoder().encode(body)
    );
    if (!ok) return null;
    const payload = JSON.parse(new TextDecoder().decode(unb64url(body)));
    if (!payload.exp || payload.exp < Date.now()) return null;
    return payload;
  } catch {
    return null;
  }
}

function cookieValue(request, name) {
  const cookie = request.headers.get("Cookie") || "";
  const item = cookie.split(";").map(x => x.trim()).find(x => x.startsWith(name + "="));
  return item ? item.slice(name.length + 1) : "";
}

function sessionCookie(token) {
  return `wf_session=${token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=28800`;
}

function clearSessionCookie() {
  return "wf_session=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0";
}

function slug(value) {
  return String(value || "").normalize("NFKD").replace(/[\u0300-\u036f]/g, "")
    .toLowerCase().trim().replace(/[^a-z0-9-]/g, "-").replace(/-+/g, "-")
    .replace(/^-|-$/g, "");
}

function validUsername(value) {
  return /^[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$/.test(value);
}

function maskPhone(value) {
  const digits = String(value || "").replace(/\D/g, "");
  if (digits.length < 6) return "غير متاح";
  return "+212 XXXXXXXXXX";
}

async function githubRequest(env, path, method = "GET", payload = null) {
  const url = `${GITHUB_API}/repos/${env.GITHUB_OWNER}/${env.GITHUB_REPO}/contents/${path}`;
  const headers = {
    "Authorization": `Bearer ${env.GITHUB_TOKEN}`,
    "Accept": "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28"
  };
  const options = { method, headers };
  if (payload) {
    headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(payload);
  }
  const response = await fetch(url, options);
  if (response.status === 404) return null;
  const result = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = new Error(`GitHub API ${response.status}: ${result.message || "Request failed"}`);
    error.status = response.status;
    throw error;
  }
  return result;
}

async function readJsonFile(env, path, fallback) {
  const file = await githubRequest(env, path);
  if (!file) return { value: fallback, sha: null };
  if (file.encoding !== "base64" || !file.content) {
    throw new Error(`Unexpected GitHub file format: ${path}`);
  }
  const text = new TextDecoder().decode(unb64(file.content));
  return { value: JSON.parse(text), sha: file.sha };
}

async function writeJsonFile(env, path, value, sha = null) {
  const content = b64(new TextEncoder().encode(JSON.stringify(value, null, 2)) );
  return githubRequest(env, path, "PUT", {
    message: `Update ${path}`,
    content,
    branch: env.GITHUB_BRANCH || "main",
    ...(sha ? { sha } : {})
  });
}

// Re-read and retry on a GitHub SHA conflict. This is best-effort for a small demo;
// GitHub JSON files are not a transactional database for high-concurrency use.
async function updateJsonFile(env, path, fallback, updater) {
  for (let attempt = 0; attempt < 3; attempt++) {
    const file = await readJsonFile(env, path, fallback);
    const next = await updater(file.value);
    try {
      await writeJsonFile(env, path, next, file.sha);
      return next;
    } catch (error) {
      if (error.status !== 409 && error.status !== 422) throw error;
      if (attempt === 2) throw error;
    }
  }
  throw new Error("Could not update JSON file");
}

async function getAdmin(request, env) {
  const token = cookieValue(request, "wf_session");
  if (!token) return null;
  return verifySession(token, env.SESSION_SECRET);
}

function safeUser(input, city) {
  const name = String(input.name || "").trim().slice(0, 90);
  const phone = String(input.phone || "").trim();
  const whatsapp = String(input.whatsapp || "").trim();
  const age = Number(input.age);
  const latitude = Number(input.latitude);
  const longitude = Number(input.longitude);
  const skills = Array.isArray(input.skills)
    ? [...new Set(input.skills.map(x => String(x).trim().slice(0, 45)).filter(Boolean))].slice(0, 12)
    : [];

  if (!name || !/^[+0-9\s()-]{8,22}$/.test(phone)) throw new Error("الاسم ورقم الهاتف مطلوبان بشكل صحيح.");
  if (!Number.isInteger(age) || age < 18 || age > 80) throw new Error("السن يجب أن يكون بين 18 و80 سنة.");
  if (!Number.isFinite(latitude) || latitude < -90 || latitude > 90 ||
      !Number.isFinite(longitude) || longitude < -180 || longitude > 180) {
    throw new Error("حدد موقعك على الخريطة.");
  }
  if (input.consent !== true) throw new Error("خاصك توافق على معالجة المعلومات وإمكانية التواصل معك بخصوص العمل.");
  if (!skills.length) throw new Error("أدخل مهارة واحدة على الأقل.");

  return {
    id: crypto.randomUUID(),
    name,
    phone,
    whatsapp,
    city,
    latitude,
    longitude,
    age,
    skills,
    jobType: ["temporary", "permanent", "both"].includes(input.jobType) ? input.jobType : "both",
    notes: String(input.notes || "").trim().slice(0, 500),
    createdAt: new Date().toISOString(),
    status: "active"
  };
}

async function handleApi(request, env) {
  const url = new URL(request.url);
  const origin = request.headers.get("Origin");
  if (origin && origin !== url.origin) {
    return json({ success: false, error: "Origin not allowed" }, 403);
  }
  if (request.method !== "POST") return json({ success: false, error: "Use POST for API requests." }, 405);

  let body;
  try {
    body = await request.json();
  } catch {
    return json({ success: false, error: "Invalid JSON body." }, 400);
  }

  const action = String(body.action || "");

  try {
    if (action === "health") {
      return json({ success: true, app: "WORK-FINDER-MA API", status: "online" });
    }

    if (action === "user_register") {
      const city = slug(body.city);
      const allowedCities = ["oujda", "rabat"];
      if (!allowedCities.includes(city)) return json({ success: false, error: "المدينة غير مدعومة حالياً." }, 400);

      const user = safeUser(body, city);
      await updateJsonFile(env, `data/${city}/users.json`, [], current => {
        if (!Array.isArray(current)) throw new Error(`data/${city}/users.json must contain a JSON array.`);
        return [...current, user];
      });
      return json({ success: true, message: "تم تسجيل معلوماتك بنجاح.", userId: user.id }, 201);
    }

    if (action === "admin_register") {
      const username = slug(body.username);
      const password = String(body.password || "");
      const gmail = String(body.gmail || "").trim().toLowerCase();
      const companyName = String(body.companyName || "").trim().slice(0, 100);
      const inviteCode = String(body.inviteCode || "");

      if (!validUsername(username)) return json({ success: false, error: "اسم المستخدم يجب أن يكون بين 3 و40 حرفاً إنجليزياً أو رقماً أو -." }, 400);
      if (password.length < 10) return json({ success: false, error: "كلمة المرور يجب أن تكون 10 أحرف على الأقل." }, 400);
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(gmail)) return json({ success: false, error: "البريد الإلكتروني غير صحيح." }, 400);
      if (!companyName) return json({ success: false, error: "اسم الشركة مطلوب." }, 400);
      if (!env.ADMIN_REGISTER_CODE || inviteCode !== env.ADMIN_REGISTER_CODE) {
        return json({ success: false, error: "كود تسجيل الشركات غير صحيح." }, 403);
      }

      const salt = crypto.getRandomValues(new Uint8Array(16));
      const hash = await passwordHash(password, salt);
      const company = {
        id: crypto.randomUUID(),
        username,
        companyName,
        gmail,
        salt: b64url(salt),
        passwordHash: b64url(hash),
        points: Number(env.INITIAL_COMPANY_POINTS || 10),
        createdAt: new Date().toISOString()
      };

      await updateJsonFile(env, "company.json", { companies: [] }, current => {
        const companies = Array.isArray(current) ? current : current.companies;
        if (!Array.isArray(companies)) throw new Error("company.json must contain { companies: [] }.");
        if (companies.some(c => c.username === username || c.gmail === gmail)) {
          throw new Error("اسم المستخدم أو البريد الإلكتروني مسجل من قبل.");
        }
        return { companies: [...companies, company] };
      });

      await updateJsonFile(env, `${username}/logs.json`, [], current => {
        if (!Array.isArray(current)) throw new Error("Company logs must be a JSON array.");
        return current;
      });

      return json({ success: true, message: "تم تسجيل الشركة بنجاح. يمكنك تسجيل الدخول الآن." }, 201);
    }

    if (action === "admin_login") {
      const username = slug(body.username);
      const password = String(body.password || "");
      const file = await readJsonFile(env, "company.json", { companies: [] });
      const companies = Array.isArray(file.value) ? file.value : file.value.companies;
      const company = (companies || []).find(item => item.username === username);
      if (!company) return json({ success: false, error: "اسم المستخدم أو كلمة المرور غير صحيحة." }, 401);

      const calculated = await passwordHash(password, unb64url(company.salt));
      const expected = unb64url(company.passwordHash);
      // Constant-work byte comparison; Web Crypto does not expose timingSafeEqual.
      let diff = calculated.length ^ expected.length;
      for (let i = 0; i < Math.max(calculated.length, expected.length); i++) {
        diff |= (calculated[i] || 0) ^ (expected[i] || 0);
      }
      if (diff !== 0) return json({ success: false, error: "اسم المستخدم أو كلمة المرور غير صحيحة." }, 401);

      const token = await signSession({
        username: company.username,
        companyName: company.companyName,
        exp: Date.now() + 8 * 60 * 60 * 1000
      }, env.SESSION_SECRET);

      return json({
        success: true,
        company: company.companyName,
        username: company.username,
        points: Number(company.points || 0)
      }, 200, { "Set-Cookie": sessionCookie(token) });
    }

    if (action === "admin_me") {
      const session = await getAdmin(request, env);
      if (!session) return json({ success: false, error: "خاصك تسجل الدخول من جديد." }, 401);
      const file = await readJsonFile(env, "company.json", { companies: [] });
      const companies = Array.isArray(file.value) ? file.value : file.value.companies;
      const company = (companies || []).find(item => item.username === session.username);
      if (!company) return json({ success: false, error: "الحساب غير موجود." }, 404);
      return json({
        success: true,
        company: company.companyName,
        username: company.username,
        points: Number(company.points || 0)
      });
    }

    if (action === "admin_logout") {
      return json({ success: true }, 200, { "Set-Cookie": clearSessionCookie() });
    }

    if (action === "admin_search") {
      const session = await getAdmin(request, env);
      if (!session) return json({ success: false, error: "خاصك تسجل الدخول." }, 401);

      const companyFile = await readJsonFile(env, "company.json", { companies: [] });
      const companyList = Array.isArray(companyFile.value) ? companyFile.value : companyFile.value.companies;
      const company = (companyList || []).find(item => item.username === session.username);
      if (!company) return json({ success: false, error: "الحساب غير موجود." }, 404);
      if (Number(company.points || 0) <= 0) return json({ success: false, error: "رصيد النقاط صفر. البحث غير متاح حتى تتم إضافة النقاط." }, 402);

      const city = slug(body.city);
      if (!["oujda", "rabat"].includes(city)) return json({ success: false, error: "اختر وجدة أو الرباط." }, 400);
      const keyword = String(body.keyword || "").trim().toLowerCase().slice(0, 60);
      const skill = String(body.skill || "").trim().toLowerCase().slice(0, 50);
      const file = await readJsonFile(env, `data/${city}/users.json`, []);
      const users = Array.isArray(file.value) ? file.value : [];

      const filtered = users.filter(user => {
        const haystack = `${user.name || ""} ${(user.skills || []).join(" ")} ${user.notes || ""}`.toLowerCase();
        const keywordOk = !keyword || haystack.includes(keyword);
        const skillOk = !skill || (user.skills || []).some(s => String(s).toLowerCase().includes(skill));
        return keywordOk && skillOk && user.status !== "deleted";
      }).map(user => ({
        id: user.id,
        name: user.name,
        age: user.age,
        city: user.city,
        latitude: user.latitude,
        longitude: user.longitude,
        skills: user.skills || [],
        jobType: user.jobType || "both",
        notes: user.notes || "",
        phoneMasked: maskPhone(user.phone),
        createdAt: user.createdAt
      }));

      await updateJsonFile(env, `${session.username}/logs.json`, [], current => {
        if (!Array.isArray(current)) throw new Error("Company logs must be a JSON array.");
        return [...current, {
          id: crypto.randomUUID(),
          type: "search",
          city,
          keyword,
          skill,
          resultCount: filtered.length,
          createdAt: new Date().toISOString()
        }];
      });

      return json({ success: true, count: filtered.length, users: filtered });
    }

    return json({ success: false, error: "Action غير معروفة." }, 400);
  } catch (error) {
    const message = String(error.message || "Server error");
    const status = /already|مسجل من قبل/.test(message) ? 409 : 500;
    return json({
      success: false,
      error: status === 500 ? "وقع خطأ في الخادم أو GitHub. راجع إعدادات Secrets وملفات JSON." : message
    }, status);
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname.startsWith("/api/")) {
      return handleApi(request, env);
    }
    if (request.method === "GET" || request.method === "HEAD") {
      return env.ASSETS.fetch(request);
    }
    return json({ success: false, error: "Not found" }, 404);
  }
};
