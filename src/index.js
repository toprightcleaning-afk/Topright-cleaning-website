const COOKIE_NAME = "trc_admin_session";
const SESSION_SECONDS = 8 * 60 * 60;

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...headers } });
}
function getCookie(request, name) {
  const raw = request.headers.get("Cookie") || "";
  for (const part of raw.split(";")) {
    const i = part.indexOf("=");
    if (i > -1 && part.slice(0, i).trim() === name) return decodeURIComponent(part.slice(i + 1).trim());
  }
  return "";
}
function b64url(bytes) {
  let s = "";
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
function fromB64url(s) {
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  return Uint8Array.from(atob(s), c => c.charCodeAt(0));
}
async function hmac(secret, message) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return b64url(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(message)));
}
async function makeSession(env, username) {
  const payload = b64url(new TextEncoder().encode(JSON.stringify({ u: username, exp: Math.floor(Date.now()/1000) + SESSION_SECONDS })));
  return payload + "." + await hmac(env.SESSION_SECRET, payload);
}
async function validSession(request, env) {
  const token = getCookie(request, COOKIE_NAME);
  const [payload, signature, extra] = token.split(".");
  if (!payload || !signature || extra) return false;
  const expected = await hmac(env.SESSION_SECRET, payload);
  if (signature.length !== expected.length) return false;
  let diff = 0; for (let i=0;i<signature.length;i++) diff |= signature.charCodeAt(i) ^ expected.charCodeAt(i);
  if (diff !== 0) return false;
  try { const data = JSON.parse(new TextDecoder().decode(fromB64url(payload))); return data.u === env.ADMIN_USERNAME && data.exp > Math.floor(Date.now()/1000); }
  catch { return false; }
}

const EMPLOYEE_COOKIE = "trc_employee_session";
async function passwordHash(password, salt) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({name:"PBKDF2",salt:Uint8Array.from(atob(salt),c=>c.charCodeAt(0)),iterations:120000,hash:"SHA-256"},key,256);
  return b64url(bits);
}
function randomSalt(){const a=crypto.getRandomValues(new Uint8Array(16));let s="";for(const b of a)s+=String.fromCharCode(b);return btoa(s);}
async function employeeSession(env,id){const payload=b64url(new TextEncoder().encode(JSON.stringify({id,exp:Math.floor(Date.now()/1000)+SESSION_SECONDS})));return payload+"."+await hmac(env.SESSION_SECRET,payload);}
async function employeeIdFromSession(request,env){const token=getCookie(request,EMPLOYEE_COOKIE);const [p,s,x]=token.split(".");if(!p||!s||x)return null;const expected=await hmac(env.SESSION_SECRET,p);if(s.length!==expected.length)return null;let diff=0;for(let i=0;i<s.length;i++)diff|=s.charCodeAt(i)^expected.charCodeAt(i);if(diff)return null;try{const d=JSON.parse(new TextDecoder().decode(fromB64url(p)));if(!d.id||d.exp<=Math.floor(Date.now()/1000))return null;const e=await env.DB.prepare("SELECT id FROM employees WHERE id=? AND active=1").bind(d.id).first();return e?d.id:null;}catch{return null;}}
async function employeePage(env){return env.ASSETS.fetch(new Request(new URL("/employee.html","https://assets.local")));}
\nasync function readJson(request) {
  const type = request.headers.get("content-type") || "";
  if (!type.includes("application/json")) throw new Error("Send the form as JSON.");
  return await request.json();
}
function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>\"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
}
function adminPage() {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Top Right Cleaning | Admin</title><style>
  *{box-sizing:border-box}body{margin:0;background:#071426;color:#f8fafc;font:16px system-ui,Arial,sans-serif}.wrap{max-width:1100px;margin:0 auto;padding:28px 18px}header{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;border-bottom:1px solid #ffffff22;padding-bottom:20px}h1{font-size:24px;margin:0}p{color:#b9c5d6}.btn{background:#f8bd22;color:#111827;border:0;border-radius:7px;padding:11px 16px;font-weight:800;cursor:pointer}.tablewrap{overflow:auto;margin-top:24px;background:#0b2140;border:1px solid #ffffff20;border-radius:12px}table{width:100%;border-collapse:collapse;min-width:760px}th,td{text-align:left;padding:13px;border-bottom:1px solid #ffffff18;vertical-align:top}th{color:#ffe17a}td{color:#e4ebf5}.muted{color:#b9c5d6}.error{color:#ffb4b4}</style></head><body><div class="wrap"><header><div><h1>TOP RIGHT CLEANING — Admin</h1><p>Customer quote requests</p></div><button class="btn" id="logout">Log out</button></header><p id="message" class="muted">Loading requests…</p><div class="tablewrap"><table><thead><tr><th>Date</th><th>Name / Company</th><th>Email / Phone</th><th>Property</th><th>Frequency</th><th>Details</th></tr></thead><tbody id="rows"></tbody></table></div><h2 style="margin-top:34px">Employee time entries</h2><p id="clockMessage" class="muted">Loading time entries…</p><div class="tablewrap"><table><thead><tr><th>Employee</th><th>Action</th><th>Date and time</th></tr></thead><tbody id="clockRows"></tbody></table></div>
<h2 style="margin-top:34px">Employee accounts</h2><p class="muted">Create individual employee logins and set each hourly pay rate.</p><form id="employeeForm" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px;margin:16px 0"><input name="full_name" required placeholder="Employee full name" style="padding:12px;border-radius:7px"><input name="username" required placeholder="Login username" style="padding:12px;border-radius:7px"><input name="password" type="password" minlength="8" required placeholder="Temporary password" style="padding:12px;border-radius:7px"><input name="pay_rate" type="number" min="0" step="0.01" required placeholder="Hourly pay rate ($)" style="padding:12px;border-radius:7px"><button class="btn" type="submit">Create employee login</button></form><p id="employeeMessage" class="muted"></p><div class="tablewrap"><table><thead><tr><th>Employee</th><th>Username</th><th>Hourly rate</th><th>Status</th></tr></thead><tbody id="employeeRows"></tbody></table></div><p><a href="/employee" style="color:#ffe17a">Open employee login page →</a></p></div><script>
  const esc=s=>String(s??'').replace(/[&<>\"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','\"':'&quot;',"'":'&#39;'}[c]));
  async function load(){try{const r=await fetch('/api/requests');if(r.status===401){location.href='/';return}const d=await r.json();document.getElementById('message').textContent=d.requests.length+' request(s)';document.getElementById('rows').innerHTML=d.requests.map(x=>'<tr><td>'+esc(new Date(x.created_at+'Z').toLocaleString())+'</td><td>'+esc(x.name)+'<br><span class="muted">'+esc(x.company)+'</span></td><td>'+esc(x.email)+'<br>'+esc(x.phone)+'</td><td>'+esc(x.property_type)+'</td><td>'+esc(x.frequency)+'</td><td>'+esc(x.details)+'</td></tr>').join('')||'<tr><td colspan="6">No quote requests yet.</td></tr>';}catch(e){document.getElementById('message').textContent='Could not load requests.';document.getElementById('message').className='error'}}
  async function loadClock(){try{const r=await fetch('/api/time-entries');if(r.status===401){location.href='/';return}const d=await r.json();document.getElementById('clockMessage').textContent=d.entries.length+' time entries';document.getElementById('clockRows').innerHTML=d.entries.map(x=>'<tr><td>'+esc(x.employee)+'</td><td>'+esc(x.action)+'</td><td>'+esc(new Date(x.created_at+'Z').toLocaleString())+'</td></tr>').join('')||'<tr><td colspan=3>No time entries yet.</td></tr>';}catch(e){document.getElementById('clockMessage').textContent='Could not load time entries.'}}
  
  async function loadEmployees(){try{const r=await fetch('/api/employees');if(!r.ok)throw new Error();const d=await r.json();document.getElementById('employeeRows').innerHTML=d.employees.map(x=>'<tr><td>'+esc(x.full_name)+'</td><td>'+esc(x.username)+'</td><td>{await fetch('/api/logout',{method:'POST'});location.href='/'};load();loadClock();loadEmployees();
  </script></body></html>`;
}
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    try {

      if (url.pathname === "/employee" || url.pathname === "/employee/") return employeePage(env);
      if (url.pathname === "/api/employee/login" && request.method === "POST") {
        const body=await readJson(request), username=String(body.username||"").trim().toLowerCase(), password=String(body.password||"");
        const e=await env.DB.prepare("SELECT id, password_salt, password_hash FROM employees WHERE username=? AND active=1").bind(username).first();
        if(!e || await passwordHash(password,e.password_salt)!==e.password_hash)return json({error:"Incorrect employee username or password."},401);
        const token=await employeeSession(env,e.id);
        return json({ok:true},200,{"set-cookie":EMPLOYEE_COOKIE+"="+encodeURIComponent(token)+"; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age="+SESSION_SECONDS});
      }
      if (url.pathname === "/api/employee/logout" && request.method === "POST") return json({ok:true},200,{"set-cookie":EMPLOYEE_COOKIE+"=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0"});
      if (url.pathname === "/api/employee/me" && request.method === "GET") {
        const id=await employeeIdFromSession(request,env);if(!id)return json({error:"Sign in required."},401);
        const e=await env.DB.prepare("SELECT full_name, username, pay_rate FROM employees WHERE id=?").bind(id).first();return json({employee:e});
      }
      if (url.pathname === "/api/employee/hours" && request.method === "GET") {
        const id=await employeeIdFromSession(request,env);if(!id)return json({error:"Sign in required."},401);
        const q=await env.DB.prepare("SELECT action, created_at FROM employee_time_entries WHERE employee_id=? ORDER BY id ASC").bind(id).all();
        let open=null,total=0;const entries=q.results||[];
        for(const x of entries){const t=new Date(x.created_at.replace(" ","T")+"Z").getTime();if(x.action==="Clock In")open=t;else if(open!==null){total+=Math.max(0,t-open);open=null;}}
        const current=open!==null?Math.max(0,Date.now()-open):0;
        return json({entries:entries.slice().reverse().slice(0,100),total_seconds:Math.floor((total+current)/1000),current_shift_seconds:Math.floor(current/1000),clocked_in:open!==null});
      }
      if (url.pathname === "/api/employee/clock" && request.method === "POST") {
        const id=await employeeIdFromSession(request,env);if(!id)return json({error:"Please sign in again."},401);
        const body=await readJson(request),action=String(body.action||"");
        if(!["Clock In","Clock Out"].includes(action))return json({error:"Choose Clock In or Clock Out."},400);
        const e=await env.DB.prepare("SELECT full_name FROM employees WHERE id=?").bind(id).first();
        const last=await env.DB.prepare("SELECT action FROM employee_time_entries WHERE employee_id=? ORDER BY id DESC LIMIT 1").bind(id).first();
        if((action==="Clock In"&&last?.action==="Clock In")||(action==="Clock Out"&&(!last||last.action==="Clock Out")))return json({error:action==="Clock In"?"You are already clocked in.":"You are not clocked in."},409);
        await env.DB.prepare("INSERT INTO employee_time_entries (employee,employee_id,action,created_at) VALUES (?,?,?,datetime('now'))").bind(e.full_name,id,action).run();
        return json({ok:true,message:action==="Clock In"?"You are clocked in.":"You are clocked out."},201);
      }
      if (url.pathname === "/api/employees" && request.method === "GET") {
        if(!await validSession(request,env))return json({error:"Sign in required."},401);
        const q=await env.DB.prepare("SELECT id,full_name,username,pay_rate,active FROM employees ORDER BY full_name").all();return json({employees:q.results||[]});
      }
      if (url.pathname === "/api/employees" && request.method === "POST") {
        if(!await validSession(request,env))return json({error:"Sign in required."},401);
        const b=await readJson(request),name=String(b.full_name||"").trim(),username=String(b.username||"").trim().toLowerCase(),password=String(b.password||""),rate=Number(b.pay_rate);
        if(!name||name.length>100||!/^[a-z0-9._-]{3,40}$/.test(username)||password.length<8||password.length>200||!Number.isFinite(rate)||rate<0||rate>500)return json({error:"Enter a name, username (3–40 letters/numbers), password (at least 8 characters), and valid hourly rate."},400);
        const salt=randomSalt(),hash=await passwordHash(password,salt);
        try{await env.DB.prepare("INSERT INTO employees (full_name,username,password_salt,password_hash,pay_rate,active,created_at) VALUES (?,?,?,?,?,1,datetime('now'))").bind(name,username,salt,hash,rate).run();}
        catch{return json({error:"That username is already in use."},409);}
        return json({ok:true},201);
      }
\n      if (url.pathname === "/api/login" && request.method === "POST") {
        const body = await readJson(request);
        const username = String(body.username || "").trim().toLowerCase();
        const password = String(body.password || "");
        if (username !== String(env.ADMIN_USERNAME || "").toLowerCase() || password !== String(env.ADMIN_PASSWORD || "")) return json({ error: "Incorrect username or password." }, 401);
        const token = await makeSession(env, env.ADMIN_USERNAME);
        return json({ ok: true }, 200, { "set-cookie": `${COOKIE_NAME}=${encodeURIComponent(token)}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${SESSION_SECONDS}` });
      }
      if (url.pathname === "/api/logout" && request.method === "POST") return json({ ok: true }, 200, { "set-cookie": `${COOKIE_NAME}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0` });
      if (url.pathname === "/api/quotes" && request.method === "POST") {
        const body = await readJson(request);
        const name = String(body.name || "").trim(); const email = String(body.email || "").trim(); const property = String(body.type || "").trim();
        if (!name || !email || !property || name.length > 120 || email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return json({ error: "Please provide a valid name, email, and property type." }, 400);
        await env.DB.prepare("INSERT INTO quote_requests (name, company, email, phone, property_type, frequency, details, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, datetime('now'))")
          .bind(name, String(body.company||"").slice(0,160), email, String(body.phone||"").slice(0,60), property.slice(0,100), String(body.frequency||"").slice(0,80), String(body.details||"").slice(0,4000)).run();
        return json({ ok: true }, 201);
      }
      if (url.pathname === "/api/time-entries" && request.method === "GET") {
        if (!await validSession(request, env)) return json({ error: "Sign in required." }, 401);
        const result = await env.DB.prepare("SELECT employee, action, created_at FROM employee_time_entries ORDER BY id DESC LIMIT 500").all();
        return json({ entries: result.results || [] });
      }
      if (url.pathname === "/api/requests" && request.method === "GET") {
        if (!await validSession(request, env)) return json({ error: "Sign in required." }, 401);
        const result = await env.DB.prepare("SELECT id, name, company, email, phone, property_type, frequency, details, created_at FROM quote_requests ORDER BY id DESC LIMIT 500").all();
        return json({ requests: result.results || [] });
      }
      if (url.pathname === "/admin") {
        if (!await validSession(request, env)) return Response.redirect(new URL("/", request.url).toString(), 302);
        return new Response(adminPage(), { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } });
      }
      if (url.pathname.startsWith("/api/")) return json({ error: "Not found." }, 404);
      return env.ASSETS.fetch(request);
    } catch (err) {
      return json({ error: "The request could not be completed." }, 500);
    }
  }
};
+Number(x.pay_rate).toFixed(2)+'</td><td>'+(x.active?'Active':'Disabled')+'</td></tr>').join('')||'<tr><td colspan="4">No employee accounts yet.</td></tr>';}catch(e){document.getElementById('employeeMessage').textContent='Could not load employee accounts.'}}
  document.getElementById('employeeForm').onsubmit=async e=>{e.preventDefault();const f=e.currentTarget;const b=Object.fromEntries(new FormData(f));b.pay_rate=Number(b.pay_rate);const m=document.getElementById('employeeMessage');try{const r=await fetch('/api/employees',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b)});const d=await r.json();if(!r.ok)throw new Error(d.error||'Could not create account.');m.textContent='Employee login created. Give the employee their username and temporary password securely.';f.reset();loadEmployees();}catch(err){m.textContent=err.message;}}
  document.getElementById('logout').onclick=async()=>{await fetch('/api/logout',{method:'POST'});location.href='/'};load();loadClock();
  </script></body></html>`;
}
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    try {
      if (url.pathname === "/api/login" && request.method === "POST") {
        const body = await readJson(request);
        const username = String(body.username || "").trim().toLowerCase();
        const password = String(body.password || "");
        if (username !== String(env.ADMIN_USERNAME || "").toLowerCase() || password !== String(env.ADMIN_PASSWORD || "")) return json({ error: "Incorrect username or password." }, 401);
        const token = await makeSession(env, env.ADMIN_USERNAME);
        return json({ ok: true }, 200, { "set-cookie": `${COOKIE_NAME}=${encodeURIComponent(token)}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${SESSION_SECONDS}` });
      }
      if (url.pathname === "/api/logout" && request.method === "POST") return json({ ok: true }, 200, { "set-cookie": `${COOKIE_NAME}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0` });
      if (url.pathname === "/api/quotes" && request.method === "POST") {
        const body = await readJson(request);
        const name = String(body.name || "").trim(); const email = String(body.email || "").trim(); const property = String(body.type || "").trim();
        if (!name || !email || !property || name.length > 120 || email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return json({ error: "Please provide a valid name, email, and property type." }, 400);
        await env.DB.prepare("INSERT INTO quote_requests (name, company, email, phone, property_type, frequency, details, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, datetime('now'))")
          .bind(name, String(body.company||"").slice(0,160), email, String(body.phone||"").slice(0,60), property.slice(0,100), String(body.frequency||"").slice(0,80), String(body.details||"").slice(0,4000)).run();
        return json({ ok: true }, 201);
      }
      if (url.pathname === "/clock" || url.pathname === "/clock/" || url.pathname === "/clock.html") {
        return new Response(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="theme-color" content="#071426"><title>Employee Time Clock | Top Right Cleaning</title><style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:linear-gradient(135deg,#061326,#0b2140);color:#f8fafc;font:16px system-ui,Arial,sans-serif;padding:20px}.panel{width:min(440px,100%);background:#0b1d36;border:1px solid #d9ad2e;border-radius:14px;padding:28px;box-shadow:0 20px 60px #0008}h1{font-size:25px;margin:0 0 8px}.sub{color:#b9c5d6;margin:0 0 24px}.field{display:grid;gap:7px;margin:15px 0}.field label{font-weight:700;color:#ffe17a}.field input{width:100%;padding:13px;border:1px solid #cbd5e1;border-radius:7px;font:inherit}.actions{display:flex;gap:10px;margin-top:20px}.btn{flex:1;padding:13px 10px;border:0;border-radius:7px;background:#f8bd22;color:#111827;font-weight:900;font-size:1rem;cursor:pointer}.btn.out{background:transparent;color:#fff;border:1px solid #f8bd22}.status{min-height:24px;margin-top:16px;color:#ffe17a}.back{display:inline-block;margin-top:14px;color:#ffe17a}
</style></head><body><main class="panel"><h1>TOP RIGHT CLEANING</h1><p class="sub">Employee Time Clock</p><form id="clockForm"><div class="field"><label for="employee">Employee name</label><input id="employee" name="employee" maxlength="100" required autocomplete="name" placeholder="Enter your full name"></div><div class="field"><label for="pin">Employee PIN</label><input id="pin" name="pin" type="password" inputmode="numeric" required autocomplete="off" placeholder="Enter your PIN"></div><div class="actions"><button class="btn" type="submit" data-action="Clock In">Clock In</button><button class="btn out" type="submit" data-action="Clock Out">Clock Out</button></div><p class="status" id="status" role="status"></p></form><a class="back" href="/">← Back to website</a></main><script>
const form=document.getElementById('clockForm'),status=document.getElementById('status');form.addEventListener('submit',async e=>{e.preventDefault();const action=e.submitter.dataset.action;status.textContent='Submitting…';try{const r=await fetch('/api/clock',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({employee:form.employee.value,pin:form.pin.value,action})});const d=await r.json();if(!r.ok)throw new Error(d.error||'Could not record time.');status.textContent=d.message;form.pin.value='';}catch(err){status.textContent=err.message;}});</script></body></html>`, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } });
      }
      if (url.pathname === "/api/clock" && request.method === "POST") {
        const body = await readJson(request);
        const employee = String(body.employee || "").trim();
        const pin = String(body.pin || "");
        const action = String(body.action || "");
        if (!env.EMPLOYEE_CLOCK_PIN || pin !== env.EMPLOYEE_CLOCK_PIN) return json({ error: "Incorrect employee clock PIN." }, 401);
        if (!employee || employee.length > 100 || !["Clock In", "Clock Out"].includes(action)) return json({ error: "Enter your name and choose Clock In or Clock Out." }, 400);
        const last = await env.DB.prepare("SELECT action FROM employee_time_entries WHERE employee = ? ORDER BY id DESC LIMIT 1").bind(employee).first();
        if ((action === "Clock In" && last?.action === "Clock In") || (action === "Clock Out" && (!last || last.action === "Clock Out"))) return json({ error: action === "Clock In" ? "You are already clocked in." : "You are not clocked in." }, 409);
        await env.DB.prepare("INSERT INTO employee_time_entries (employee, action, created_at) VALUES (?, ?, datetime('now'))").bind(employee, action).run();
        return json({ ok: true, message: action === "Clock In" ? "You are clocked in." : "You are clocked out." }, 201);
      }
      if (url.pathname === "/api/time-entries" && request.method === "GET") {
        if (!await validSession(request, env)) return json({ error: "Sign in required." }, 401);
        const result = await env.DB.prepare("SELECT employee, action, created_at FROM employee_time_entries ORDER BY id DESC LIMIT 500").all();
        return json({ entries: result.results || [] });
      }
      if (url.pathname === "/api/requests" && request.method === "GET") {
        if (!await validSession(request, env)) return json({ error: "Sign in required." }, 401);
        const result = await env.DB.prepare("SELECT id, name, company, email, phone, property_type, frequency, details, created_at FROM quote_requests ORDER BY id DESC LIMIT 500").all();
        return json({ requests: result.results || [] });
      }
      if (url.pathname === "/admin") {
        if (!await validSession(request, env)) return Response.redirect(new URL("/", request.url).toString(), 302);
        return new Response(adminPage(), { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } });
      }
      if (url.pathname.startsWith("/api/")) return json({ error: "Not found." }, 404);
      return env.ASSETS.fetch(request);
    } catch (err) {
      return json({ error: "The request could not be completed." }, 500);
    }
  }
};
