const COOKIE_NAME = "trc_admin_session";
const EMPLOYEE_COOKIE = "trc_employee_session";
const SESSION_SECONDS = 8 * 60 * 60;

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...headers } });
}
async function readJson(request) {
  if (!(request.headers.get("content-type") || "").includes("application/json")) throw new Error("Send the form as JSON.");
  return request.json();
}
function getCookie(request, name) {
  for (const part of (request.headers.get("Cookie") || "").split(";")) {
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
async function makeSession(env, id) {
  const payload = b64url(new TextEncoder().encode(JSON.stringify({ id, exp: Math.floor(Date.now() / 1000) + SESSION_SECONDS })));
  return payload + "." + await hmac(env.SESSION_SECRET, payload);
}
async function sessionId(request, env, cookieName) {
  const token = getCookie(request, cookieName);
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const [payload, signature] = parts;
  const expected = await hmac(env.SESSION_SECRET, payload);
  if (signature.length !== expected.length) return null;
  let diff = 0;
  for (let i = 0; i < signature.length; i++) diff |= signature.charCodeAt(i) ^ expected.charCodeAt(i);
  if (diff) return null;
  try {
    const data = JSON.parse(new TextDecoder().decode(fromB64url(payload)));
    if (!data.id || data.exp <= Math.floor(Date.now() / 1000)) return null;
    return data.id;
  } catch { return null; }
}
function roleForTitle(title) {
  const t = String(title || "").toLowerCase();
  if (t.includes("chief executive officer") || t.includes("rank 2")) return "ceo";
  if (t.includes("chief operating officer")) return "coo";
  if (t.includes("finance")) return "finance";
  if (t.includes("operations manager")) return "operations";
  if (t.includes("site supervisor") || t.includes("area / site")) return "supervisor";
  if (t.includes("rank 6") || t.includes("lead cleaning")) return "lead";
  if (t.includes("rank 7") || t.includes("senior cleaning")) return "senior";
  return "technician";
}
async function validAdmin(request, env) {
  const id = await sessionId(request, env, COOKIE_NAME);
  if (!id) return null;
  if (id === String(env.ADMIN_USERNAME || "")) return { kind: "owner", role: "owner", name: "Founders & Owners" };
  if (!id.startsWith("employee:")) return null;
  const employeeId = Number(id.slice(9));
  if (!Number.isSafeInteger(employeeId) || employeeId < 1) return null;
  const employee = await env.DB.prepare("SELECT id, full_name, job_title FROM employees WHERE id = ? AND active = 1").bind(employeeId).first();
  if (!employee) return null;
  const role = roleForTitle(employee.job_title);
  if (!["ceo", "coo", "finance", "operations", "supervisor"].includes(role)) return null;
  return { kind: "employee", id: employee.id, name: employee.full_name, title: employee.job_title, role };
}
function canAdmin(admin, roles) { return !!admin && roles.includes(admin.role); }
async function validEmployee(request, env) {
  const id = await sessionId(request, env, EMPLOYEE_COOKIE);
  if (!id) return null;
  const employee = await env.DB.prepare("SELECT id FROM employees WHERE id = ? AND active = 1").bind(id).first();
  return employee ? id : null;
}
function randomSalt() {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  let raw = "";
  for (const b of bytes) raw += String.fromCharCode(b);
  return btoa(raw);
}
async function passwordHash(password, salt) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const saltBytes = Uint8Array.from(atob(salt), c => c.charCodeAt(0));
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt: saltBytes, iterations: 100000, hash: "SHA-256" }, key, 256);
  return b64url(bits);
}
function handbookPage() {
  return String.raw`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Employee Handbook | The Top Right Cleaning</title><style>
  *{box-sizing:border-box}body{margin:0;background:#eef2f7;color:#172235;font:16px/1.65 Arial, sans-serif}.wrap{max-width:900px;margin:28px auto;padding:0 16px}.paper{background:#fff;padding:42px 54px;border-radius:12px;box-shadow:0 8px 35px #12213a18}.top{display:flex;justify-content:space-between;gap:12px;align-items:center;flex-wrap:wrap;margin-bottom:20px}.top a{color:#12345a}.brand{font-weight:800;letter-spacing:.08em;color:#12345a}.eyebrow{color:#9b7411;font-weight:800;letter-spacing:.12em;text-transform:uppercase;font-size:.78rem}h1{font-size:2.2rem;line-height:1.15;color:#102747;margin:.35rem 0}h2{font-size:1.35rem;color:#102747;border-bottom:2px solid #e8bd45;padding-bottom:6px;margin:30px 0 10px}h3{font-size:1.05rem;color:#17385e;margin:18px 0 4px}p{margin:8px 0}ul{padding-left:23px;margin:8px 0}li{margin:5px 0}.sub{color:#64748b}.rank{padding:10px 14px;border-left:4px solid #d8aa2e;background:#f7f9fc;margin:12px 0}.ack{border:1px solid #cbd5e1;padding:18px;margin-top:20px}.line{border-bottom:1px solid #64748b;display:inline-block;min-width:220px;height:24px}.notice{font-size:.86rem;color:#59677b;border-top:1px solid #d9e0e8;padding-top:14px;margin-top:28px}.actions{display:flex;gap:8px;flex-wrap:wrap}.btn{background:#12345a;color:white;border:0;border-radius:7px;padding:10px 15px;text-decoration:none;font-weight:700;cursor:pointer}.btn.gold{background:#e8b52f;color:#172235}@media(max-width:600px){.paper{padding:24px 20px}h1{font-size:1.8rem}}@media print{body{background:white}.wrap{margin:0;max-width:none;padding:0}.paper{box-shadow:none;padding:0}.top,.actions{display:none}h2{break-after:avoid}.rank{break-inside:avoid}}
  </style></head><body><main class="wrap"><div class="top"><div class="brand">THE TOP RIGHT CLEANING</div><div class="actions"><a class="btn" href="/admin">Admin</a><a class="btn" href="/employee">Employee Portal</a><button class="btn gold" onclick="window.print()">Print handbook</button></div></div><article class="paper">
  <div class="eyebrow">North Carolina · Version 1.1</div><h1>EMPLOYEE HANDBOOK</h1><p class="sub">Leadership structure • Policies • Workplace expectations</p><h3>FOUNDERS &amp; OWNERS</h3><p><strong>Peter Glenn &amp; Akira Glenn</strong><br><em>Cleaning Done Right. Every Time.</em></p>
  <h2>WELCOME TO THE TOP RIGHT CLEANING</h2><p>We are proud to build a company centered on professionalism, teamwork, responsibility, honesty, and quality service. Every employee represents our company. We expect everyone to take pride in their work, respect customers, support coworkers, and maintain high standards of cleanliness.</p>
  <h2>OUR MISSION</h2><p>Our mission is to provide dependable, high-quality commercial cleaning services while creating cleaner, healthier, and more welcoming environments for every customer we serve. We are committed to professionalism, honesty, hard work, and attention to detail.</p>
  <h2>1. COMPANY LEADERSHIP &amp; RANKS</h2><p>The following ranks establish the proposed company chain of command. Titles may be combined or left unfilled while the business is growing. These are internal business titles and do not automatically create legal corporate offices or ownership rights.</p>
  <div class="rank"><strong>RANK 1 — FOUNDERS &amp; OWNERS: Peter Glenn &amp; Akira Glenn</strong><br>Own and lead the business; establish company policies and goals; approve major financial decisions and management appointments; oversee growth and protect the company's reputation; make final owner-level decisions.</div>
  <div class="rank"><strong>RANK 2 — CHIEF EXECUTIVE OFFICER (CEO)</strong><br>Direct overall company strategy; oversee department leadership; establish business goals; approve major initiatives; monitor company performance; report to the founders and owners.</div>
  <div class="rank"><strong>RANK 3 — CHIEF OPERATING OFFICER (COO)</strong><br>Oversee daily operations; manage operations managers; monitor cleaning performance; ensure customer contracts are fulfilled; develop operating procedures; address operational problems.</div>
  <div class="rank"><strong>RANK 3 — FINANCE &amp; ADMINISTRATION MANAGER</strong><br>Maintain financial and employee records; prepare invoices; monitor customer payments; assist with payroll administration; track expenses and budgets; prepare financial reports.</div>
  <div class="rank"><strong>RANK 4 — OPERATIONS MANAGER</strong><br>Manage cleaning schedules; assign employees to locations; monitor supplies; communicate with customers; coordinate supervisors; review job performance; report to the COO.</div>
  <div class="rank"><strong>RANK 5 — AREA / SITE SUPERVISOR</strong><br>Supervise assigned locations; inspect completed work; train employees; report supply shortages; handle routine job-site concerns; report incidents to management.</div>
  <div class="rank"><strong>RANK 6 — LEAD CLEANING TECHNICIAN</strong><br>Lead assigned crews; demonstrate cleaning procedures; help train new employees; check assignments; report problems to supervisors; maintain professional conduct.</div>
  <div class="rank"><strong>RANK 7 — SENIOR CLEANING TECHNICIAN</strong><br>Perform advanced cleaning assignments; assist with training; maintain quality standards; support team members; demonstrate dependability and leadership.</div>
  <div class="rank"><strong>RANK 8 — CLEANING TECHNICIAN</strong><br>Complete assigned duties; follow checklists; use equipment safely; follow chemical safety instructions; protect customer privacy; report damage and safety concerns.</div>
  <h2>EMPLOYEE POLICIES</h2><p class="sub">The Top Right Cleaning — Company expectations and operating standards</p>
  <h2>2. CHAIN OF COMMAND</h2><ul><li>Cleaning Technician reports to the Lead Technician or Site Supervisor.</li><li>Senior Cleaning Technician reports to the Site Supervisor.</li><li>Lead Cleaning Technician reports to the Site Supervisor.</li><li>Site Supervisor reports to the Operations Manager.</li><li>Operations Manager reports to the COO.</li><li>COO and Finance &amp; Administration Manager report to the CEO or designated owner.</li><li>CEO reports to the Founders &amp; Owners.</li><li>Employees may contact an owner directly about serious safety concerns, harassment complaints, suspected misconduct, or matters that cannot appropriately be handled through the normal reporting line.</li></ul>
  <h2>3. EMPLOYEE EXPECTATIONS</h2><ul><li>Arrive on time and follow assigned schedules.</li><li>Wear appropriate work clothing and required protective equipment.</li><li>Treat customers, coworkers, and the public respectfully.</li><li>Follow lawful supervisor instructions and approved procedures.</li><li>Complete assigned cleaning tasks and checklists.</li><li>Protect customer property and confidential information.</li><li>Report problems, hazards, damage, and incidents promptly.</li></ul>
  <h2>4. ATTENDANCE &amp; PUNCTUALITY</h2><ul><li>Report to work according to the assigned schedule.</li><li>Notify a supervisor as soon as reasonably possible when late or absent.</li><li>Follow the company's call-out procedure.</li><li>Accurately record all hours worked; never falsify time records.</li><li>Repeated attendance problems may result in corrective action, consistent with applicable law.</li></ul>
  <h2>5. UNIFORMS &amp; PROFESSIONAL APPEARANCE</h2><ul><li>Maintain a clean and professional appearance.</li><li>Wear company-branded clothing when issued, appropriate work pants, and closed-toe slip-resistant footwear.</li><li>Use required protective equipment for assigned tasks.</li><li>Do not wear clothing or accessories that create a safety hazard.</li></ul>
  <h2>6. CLEANING &amp; SAFETY STANDARDS</h2><ul><li>Read product labels and follow manufacturer instructions before use.</li><li>Follow chemical safety instructions and consult the applicable safety data sheet.</li><li>Never mix cleaning chemicals. Never mix bleach with ammonia, acids, or incompatible products.</li><li>Wear required gloves and protective equipment.</li><li>Place warning signs around wet floors and keep work areas orderly.</li><li>Use equipment only as trained; do not use damaged equipment.</li><li>Store chemicals and supplies securely and report spills or hazardous conditions immediately.</li></ul>
  <h2>7. CUSTOMER SERVICE</h2><ul><li>Respect customer property, privacy, and business operations.</li><li>Do not use customer equipment without permission.</li><li>Do not remove customer property or access restricted areas without authorization.</li><li>Report customer complaints to management promptly.</li><li>Do not make unauthorized promises about pricing, services, or contract terms.</li></ul>
  <h2>8. EQUIPMENT &amp; COMPANY PROPERTY</h2><ul><li>Handle vacuums, mops, machines, chemicals, uniforms, keys, access cards, and vehicles responsibly.</li><li>Report lost, damaged, or malfunctioning equipment immediately.</li><li>Keep keys and access cards secure and never share access credentials without authorization.</li><li>Return company property when employment ends, subject to applicable law.</li></ul>
  <h2>9. WORKPLACE CONDUCT</h2><ul><li>Theft, dishonesty, harassment, discrimination, threats, violence, and deliberate property damage are prohibited.</li><li>Employees may not work while impaired in a way that creates a safety risk or violates company policy.</li><li>Falsifying time records or sharing confidential customer information without authorization is prohibited.</li><li>The company will review complaints and take appropriate action.</li></ul>
  <h2>10. PAY &amp; WORK HOURS</h2><ul><li>Individual pay rates, schedules, and pay frequency will be communicated to each employee.</li><li>Employees must accurately record all time worked.</li><li>Employees must never work off the clock.</li><li>Overtime and other compensation will be handled in accordance with applicable wage and hour laws.</li><li>Payroll questions should be directed to the designated manager.</li></ul>
  <h2>11. TRAINING &amp; PROMOTIONS</h2><ul><li>Promotion decisions may consider attendance, work quality, dependability, customer service, safety, teamwork, job knowledge, and leadership.</li><li>Promotions depend on available positions, qualifications, business needs, and management approval.</li><li>Employees may be asked to complete job-specific training before taking on additional responsibilities.</li></ul>
  <h2>12. DISCIPLINARY PROCEDURES</h2><ul><li>Depending on the circumstances, corrective action may include coaching, a written warning, a final warning, suspension when appropriate and lawful, or termination.</li><li>Serious misconduct may result in immediate termination, subject to applicable law.</li><li>This list does not guarantee a particular sequence of disciplinary steps.</li></ul>
  <h2>13. INCIDENT &amp; EMERGENCY REPORTING</h2><ul><li>Immediately report workplace injuries, chemical spills, customer property damage, equipment accidents, unsafe conditions, threats, violence, and missing keys or access cards.</li><li>Call 911 when necessary. Notify management as soon as it is safe to do so.</li><li>Cooperate with reasonable incident reporting and investigation procedures.</li></ul>
  <h2>14. EQUAL OPPORTUNITY &amp; RESPECT</h2><ul><li>The company is committed to fair employment practices and a workplace free from unlawful discrimination and harassment.</li><li>Employees should be treated with dignity and respect.</li><li>Employees may report concerns to management or directly to an owner.</li><li>Retaliation against anyone for making a good-faith complaint or participating in an investigation is prohibited.</li></ul>
  <h2>15. EMPLOYEE ACKNOWLEDGMENT</h2><p>I acknowledge that I have received and reviewed the Employee Handbook for THE TOP RIGHT CLEANING. I understand that I am responsible for following company policies and procedures. I understand that this handbook is a general guide and does not create a guaranteed employment term or contract. The company may revise policies when appropriate, subject to applicable law.</p>
  <div class="ack"><p>Employee Name: <span class="line"></span></p><p>Position / Rank: <span class="line"></span></p><p>Employee Signature: <span class="line"></span></p><p>Date: <span class="line"></span></p><p>Management Representative: <span class="line"></span></p><p>Management Signature: <span class="line"></span> &nbsp; Date: <span class="line"></span></p></div>
  <h2>OFFICIAL COMPANY STATEMENT</h2><p>THE TOP RIGHT CLEANING is committed to building a professional organization where leadership, teamwork, accountability, and quality service come first.</p><p><strong>Founders &amp; Owners: Peter Glenn &amp; Akira Glenn</strong><br>Cleaning Done Right. Every Time. | Serving North Carolina.</p>
  <p class="notice">This handbook is a general business template, not legal advice. Before distributing it, review it for your actual operations and have North Carolina employment counsel review policies for compliance. Add company-specific pay, leave, safety, complaint, and emergency procedures before adoption.</p>
  </article></main></body></html>`;
}
async function ensureOperationsTables(env) {
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS cleaning_jobs (id INTEGER PRIMARY KEY AUTOINCREMENT, customer_name TEXT NOT NULL, location TEXT, service_date TEXT NOT NULL, start_time TEXT, employee_id INTEGER, status TEXT NOT NULL DEFAULT 'Scheduled', notes TEXT, created_at TEXT NOT NULL DEFAULT (datetime('now')))").run();
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS business_expenses (id INTEGER PRIMARY KEY AUTOINCREMENT, category TEXT NOT NULL, amount REAL NOT NULL, vendor TEXT, expense_date TEXT NOT NULL, notes TEXT, created_at TEXT NOT NULL DEFAULT (datetime('now')))").run();
}
function adminPage(role = "owner") {
  return String.raw`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Top Right Cleaning | Admin</title><style>
*{box-sizing:border-box}body{margin:0;background:#071426;color:#f8fafc;font:16px system-ui,Arial,sans-serif}.wrap{max-width:1200px;margin:0 auto;padding:28px 18px}header{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;border-bottom:1px solid #ffffff22;padding-bottom:20px}h1{font-size:24px;margin:0}p{color:#b9c5d6}.btn{background:#f8bd22;color:#111827;border:0;border-radius:7px;padding:9px 12px;font-weight:800;cursor:pointer;margin:2px}.danger{background:#ef4444;color:white}.secondary{background:#dbeafe;color:#10213a}.tablewrap{overflow:auto;margin-top:14px;background:#0b2140;border:1px solid #ffffff20;border-radius:12px}table{width:100%;border-collapse:collapse;min-width:720px}th,td{text-align:left;padding:12px;border-bottom:1px solid #ffffff18;vertical-align:top}th{color:#ffe17a}td{color:#e4ebf5}.muted{color:#b9c5d6}.error{color:#ffb4b4}.section{margin-top:34px}.tabs{display:flex;gap:8px;flex-wrap:wrap;margin:22px 0}.tab{background:#17365d;color:#f8fafc;border:1px solid #ffffff30;border-radius:8px;padding:11px 16px;font-weight:800;cursor:pointer}.tab.active{background:#f8bd22;color:#111827;border-color:#f8bd22}.tab-panel[hidden]{display:none}input,select{padding:12px;border-radius:7px;border:1px solid #cbd5e1;min-width:0;background:#fff;color:#172235;font:inherit}
</style></head><body><div class="wrap"><header><div><h1>TOP RIGHT CLEANING — Admin</h1><p>Manage customer requests, employee accounts, and time records.</p></div><button class="btn" id="logout">Log out</button></header>
<nav class="tabs" aria-label="Admin sections"><button class="tab active" type="button" data-tab="overview">Owner Dashboard</button><a class="tab" href="/handbook" style="text-decoration:none">Employee Handbook</a><button class="tab active" type="button" data-tab="requests">Customer Requests</button><button class="tab" type="button" data-tab="time">Employee Time Clock</button><button class="tab" type="button" data-tab="employees">Employees</button><button class="tab" type="button" data-tab="timeoff">Vacation Approval</button><button class="tab" type="button" data-tab="payments">Payments &amp; Revenue</button></nav>
<section class="section tab-panel" id="panel-overview"><h2>Business at a glance</h2><p class="muted">Your current business activity. Figures update when this page loads.</p><div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:14px;margin:18px 0"><div class="tablewrap" style="padding:18px"><span class="muted">Customers / quote requests</span><h2 id="ovCustomers">—</h2></div><div class="tablewrap" style="padding:18px"><span class="muted">Active employees</span><h2 id="ovEmployees">—</h2></div><div class="tablewrap" style="padding:18px"><span class="muted">Revenue received</span><h2 id="ovRevenue">$—</h2></div><div class="tablewrap" style="padding:18px"><span class="muted">Outstanding payments</span><h2 id="ovOutstanding">$—</h2></div></div><p id="overviewMessage" class="muted">Loading business overview…</p></section><section class="section tab-panel" id="panel-requests"><h2>Customer quote requests</h2><p id="message" class="muted">Loading…</p><h3>Add customer / quote request</h3><form id="customerForm" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px;margin:16px 0"><input name="name" required maxlength="120" placeholder="Customer name"><input name="company" maxlength="160" placeholder="Company (optional)"><input name="email" type="email" required maxlength="254" placeholder="Email"><input name="phone" maxlength="60" placeholder="Phone"><input name="type" required maxlength="100" placeholder="Property type"><input name="frequency" maxlength="80" placeholder="Cleaning frequency"><input name="details" maxlength="4000" placeholder="Details (optional)"><button class="btn" type="submit">Add customer</button></form><p id="customerMessage" class="muted"></p><div class="tablewrap"><table><thead><tr><th>Date</th><th>Name / Company</th><th>Email / Phone</th><th>Property</th><th>Frequency</th><th>Details</th><th>Actions</th></tr></thead><tbody id="rows"></tbody></table></div></section>
<section class="section tab-panel" id="panel-time" hidden><h2>Employee clock in / clock out</h2><p id="clockMessage" class="muted">Loading…</p><div class="tablewrap"><table><thead><tr><th>Employee</th><th>Action</th><th>Date and time</th><th>Actions</th></tr></thead><tbody id="clockRows"></tbody></table></div></section>
<section class="section tab-panel" id="panel-employees" hidden><h2>Create employee login</h2><p class="muted">Create a separate username and password for each employee and set their hourly pay rate.</p><form id="employeeForm" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px;margin:16px 0"><input name="full_name" required maxlength="100" placeholder="Employee full name"><select name="job_title" required><option value="" disabled selected>Choose employee rank / job title</option><option value="Rank 1 — Founder / Owner">Rank 1 — Founder / Owner</option><option value="Rank 2 — Chief Executive Officer (CEO)">Rank 2 — Chief Executive Officer (CEO)</option><option value="Rank 3 — Chief Operating Officer (COO)">Rank 3 — Chief Operating Officer (COO)</option><option value="Rank 3 — Finance &amp; Administration Manager">Rank 3 — Finance &amp; Administration Manager</option><option value="Rank 4 — Operations Manager">Rank 4 — Operations Manager</option><option value="Rank 5 — Area / Site Supervisor">Rank 5 — Area / Site Supervisor</option><option value="Rank 6 — Lead Cleaning Technician">Rank 6 — Lead Cleaning Technician</option><option value="Rank 7 — Senior Cleaning Technician">Rank 7 — Senior Cleaning Technician</option><option value="Rank 8 — Cleaning Technician">Rank 8 — Cleaning Technician</option></select><input name="username" required placeholder="Login username (3+ characters)"><input name="password" type="password" minlength="8" required placeholder="Temporary password"><input name="pay_rate" type="number" min="0" max="500" step="0.01" required placeholder="Hourly pay rate ($)"><button class="btn" type="submit">Create employee login</button></form><p id="employeeMessage" class="muted"></p><div class="tablewrap"><table><thead><tr><th>Employee</th><th>Job title / rank</th><th>Username</th><th>Hourly rate</th><th>Status</th><th>Actions</th></tr></thead><tbody id="employeeRows"></tbody></table></div><p><a href="/employee" style="color:#ffe17a">Open employee portal →</a></p></section><section class="section tab-panel" id="panel-payments" hidden><h2>Payments &amp; Revenue</h2><p class="muted">Add the amount due and a payment link for each quote. Mark a payment paid only after the money is received.</p><div id="revenueCards" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin:16px 0"><div class="tablewrap" style="padding:16px"><span class="muted">Total revenue received</span><h2 id="revenueTotal">$0.00</h2></div><div class="tablewrap" style="padding:16px"><span class="muted">Paid invoices</span><h2 id="paidCount">0</h2></div><div class="tablewrap" style="padding:16px"><span class="muted">Outstanding quotes</span><h2 id="outstandingTotal">$0.00</h2></div></div><p id="paymentMessage" class="muted">Loading payment records…</p><div class="tablewrap"><table><thead><tr><th>Customer</th><th>Amount</th><th>Payment link</th><th>Status</th><th>Actions</th></tr></thead><tbody id="paymentRows"></tbody></table></div></section>
<section class="section tab-panel" id="panel-jobs" hidden><h2>Cleaning jobs &amp; assignments</h2><p class="muted">Schedule customer cleanings and assign team members.</p><form id="jobForm" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px;margin:16px 0"><input name="customer_name" required maxlength="160" placeholder="Customer / site name"><input name="location" maxlength="300" placeholder="Job address / location"><input name="service_date" type="date" required><input name="start_time" type="time"><select name="employee_id" id="jobEmployee"><option value="">Unassigned</option></select><input name="notes" maxlength="1000" placeholder="Job notes"><button class="btn" type="submit">Schedule cleaning</button></form><p id="jobMessage" class="muted"></p><div class="tablewrap"><table><thead><tr><th>Date / time</th><th>Customer / location</th><th>Assigned employee</th><th>Status</th><th>Notes</th><th>Actions</th></tr></thead><tbody id="jobRows"></tbody></table></div></section><section class="section tab-panel" id="panel-expenses" hidden><h2>Business expenses &amp; profit</h2><p class="muted">Profit is revenue received minus expenses recorded here. This is an estimate, not a tax statement.</p><form id="expenseForm" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px;margin:16px 0"><select name="category" required><option value="">Choose category</option><option>Supplies</option><option>Equipment</option><option>Fuel / Transportation</option><option>Payroll</option><option>Insurance</option><option>Marketing</option><option>Repairs</option><option>Other</option></select><input name="amount" type="number" min="0.01" max="10000000" step="0.01" required placeholder="Amount ($)"><input name="vendor" maxlength="160" placeholder="Vendor"><input name="expense_date" type="date" required><input name="notes" maxlength="1000" placeholder="Notes"><button class="btn" type="submit">Add expense</button></form><div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin:16px 0"><div class="tablewrap" style="padding:16px"><span class="muted">Expenses recorded</span><h2 id="expenseTotal">$0.00</h2></div><div class="tablewrap" style="padding:16px"><span class="muted">Estimated operating profit</span><h2 id="profitTotal">$0.00</h2></div></div><p id="expenseMessage" class="muted"></p><div class="tablewrap"><table><thead><tr><th>Date</th><th>Category</th><th>Vendor / notes</th><th>Amount</th><th>Actions</th></tr></thead><tbody id="expenseRows"></tbody></table></div></section><section class="section tab-panel" id="panel-timeoff" hidden><h2>Approve or deny employee time-off requests</h2><p class="muted">Review each employee request below. Select Accept Request or Deny Request to record your decision.</p><p id="timeOffMessage" class="muted">Loading…</p><div class="tablewrap"><table><thead><tr><th>Employee</th><th>Type</th><th>Dates</th><th>Reason</th><th>Submitted</th><th>Status / Actions</th></tr></thead><tbody id="timeOffRows"></tbody></table></div></section></div>
<script>
const ADMIN_ROLE = ${JSON.stringify(role)};
document.body.dataset.role = ADMIN_ROLE;
const roleTabs = {owner:['overview','requests','time','employees','timeoff','payments','jobs','expenses'],ceo:['overview','requests','time','employees','timeoff','payments','jobs','expenses'],coo:['requests','time','employees','timeoff','jobs'],finance:['requests','employees','payments','expenses'],operations:['requests','time','employees','timeoff','jobs'],supervisor:['time','timeoff','jobs']};
const allowedTabs = roleTabs[ADMIN_ROLE] || [];
document.querySelectorAll('[data-tab]').forEach(el=>{if(!allowedTabs.includes(el.dataset.tab))el.remove()});
document.querySelectorAll('.tab-panel').forEach(el=>{if(!allowedTabs.includes(el.id.replace('panel-','')))el.remove()});
const firstAllowedTab = allowedTabs[0];document.querySelectorAll('.tab-panel').forEach(el=>{el.hidden=el.id!=='panel-'+firstAllowedTab});const firstTabButton=document.querySelector('[data-tab="'+firstAllowedTab+'"]');if(firstTabButton)firstTabButton.classList.add('active');
if(ADMIN_ROLE!=='owner'){const rank=document.querySelector('#employeeForm select[name="job_title"]');if(rank){rank.disabled=true;rank.style.display='none';}}
if(ADMIN_ROLE==='finance'){document.getElementById('customerForm')?.remove();document.getElementById('employeeForm')?.remove();}
if(ADMIN_ROLE==='supervisor'){document.querySelectorAll('#clockRows button,#timeOffRows button').forEach(b=>b.remove());}
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
document.querySelectorAll('[data-tab]').forEach(button=>button.addEventListener('click',()=>{document.querySelectorAll('[data-tab]').forEach(b=>b.classList.toggle('active',b===button));document.querySelectorAll('.tab-panel').forEach(panel=>panel.hidden=panel.id!=='panel-'+button.dataset.tab)}));
async function loadJobs(){try{const [r,e]=await Promise.all([fetch('/api/jobs'),fetch('/api/employees')]);if(r.status===401){location.href='/';return}const d=await r.json(),ed=await e.json();const sel=document.getElementById('jobEmployee');if(sel)sel.innerHTML='<option value="">Unassigned</option>'+(ed.employees||[]).map(x=>'<option value="'+x.id+'">'+esc(x.full_name)+'</option>').join('');document.getElementById('jobRows').innerHTML=(d.jobs||[]).map(x=>'<tr><td>'+esc(x.service_date)+' '+esc(x.start_time||'')+'</td><td>'+esc(x.customer_name)+'<br>'+esc(x.location||'')+'</td><td>'+esc(x.employee_name||'Unassigned')+'</td><td><select id="jobstatus-'+x.id+'" onchange="updateJob('+x.id+')"><option '+(x.status==='Scheduled'?'selected':'')+'>Scheduled</option><option '+(x.status==='In Progress'?'selected':'')+'>In Progress</option><option '+(x.status==='Completed'?'selected':'')+'>Completed</option><option '+(x.status==='Cancelled'?'selected':'')+'>Cancelled</option></select></td><td>'+esc(x.notes||'')+'</td><td><button class="btn danger" onclick="deleteJob('+x.id+')">Delete</button></td></tr>').join('')||'<tr><td colspan="6">No cleaning jobs scheduled.</td></tr>';document.getElementById('jobMessage').textContent=(d.jobs||[]).length+' job(s)'}catch(e){document.getElementById('jobMessage').textContent='Could not load cleaning schedule.'}}
window.updateJob=async id=>{try{await send('/api/jobs/'+id,'PATCH',{status:document.getElementById('jobstatus-'+id).value});loadJobs()}catch(e){alert(e.message)}};
window.deleteJob=async id=>{if(!confirm('Delete this scheduled cleaning job?'))return;try{await send('/api/jobs/'+id,'DELETE');loadJobs()}catch(e){alert(e.message)}};
const jobForm=document.getElementById('jobForm');if(jobForm)jobForm.onsubmit=async e=>{e.preventDefault();const f=e.currentTarget,b=Object.fromEntries(new FormData(f));try{await send('/api/jobs','POST',b);f.reset();document.getElementById('jobMessage').textContent='Cleaning job scheduled.';loadJobs()}catch(err){document.getElementById('jobMessage').textContent=err.message}};
async function loadExpenses(){try{const r=await fetch('/api/expenses');if(r.status===401){location.href='/';return}const d=await r.json();document.getElementById('expenseTotal').textContent='try{const [a,b,c]=await Promise.all([fetch('/api/requests'),fetch('/api/employees'),fetch('/api/revenue')]);if([a,b,c].some(r=>r.status===401)){location.href='/';return}if(!a.ok||!b.ok||!c.ok)throw Error('Could not load all dashboard totals.');const [requests,employees,revenue]=await Promise.all([a.json(),b.json(),c.json()]);document.getElementById('ovCustomers').textContent=(requests.requests||[]).length;document.getElementById('ovEmployees').textContent=(employees.employees||[]).filter(x=>x.active).length;document.getElementById('ovRevenue').textContent='$'+Number(revenue.total_revenue||0).toFixed(2);document.getElementById('ovOutstanding').textContent='$'+Number(revenue.outstanding_total||0).toFixed(2);document.getElementById('overviewMessage').textContent='Dashboard updated just now.'}catch(e){document.getElementById('overviewMessage').textContent=e.message||'Could not load business overview.'}}
async function send(url,method,body){const r=await fetch(url,{method,headers:{'Content-Type':'application/json'},body:body?JSON.stringify(body):undefined});const d=await r.json();if(!r.ok)throw Error(d.error||'Request failed');return d}
const customerForm=document.getElementById('customerForm');if(customerForm)customerForm.onsubmit=async e=>{e.preventDefault();const f=e.currentTarget,b=Object.fromEntries(new FormData(f));const m=document.getElementById('customerMessage');try{await send('/api/requests','POST',b);f.reset();m.textContent='Customer added.';m.className='muted';await load();}catch(err){m.textContent=err.message;m.className='error'}};
 async function load(){try{const r=await fetch('/api/requests');if(r.status===401){location.href='/';return}const d=await r.json();document.getElementById('message').textContent=d.requests.length+' request(s)';document.getElementById('rows').innerHTML=d.requests.map(x=>'<tr><td>'+esc(new Date(x.created_at.replace(' ','T')+'Z').toLocaleString())+'</td><td>'+esc(x.name)+'<br>'+esc(x.company)+'</td><td>'+esc(x.email)+'<br>'+esc(x.phone)+'</td><td>'+esc(x.property_type)+'</td><td>'+esc(x.frequency)+'</td><td>'+esc(x.details)+'</td><td><button class="btn secondary" onclick="editRequest('+x.id+')">Edit</button><button class="btn danger" onclick="deleteRequest('+x.id+')">Delete</button></td></tr>').join('')||'<tr><td colspan="7">No quote requests yet.</td></tr>'}catch(e){document.getElementById('message').textContent='Could not load requests.'}}
async function loadClock(){try{const r=await fetch('/api/time-entries');if(r.status===401){location.href='/';return}const d=await r.json();document.getElementById('clockMessage').textContent=d.entries.length+' time entries';document.getElementById('clockRows').innerHTML=d.entries.map(x=>'<tr><td>'+esc(x.employee)+'</td><td>'+esc(x.action)+'</td><td>'+esc(new Date(x.created_at.replace(' ','T')+'Z').toLocaleString())+'</td><td><button class="btn secondary" onclick="editEntry('+x.id+',\''+x.action+'\','+JSON.stringify(x.created_at).replace(/"/g,"&quot;")+')">Edit</button><button class="btn danger" onclick="deleteEntry('+x.id+')">Delete</button></td></tr>').join('')||'<tr><td colspan="4">No time entries yet.</td></tr>'}catch(e){document.getElementById('clockMessage').textContent='Could not load time entries.'}}
async function loadEmployees(){try{const r=await fetch('/api/employees');if(r.status===401){location.href='/';return}const d=await r.json();document.getElementById('employeeRows').innerHTML=d.employees.map(x=>'<tr><td>'+esc(x.full_name)+'</td><td>'+esc(x.job_title||'Cleaning Technician')+'</td><td>'+esc(x.username)+'</td><td>$'+Number(x.pay_rate).toFixed(2)+'/hr</td><td>'+(x.active?'Active':'Disabled')+'</td><td><button class="btn secondary" onclick="editEmployee('+x.id+')">Edit</button><button class="btn danger" onclick="deleteEmployee('+x.id+')">Delete</button><button class="btn secondary" onclick="toggleEmployee('+x.id+','+(x.active?1:0)+')">'+(x.active?'Deactivate':'Reactivate')+'</button></td></tr>').join('')||'<tr><td colspan="6">No employee accounts yet.</td></tr>'}catch(e){document.getElementById('employeeMessage').textContent='Could not load employee accounts.'}}
window.editEmployee=async(id)=>{try{const r=await fetch('/api/employees');const d=await r.json();const x=d.employees.find(v=>v.id===id);if(!x)return;const full_name=prompt('Employee full name:',x.full_name);if(full_name===null)return;const changes={full_name};if(ADMIN_ROLE==='owner'){const job_title=prompt('Job title / rank:',x.job_title||'Cleaning Technician');if(job_title===null)return;changes.job_title=job_title;}const username=prompt('Login username:',x.username);if(username===null)return;changes.username=username;const password=prompt('New password (leave blank to keep current password):','');if(password===null)return;if(password)changes.password=password;await send('/api/employees/'+id,'PATCH',changes);document.getElementById('employeeMessage').textContent='Employee updated.';loadEmployees()}catch(e){alert(e.message)}};
window.toggleEmployee=async(id,active)=>{if(!confirm(active?'Deactivate this employee login? Their time records will be kept.':'Reactivate this employee login?'))return;try{await send('/api/employees/'+id,'PATCH',{active:!active});loadEmployees()}catch(e){alert(e.message)}};
window.deleteEmployee=async id=>{if(!confirm('Remove this employee from the active employee list and block their login? Their time-clock and vacation records will be kept for your business records.'))return;try{await send('/api/employees/'+id,'DELETE');document.getElementById('employeeMessage').textContent='Employee removed from the active list. Login blocked; historical records kept.';loadEmployees()}catch(e){alert(e.message)}};
async function loadPayments(){try{const r=await fetch('/api/requests');if(r.status===401){location.href='/';return}const d=await r.json();const requests=d.requests||[];window._paymentRequests=requests;document.getElementById('paymentMessage').textContent=requests.length+' quote(s)';document.getElementById('paymentRows').innerHTML=requests.map(x=>'<tr><td>'+esc(x.name)+'<br>'+esc(x.email)+'</td><td><input id="amount-'+x.id+'" type="number" min="0" step="0.01" value="'+Number(x.amount_due||0).toFixed(2)+'" style="width:105px"></td><td><input id="paylink-'+x.id+'" type="url" placeholder="Paste Stripe / Square link" value="'+esc(x.payment_url||'')+'" style="width:210px"></td><td><select id="paystatus-'+x.id+'"><option value="Unpaid" '+(x.payment_status!=='Paid'?'selected':'')+'>Unpaid</option><option value="Paid" '+(x.payment_status==='Paid'?'selected':'')+'>Paid</option></select></td><td><button class="btn secondary" onclick="savePayment('+x.id+')">Save</button><button class="btn" onclick="sendPaymentLink('+x.id+')">Email link</button></td></tr>').join('')||'<tr><td colspan="5">No quote requests yet.</td></tr>';const rev=await fetch('/api/revenue');if(rev.ok){const v=await rev.json();document.getElementById('revenueTotal').textContent='$'+Number(v.total_revenue||0).toFixed(2);document.getElementById('paidCount').textContent=String(v.paid_count||0);document.getElementById('outstandingTotal').textContent='$'+Number(v.outstanding_total||0).toFixed(2)}}catch(e){document.getElementById('paymentMessage').textContent='Could not load payments.'}}
window.savePayment=async id=>{try{const amount=Number(document.getElementById('amount-'+id).value),payment_url=document.getElementById('paylink-'+id).value.trim(),payment_status=document.getElementById('paystatus-'+id).value;if(!Number.isFinite(amount)||amount<0)throw Error('Enter a valid amount.');await send('/api/requests/'+id,'PATCH',{amount_due:amount,payment_url,payment_status});document.getElementById('paymentMessage').textContent='Payment details saved.';await loadPayments()}catch(e){alert(e.message)}};
window.sendPaymentLink=id=>{const amount=Number(document.getElementById('amount-'+id).value),link=document.getElementById('paylink-'+id).value.trim(),q=(window._paymentRequests||[]).find(x=>x.id===id);if(!link){alert('Add a payment link and save it first.');return}if(!/^https:\/\//i.test(link)){alert('Payment link must start with https://');return}const email=q&&q.email||'';if(!email){alert('This quote has no customer email address.');return}const subject=encodeURIComponent('Payment for The Top Right Cleaning');const body=encodeURIComponent('Hello '+(q.name||'')+',\n\nHere is your payment link for $'+amount.toFixed(2)+':\n'+link+'\n\nThank you,\nThe Top Right Cleaning');location.href='mailto:'+encodeURIComponent(email)+'?subject='+subject+'&body='+body};
async function loadTimeOff(){try{const r=await fetch('/api/time-off');if(r.status===401){location.href='/';return}const d=await r.json();document.getElementById('timeOffMessage').textContent=d.requests.length+' request(s)';document.getElementById('timeOffRows').innerHTML=d.requests.map(x=>'<tr><td>'+esc(x.employee_name)+'</td><td>'+esc(x.request_type)+'</td><td>'+esc(x.start_date)+' to '+esc(x.end_date)+'</td><td>'+esc(x.reason||'—')+'</td><td>'+esc(x.created_at)+'</td><td><strong>'+esc(x.status)+'</strong><br>'+(x.status==='Pending'?'<button class="btn secondary" onclick="updateTimeOff('+x.id+',&#39;Approved&#39;)">Approve</button><button class="btn danger" onclick="updateTimeOff('+x.id+',&#39;Denied&#39;)">Deny</button>':'')+'<button class="btn secondary" onclick="editTimeOff('+x.id+')">Edit</button><button class="btn danger" onclick="deleteTimeOff('+x.id+')">Delete</button></td></tr>').join('')||'<tr><td colspan="6">No time-off requests yet.</td></tr>'}catch(e){document.getElementById('timeOffMessage').textContent='Could not load time-off requests.'}}window.updateTimeOff=async(id,status)=>{try{await send('/api/time-off/'+id,'PATCH',{status});await loadTimeOff()}catch(e){alert(e.message)}};window.editTimeOff=async id=>{try{const r=await fetch('/api/time-off');const d=await r.json();const x=(d.requests||[]).find(v=>v.id===id);if(!x)return;const request_type=prompt('Request type (Vacation, Sick Leave, Personal):',x.request_type);if(request_type===null)return;const start_date=prompt('Start date (YYYY-MM-DD):',x.start_date);if(start_date===null)return;const end_date=prompt('End date (YYYY-MM-DD):',x.end_date);if(end_date===null)return;const reason=prompt('Reason:',x.reason||'');if(reason===null)return;await send('/api/time-off/'+id,'PATCH',{request_type,start_date,end_date,reason});await loadTimeOff()}catch(e){alert(e.message)}};window.deleteTimeOff=async id=>{if(!confirm('Permanently delete this time-off request?'))return;try{await send('/api/time-off/'+id,'DELETE');await loadTimeOff()}catch(e){alert(e.message)}};
window.editRequest=async id=>{const r=await fetch('/api/requests');const d=await r.json();const x=d.requests.find(v=>v.id===id);if(!x)return;const name=prompt('Customer name:',x.name);if(name===null)return;const company=prompt('Company:',x.company||'');if(company===null)return;const email=prompt('Email:',x.email);if(email===null)return;const phone=prompt('Phone:',x.phone||'');if(phone===null)return;const property_type=prompt('Property type:',x.property_type);if(property_type===null)return;const frequency=prompt('Cleaning frequency:',x.frequency||'');if(frequency===null)return;const details=prompt('Request details:',x.details||'');if(details===null)return;try{await send('/api/requests/'+id,'PATCH',{name,company,email,phone,property_type,frequency,details});load()}catch(e){alert(e.message)}};
window.deleteRequest=async id=>{if(!confirm('Permanently delete this customer quote request?'))return;try{await send('/api/requests/'+id,'DELETE');load()}catch(e){alert(e.message)}};
window.editEntry=async(id,action,created)=>{const nextAction=prompt('Entry action (Clock In or Clock Out):',action);if(nextAction===null)return;const date=prompt('Date and time (YYYY-MM-DD HH:MM:SS):',created);if(date===null)return;try{await send('/api/time-entries/'+id,'PATCH',{action:nextAction,created_at:date});loadClock()}catch(e){alert(e.message)}};
window.deleteEntry=async id=>{if(!confirm('Permanently delete this time-clock record?'))return;try{await send('/api/time-entries/'+id,'DELETE');loadClock()}catch(e){alert(e.message)}};
const employeeForm=document.getElementById('employeeForm');if(employeeForm)employeeForm.onsubmit=async e=>{e.preventDefault();const f=e.currentTarget,b=Object.fromEntries(new FormData(f));b.pay_rate=Number(b.pay_rate);const m=document.getElementById('employeeMessage');try{await send('/api/employees','POST',b);f.reset();m.textContent='Employee login created.';m.className='muted';loadEmployees()}catch(err){m.textContent=err.message;m.className='error'}};
document.getElementById('logout').onclick=async()=>{await fetch('/api/logout',{method:'POST'});location.href='/'};if(['owner','ceo'].includes(ADMIN_ROLE))loadOverview();if(allowedTabs.includes('requests'))load().then(()=>{if(ADMIN_ROLE==='finance')document.querySelectorAll('#rows button').forEach(b=>b.remove());if(['coo','operations'].includes(ADMIN_ROLE))document.querySelectorAll('#rows button.danger').forEach(b=>b.remove())});if(allowedTabs.includes('time'))loadClock().then(()=>{if(ADMIN_ROLE==='supervisor')document.querySelectorAll('#clockRows button').forEach(b=>b.remove())});if(allowedTabs.includes('employees'))loadEmployees().then(()=>{if(ADMIN_ROLE==='finance')document.querySelectorAll('#employeeRows button').forEach(b=>b.remove())});if(allowedTabs.includes('timeoff'))loadTimeOff().then(()=>{if(ADMIN_ROLE==='supervisor')document.querySelectorAll('#timeOffRows button').forEach(b=>b.remove())});if(allowedTabs.includes('payments'))loadPayments();if(allowedTabs.includes('jobs'))loadJobs();if(allowedTabs.includes('expenses'))loadExpenses();
</script></body></html>`;
}
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    try {
      if (url.pathname === "/employee" || url.pathname === "/employee/") {
        return env.ASSETS.fetch(new Request(new URL("/employee.html", request.url).toString(), { headers: request.headers }));
      }
      if (url.pathname === "/api/employee/login" && request.method === "POST") {
        const body = await readJson(request);
        const username = String(body.username || "").trim().toLowerCase();
        const password = String(body.password || "");
        const employee = await env.DB.prepare("SELECT id, password_salt, password_hash FROM employees WHERE username = ? AND active = 1").bind(username).first();
        if (!employee || await passwordHash(password, employee.password_salt) !== employee.password_hash) return json({ error: "Incorrect employee username or password." }, 401);
        const token = await makeSession(env, employee.id);
        return json({ ok: true }, 200, { "set-cookie": EMPLOYEE_COOKIE + "=" + encodeURIComponent(token) + "; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=" + SESSION_SECONDS });
      }
      if (url.pathname === "/api/employee/logout" && request.method === "POST") {
        return json({ ok: true }, 200, { "set-cookie": EMPLOYEE_COOKIE + "=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0" });
      }
      if (url.pathname === "/api/employee/me" && request.method === "GET") {
        const id = await validEmployee(request, env);
        if (!id) return json({ error: "Sign in required." }, 401);
        const employee = await env.DB.prepare("SELECT full_name, job_title, username, pay_rate FROM employees WHERE id = ?").bind(id).first();
        return json({ employee });
      }
      if (url.pathname === "/api/employee/hours" && request.method === "GET") {
        const id = await validEmployee(request, env);
        if (!id) return json({ error: "Sign in required." }, 401);
        const result = await env.DB.prepare("SELECT action, created_at FROM employee_time_entries WHERE employee_id = ? ORDER BY id ASC").bind(id).all();
        let open = null, totalMs = 0;
        for (const entry of (result.results || [])) {
          const timestamp = new Date(entry.created_at.replace(" ", "T") + "Z").getTime();
          if (entry.action === "Clock In") open = timestamp;
          else if (open !== null) { totalMs += Math.max(0, timestamp - open); open = null; }
        }
        const currentMs = open === null ? 0 : Math.max(0, Date.now() - open);
        return json({ entries: (result.results || []).slice().reverse().slice(0, 100), total_seconds: Math.floor((totalMs + currentMs) / 1000), clocked_in: open !== null });
      }
      if (url.pathname === "/api/employee/clock" && request.method === "POST") {
        const id = await validEmployee(request, env);
        if (!id) return json({ error: "Please sign in again." }, 401);
        const body = await readJson(request), action = String(body.action || "");
        if (action !== "Clock In" && action !== "Clock Out") return json({ error: "Choose Clock In or Clock Out." }, 400);
        const employee = await env.DB.prepare("SELECT full_name FROM employees WHERE id = ?").bind(id).first();
        const last = await env.DB.prepare("SELECT action FROM employee_time_entries WHERE employee_id = ? ORDER BY id DESC LIMIT 1").bind(id).first();
        if ((action === "Clock In" && last && last.action === "Clock In") || (action === "Clock Out" && (!last || last.action === "Clock Out"))) return json({ error: action === "Clock In" ? "You are already clocked in." : "You are not clocked in." }, 409);
        await env.DB.prepare("INSERT INTO employee_time_entries (employee, employee_id, action, created_at) VALUES (?, ?, ?, datetime('now'))").bind(employee.full_name, id, action).run();
        return json({ ok: true, message: action === "Clock In" ? "You are clocked in." : "You are clocked out." }, 201);
      }
      if (url.pathname === "/api/employee/time-off" && request.method === "GET") {
        const id = await validEmployee(request, env);
        if (!id) return json({ error: "Sign in required." }, 401);
        const result = await env.DB.prepare("SELECT id, request_type, start_date, end_date, reason, status, admin_note, created_at FROM employee_time_off WHERE employee_id = ? ORDER BY id DESC LIMIT 100").bind(id).all();
        return json({ requests: result.results || [] });
      }
      if (url.pathname === "/api/employee/time-off" && request.method === "POST") {
        const id = await validEmployee(request, env);
        if (!id) return json({ error: "Please sign in again." }, 401);
        const body = await readJson(request);
        const type = String(body.request_type || "").trim(), start = String(body.start_date || "").trim(), end = String(body.end_date || "").trim(), reason = String(body.reason || "").trim();
        if (!["Vacation","Sick Leave","Personal"].includes(type) || !/^\d{4}-\d{2}-\d{2}$/.test(start) || !/^\d{4}-\d{2}-\d{2}$/.test(end) || start > end || reason.length > 1000) return json({ error: "Choose a request type, valid start and end dates, and a reason under 1,000 characters." }, 400);
        await env.DB.prepare("INSERT INTO employee_time_off (employee_id, request_type, start_date, end_date, reason, status, created_at) VALUES (?, ?, ?, ?, ?, 'Pending', datetime('now'))").bind(id, type, start, end, reason).run();
        return json({ ok: true, message: "Your time-off request was submitted to management." }, 201);
      }
      if (url.pathname === "/api/time-off" && request.method === "GET") {
        const admin = await validAdmin(request, env); if (!admin) return json({ error: "Sign in required." }, 401);
        if (!canAdmin(admin, ["owner","ceo","coo","operations","supervisor"])) return json({ error: "Your rank cannot view time-off requests." }, 403);
        const result = await env.DB.prepare("SELECT t.id, e.full_name AS employee_name, t.request_type, t.start_date, t.end_date, t.reason, t.status, t.created_at FROM employee_time_off t JOIN employees e ON e.id = t.employee_id ORDER BY CASE t.status WHEN 'Pending' THEN 0 ELSE 1 END, t.id DESC LIMIT 500").all();
        return json({ requests: result.results || [] });
      }
      const timeOffEdit = url.pathname.match(/^\/api\/time-off\/(\d+)$/);
      if (timeOffEdit && (request.method === "PATCH" || request.method === "DELETE")) {
        const admin = await validAdmin(request, env); if (!admin) return json({ error: "Sign in required." }, 401);
        if (!canAdmin(admin, ["owner","ceo","coo","operations"])) return json({ error: "Your rank cannot change time-off requests." }, 403);
        const id = Number(timeOffEdit[1]);
        const current = await env.DB.prepare("SELECT id FROM employee_time_off WHERE id = ?").bind(id).first();
        if (!current) return json({ error: "Time-off request not found." }, 404);
        if (request.method === "DELETE") {
          await env.DB.prepare("DELETE FROM employee_time_off WHERE id = ?").bind(id).run();
          return json({ ok: true, message: "Time-off request deleted." });
        }
        const body = await readJson(request);
        if (body.status !== undefined) {
          const status = String(body.status);
          if (!["Approved", "Denied"].includes(status)) return json({ error: "Choose Approved or Denied." }, 400);
          await env.DB.prepare("UPDATE employee_time_off SET status = ?, reviewed_at = datetime('now') WHERE id = ?").bind(status, id).run();
        } else {
          const type = String(body.request_type || "").trim();
          const start = String(body.start_date || "").trim();
          const end = String(body.end_date || "").trim();
          const reason = String(body.reason || "").trim();
          if (!["Vacation", "Sick Leave", "Personal"].includes(type) || !/^\\d{4}-\\d{2}-\\d{2}$/.test(start) || !/^\\d{4}-\\d{2}-\\d{2}$/.test(end) || start > end || reason.length > 1000) return json({ error: "Enter a valid request type, dates, and reason under 1,000 characters." }, 400);
          await env.DB.prepare("UPDATE employee_time_off SET request_type = ?, start_date = ?, end_date = ?, reason = ? WHERE id = ?").bind(type, start, end, reason, id).run();
        }
        return json({ ok: true });
      }
      if (url.pathname === "/api/employees" && request.method === "GET") {
        const admin = await validAdmin(request, env); if (!admin) return json({ error: "Sign in required." }, 401);
        if (!canAdmin(admin, ["owner","ceo","coo","operations","finance"])) return json({ error: "Your rank cannot view employee records." }, 403);
        const employeeFields = admin.role === "finance" ? "id, full_name, job_title, pay_rate, active" : "id, full_name, job_title, username, pay_rate, active";
        const result = await env.DB.prepare("SELECT " + employeeFields + " FROM employees WHERE active = 1 ORDER BY full_name").all();
        return json({ employees: result.results || [] });
      }
      if (url.pathname === "/api/employees" && request.method === "POST") {
        const admin = await validAdmin(request, env); if (!admin) return json({ error: "Sign in required." }, 401);
        if (!canAdmin(admin, ["owner","ceo","coo","operations"])) return json({ error: "Your rank cannot create employee accounts." }, 403);
        const body = await readJson(request);
        const name = String(body.full_name || "").trim();
        const assignedTitle = admin.role === "owner" ? String(body.job_title || "Rank 8 — Cleaning Technician").trim() : "Rank 8 — Cleaning Technician";
        if (assignedTitle.toLowerCase().includes("rank 1") || assignedTitle.toLowerCase().includes("founder")) return json({ error: "Owner accounts use the separate owner login." }, 403);
        const username = String(body.username || "").trim().toLowerCase();
        const password = String(body.password || "");
        const rate = Number(body.pay_rate);
        if (!name || name.length > 100 || !/^[a-z0-9._-]{3,40}$/.test(username) || password.length < 8 || password.length > 200 || !Number.isFinite(rate) || rate < 0 || rate > 500) return json({ error: "Enter a name, username (3–40 letters/numbers), password (at least 8 characters), and hourly rate from $0 to $500." }, 400);
        const duplicate = await env.DB.prepare("SELECT id FROM employees WHERE username = ? COLLATE NOCASE").bind(username).first();
        if (duplicate) return json({ error: "That username is already in use. Choose a different username." }, 409);
        try {
          const salt = randomSalt(), hash = await passwordHash(password, salt);
          await env.DB.prepare("INSERT INTO employees (full_name, job_title, username, password_salt, password_hash, pay_rate, active, created_at) VALUES (?, ?, ?, ?, ?, ?, 1, datetime('now'))").bind(name, assignedTitle.slice(0,100), username, salt, hash, rate).run();
        } catch (error) {
          console.error("Employee account creation failed:", error);
          return json({ error: "Employee account creation failed: " + String(error?.message || "Unknown error").slice(0, 240) }, 500);
        }
        return json({ ok: true, message: "Employee login created successfully." }, 201);
      }
      const employeeEdit = url.pathname.match(/^\/api\/employees\/(\d+)$/);
      if (employeeEdit && (request.method === "PATCH" || request.method === "DELETE")) {
        const admin = await validAdmin(request, env); if (!admin) return json({ error: "Sign in required." }, 401);
        if (!canAdmin(admin, ["owner","ceo","coo","operations","finance"])) return json({ error: "Your rank cannot edit employee records." }, 403);
        const id = Number(employeeEdit[1]);
        const current = await env.DB.prepare("SELECT id FROM employees WHERE id = ?").bind(id).first();
        if (!current) return json({ error: "Employee not found." }, 404);
        if (request.method === "DELETE") {
          if (!canAdmin(admin, ["owner","ceo","coo","operations"])) return json({ error: "Your rank cannot deactivate employee accounts." }, 403);
          await env.DB.prepare("UPDATE employees SET active = 0 WHERE id = ?").bind(id).run();
          return json({ ok: true, message: "Employee removed from active list; login blocked and historical records retained." });
        }
        const body = await readJson(request);
        if (admin.role !== "owner" && body.job_title !== undefined) return json({ error: "Only the founders and owners can change employee ranks." }, 403);
        if (admin.role === "finance" && Object.keys(body).some(k => k !== "pay_rate")) return json({ error: "Finance access is limited to pay-rate records." }, 403);
        if (body.pay_rate !== undefined && !["owner","finance"].includes(admin.role)) return json({ error: "Only owners or Finance can change pay rates." }, 403);
        const updates = [];
        const values = [];
        if (body.full_name !== undefined) { const v=String(body.full_name).trim(); if(!v||v.length>100)return json({error:"Enter a valid employee name."},400); updates.push("full_name = ?");values.push(v); }
        if (body.job_title !== undefined) { const v=String(body.job_title).trim(); if(!v||v.length>100)return json({error:"Enter a valid job title or rank (1–100 characters)."},400); updates.push("job_title = ?");values.push(v); }
        if (body.username !== undefined) { const v=String(body.username).trim().toLowerCase();if(!/^[a-z0-9._-]{3,40}$/.test(v))return json({error:"Username must be 3–40 letters, numbers, dots, underscores, or hyphens."},400);updates.push("username = ?");values.push(v); }
        if (body.pay_rate !== undefined) { const v=Number(body.pay_rate);if(!Number.isFinite(v)||v<0||v>500)return json({error:"Hourly rate must be from $0 to $500."},400);updates.push("pay_rate = ?");values.push(v); }
        if (body.active !== undefined) { updates.push("active = ?");values.push(body.active?1:0); }
        if (body.password !== undefined && String(body.password).length) { const p=String(body.password);if(p.length<8||p.length>200)return json({error:"New password must be at least 8 characters."},400);const salt=randomSalt();updates.push("password_salt = ?","password_hash = ?");values.push(salt,await passwordHash(p,salt)); }
        if (!updates.length) return json({error:"No changes supplied."},400);
        values.push(id);
        try { await env.DB.prepare("UPDATE employees SET "+updates.join(", ")+" WHERE id = ?").bind(...values).run(); }
        catch { return json({error:"Could not update employee. The username may already be in use."},409); }
        return json({ok:true});
      }
      const requestEdit = url.pathname.match(/^\/api\/requests\/(\d+)$/);
      if (requestEdit && (request.method === "PATCH" || request.method === "DELETE")) {
        const admin = await validAdmin(request, env); if (!admin) return json({error:"Sign in required."},401);
        if (request.method === "DELETE" && !canAdmin(admin, ["owner","ceo"])) return json({error:"Only owners or the CEO can delete customer requests."},403);
        if (request.method === "PATCH" && !canAdmin(admin, ["owner","ceo","coo","finance","operations"])) return json({error:"Your rank cannot edit customer requests."},403);
        const id=Number(requestEdit[1]);
        const existing=await env.DB.prepare("SELECT id, name, company, email, phone, property_type, frequency, details, amount_due, payment_url, payment_status, paid_amount FROM quote_requests WHERE id = ?").bind(id).first();
        if(!existing)return json({error:"Quote request not found."},404);
        if(request.method==="DELETE"){await env.DB.prepare("DELETE FROM quote_requests WHERE id = ?").bind(id).run();return json({ok:true});}
        const body=await readJson(request);
        if (admin.role === "finance" && Object.keys(body).some(k => !["amount_due","payment_url","payment_status"].includes(k))) return json({error:"Finance access is limited to payment fields."},403);
        if (["name","company","email","phone","property_type","frequency","details"].some(k=>body[k]!==undefined)) {
          const name=String(body.name??existing.name).trim(),email=String(body.email??existing.email).trim(),property=String(body.property_type??existing.property_type).trim();
          if(!name||name.length>120||!email||email.length>254||!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)||!property||property.length>100)return json({error:"Enter a valid name, email, and property type."},400);
          await env.DB.prepare("UPDATE quote_requests SET name=?, company=?, email=?, phone=?, property_type=?, frequency=?, details=? WHERE id=?").bind(name,String(body.company??existing.company??"").slice(0,160),email,String(body.phone??existing.phone??"").slice(0,60),property,String(body.frequency??existing.frequency??"").slice(0,80),String(body.details??existing.details??"").slice(0,4000),id).run();
        }
        if (body.amount_due !== undefined || body.payment_url !== undefined || body.payment_status !== undefined) {
          const amount=body.amount_due===undefined?Number(existing.amount_due||0):Number(body.amount_due);
          const link=body.payment_url===undefined?existing.payment_url:String(body.payment_url||"").trim();
          const status=body.payment_status===undefined?String(existing.payment_status||"Unpaid"):String(body.payment_status);
          if(!Number.isFinite(amount)||amount<0||amount>10000000)return json({error:"Enter a valid amount."},400);
          if(link&&link.length>2000)return json({error:"Payment link is too long."},400);
          if(link&&!/^https:\/\//i.test(link))return json({error:"Payment link must start with https://"},400);
          if(!["Unpaid","Paid"].includes(status))return json({error:"Payment status must be Unpaid or Paid."},400);
          const paid= status==="Paid" ? amount : 0;
          await env.DB.prepare("UPDATE quote_requests SET amount_due=?, payment_url=?, payment_status=?, paid_amount=?, paid_at=CASE WHEN ?='Paid' THEN COALESCE(paid_at,datetime('now')) ELSE NULL END WHERE id=?").bind(amount,link,status,paid,status,id).run();
        }
        return json({ok:true});
      }
      const timeEdit = url.pathname.match(/^\/api\/time-entries\/(\d+)$/);
      if (timeEdit && (request.method === "PATCH" || request.method === "DELETE")) {
        const admin = await validAdmin(request, env); if (!admin) return json({error:"Sign in required."},401);
        if (request.method === "DELETE" && !canAdmin(admin, ["owner","ceo"])) return json({error:"Only owners or the CEO can delete time records."},403);
        if (request.method === "PATCH" && !canAdmin(admin, ["owner","ceo","coo","finance"])) return json({error:"Your rank cannot edit time records."},403);
        const id=Number(timeEdit[1]);
        const current=await env.DB.prepare("SELECT id FROM employee_time_entries WHERE id = ?").bind(id).first();
        if(!current)return json({error:"Time record not found."},404);
        if(request.method==="DELETE"){await env.DB.prepare("DELETE FROM employee_time_entries WHERE id = ?").bind(id).run();return json({ok:true});}
        const body=await readJson(request),action=String(body.action||""),created=String(body.created_at||"").trim();
        if(action!=="Clock In"&&action!=="Clock Out")return json({error:"Action must be Clock In or Clock Out."},400);
        if(!/^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}$/.test(created))return json({error:"Use date and time format YYYY-MM-DD HH:MM:SS."},400);
        await env.DB.prepare("UPDATE employee_time_entries SET action=?, created_at=? WHERE id=?").bind(action,created.replace("T"," "),id).run();
        return json({ok:true});
      }
      if (url.pathname === "/api/jobs" && (request.method === "GET" || request.method === "POST")) {
        const admin = await validAdmin(request, env); if (!admin) return json({error:"Sign in required."},401);
        if (!canAdmin(admin, ["owner","ceo","coo","operations","supervisor"])) return json({error:"Your rank cannot manage cleaning schedules."},403);
        await ensureOperationsTables(env);
        if (request.method === "GET") {
          const result = await env.DB.prepare("SELECT j.id,j.customer_name,j.location,j.service_date,j.start_time,j.employee_id,j.status,j.notes,e.full_name AS employee_name FROM cleaning_jobs j LEFT JOIN employees e ON e.id=j.employee_id ORDER BY j.service_date DESC,j.start_time DESC LIMIT 500").all();
          return json({jobs:result.results||[]});
        }
        const b=await readJson(request),customer=String(b.customer_name||"").trim(),location=String(b.location||"").trim(),date=String(b.service_date||""),time=String(b.start_time||""),notes=String(b.notes||"").trim(),employeeId=b.employee_id?Number(b.employee_id):null;
        if(!customer||customer.length>160||!/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/.test(date)||(time&&!/^([01][0-9]|2[0-3]):[0-5][0-9]$/.test(time))||location.length>300||notes.length>1000)return json({error:"Enter a customer, valid service date, and valid optional time, location, and notes."},400);
        if(employeeId!==null){const e=await env.DB.prepare("SELECT id FROM employees WHERE id=? AND active=1").bind(employeeId).first();if(!e)return json({error:"Choose an active employee."},400);}
        await env.DB.prepare("INSERT INTO cleaning_jobs (customer_name,location,service_date,start_time,employee_id,status,notes) VALUES (?,?,?,?,?,'Scheduled',?)").bind(customer,location,date,time||null,employeeId,notes).run();
        return json({ok:true},201);
      }
      const jobEdit=url.pathname.match(/^\/api\/jobs\/(\d+)$/);
      if(jobEdit&&(request.method==="PATCH"||request.method==="DELETE")){
        const admin=await validAdmin(request,env);if(!admin)return json({error:"Sign in required."},401);
        if(!canAdmin(admin,["owner","ceo","coo","operations"]))return json({error:"Your rank cannot change cleaning jobs."},403);
        await ensureOperationsTables(env);const id=Number(jobEdit[1]);
        if(request.method==="DELETE"){await env.DB.prepare("DELETE FROM cleaning_jobs WHERE id=?").bind(id).run();return json({ok:true});}
        const b=await readJson(request),status=String(b.status||"");
        if(!["Scheduled","In Progress","Completed","Cancelled"].includes(status))return json({error:"Choose a valid job status."},400);
        await env.DB.prepare("UPDATE cleaning_jobs SET status=? WHERE id=?").bind(status,id).run();return json({ok:true});
      }
      if (url.pathname === "/api/expenses" && (request.method === "GET" || request.method === "POST")) {
        const admin=await validAdmin(request,env);if(!admin)return json({error:"Sign in required."},401);
        if(!canAdmin(admin,["owner","ceo","finance"]))return json({error:"Your rank cannot view or record expenses."},403);
        await ensureOperationsTables(env);
        if(request.method==="GET"){
          const rows=await env.DB.prepare("SELECT id,category,amount,vendor,expense_date,notes FROM business_expenses ORDER BY expense_date DESC,id DESC LIMIT 500").all();
          const total=await env.DB.prepare("SELECT COALESCE(SUM(amount),0) AS total FROM business_expenses").first();
          const rev=await env.DB.prepare("SELECT COALESCE(SUM(paid_amount),0) AS revenue FROM quote_requests").first();
          return json({expenses:rows.results||[],total:Number(total?.total||0),revenue:Number(rev?.revenue||0),profit:Number(rev?.revenue||0)-Number(total?.total||0)});
        }
        const b=await readJson(request),category=String(b.category||"").trim(),amount=Number(b.amount),vendor=String(b.vendor||"").trim(),date=String(b.expense_date||""),notes=String(b.notes||"").trim();
        if(!category||category.length>80||!Number.isFinite(amount)||amount<=0||amount>10000000||!/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/.test(date)||vendor.length>160||notes.length>1000)return json({error:"Enter a category, valid amount and date. Vendor and notes must be under their limits."},400);
        await env.DB.prepare("INSERT INTO business_expenses(category,amount,vendor,expense_date,notes) VALUES(?,?,?,?,?)").bind(category,amount,vendor,date,notes).run();return json({ok:true},201);
      }
      const expenseEdit=url.pathname.match(/^\/api\/expenses\/(\d+)$/);
      if(expenseEdit&&request.method==="DELETE"){
        const admin=await validAdmin(request,env);if(!admin)return json({error:"Sign in required."},401);
        if(!canAdmin(admin,["owner","ceo","finance"]))return json({error:"Your rank cannot delete expenses."},403);
        await ensureOperationsTables(env);await env.DB.prepare("DELETE FROM business_expenses WHERE id=?").bind(Number(expenseEdit[1])).run();return json({ok:true});
      }
      if (url.pathname === "/api/login" && request.method === "POST") {
        const body = await readJson(request);
        const username = String(body.username || "").trim().toLowerCase();
        const password = String(body.password || "");
        const configuredUsername = String(env.ADMIN_USERNAME || "").trim();
        const configuredPassword = String(env.ADMIN_PASSWORD || "");
        if (!configuredUsername || !configuredPassword) {
          return json({ error: "Admin login is not fully configured. Check ADMIN_USERNAME and ADMIN_PASSWORD in this Worker environment." }, 503);
        }
        if (!env.SESSION_SECRET) {
          return json({ error: "Admin login is missing SESSION_SECRET in this Worker environment." }, 503);
        }
        if (username === configuredUsername.toLowerCase()) {
          if (password !== configuredPassword) return json({ error: "Incorrect username or password. Check that the credentials match the secrets for this website environment." }, 401);
          const token = await makeSession(env, configuredUsername);
          return json({ ok: true, role: "owner" }, 200, { "set-cookie": COOKIE_NAME + "=" + encodeURIComponent(token) + "; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=" + SESSION_SECONDS });
        }
        const employee = await env.DB.prepare("SELECT id, password_salt, password_hash, job_title FROM employees WHERE username = ? COLLATE NOCASE AND active = 1").bind(username).first();
        if (!employee || await passwordHash(password, employee.password_salt) !== employee.password_hash) return json({ error: "Incorrect username or password." }, 401);
        const role = roleForTitle(employee.job_title);
        if (!["ceo", "coo", "finance", "operations", "supervisor"].includes(role)) return json({ error: "This rank uses the Employee Portal. Please sign in at /employee." }, 403);
        const token = await makeSession(env, "employee:" + employee.id);
        return json({ ok: true, role }, 200, { "set-cookie": COOKIE_NAME + "=" + encodeURIComponent(token) + "; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=" + SESSION_SECONDS });
      }
      if (url.pathname === "/api/logout" && request.method === "POST") return json({ ok: true }, 200, { "set-cookie": COOKIE_NAME + "=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0" });
      if (url.pathname === "/api/quotes" && request.method === "POST") {
        const body = await readJson(request);
        const name = String(body.name || "").trim(), email = String(body.email || "").trim(), property = String(body.type || "").trim();
        if (!name || !email || !property || name.length > 120 || email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return json({ error: "Please provide a valid name, email, and property type." }, 400);
        await env.DB.prepare("INSERT INTO quote_requests (name, company, email, phone, property_type, frequency, details, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, datetime('now'))").bind(name, String(body.company || "").slice(0, 160), email, String(body.phone || "").slice(0, 60), property.slice(0, 100), String(body.frequency || "").slice(0, 80), String(body.details || "").slice(0, 4000)).run();
        return json({ ok: true }, 201);
      }
      if (url.pathname === "/api/time-entries" && request.method === "GET") {
        const admin = await validAdmin(request, env); if (!admin) return json({ error: "Sign in required." }, 401);
        if (!canAdmin(admin, ["owner","ceo","coo","operations","finance","supervisor"])) return json({ error: "Your rank cannot view time records." }, 403);
        const result = await env.DB.prepare("SELECT id, employee, action, created_at FROM employee_time_entries ORDER BY id DESC LIMIT 500").all();
        return json({ entries: result.results || [] });
      }
      if (url.pathname === "/api/revenue" && request.method === "GET") {
        const admin = await validAdmin(request, env); if (!admin) return json({error:"Sign in required."},401);
        if (!canAdmin(admin, ["owner","ceo","finance"])) return json({error:"Your rank cannot view financial reports."},403);
        const totals=await env.DB.prepare("SELECT COALESCE(SUM(paid_amount),0) AS total_revenue, SUM(CASE WHEN payment_status='Paid' THEN 1 ELSE 0 END) AS paid_count, COALESCE(SUM(CASE WHEN COALESCE(payment_status,'Unpaid')!='Paid' THEN amount_due ELSE 0 END),0) AS outstanding_total FROM quote_requests").first();
        return json(totals||{total_revenue:0,paid_count:0,outstanding_total:0});
      }
      if (url.pathname === "/api/requests" && request.method === "POST") {
        const admin = await validAdmin(request, env); if (!admin) return json({ error: "Sign in required." }, 401);
        if (!canAdmin(admin, ["owner","ceo","coo","operations"])) return json({ error: "Your rank cannot create customer records." }, 403);
        const body = await readJson(request);
        const name = String(body.name || "").trim(), email = String(body.email || "").trim(), property = String(body.type || "").trim();
        if (!name || name.length > 120 || !email || email.length > 254 || !/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(email) || !property || property.length > 100) return json({ error: "Enter a valid customer name, email, and property type." }, 400);
        await env.DB.prepare("INSERT INTO quote_requests (name, company, email, phone, property_type, frequency, details, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, datetime('now'))").bind(name, String(body.company || "").slice(0, 160), email, String(body.phone || "").slice(0, 60), property, String(body.frequency || "").slice(0, 80), String(body.details || "").slice(0, 4000)).run();
        return json({ ok: true }, 201);
      }
      if (url.pathname === "/api/requests" && request.method === "GET") {
        const admin = await validAdmin(request, env); if (!admin) return json({ error: "Sign in required." }, 401);
        if (!canAdmin(admin, ["owner","ceo","coo","finance","operations"])) return json({ error: "Your rank cannot view customer requests." }, 403);
        const result = await env.DB.prepare("SELECT id, name, company, email, phone, property_type, frequency, details, created_at, amount_due, payment_url, payment_status, paid_amount FROM quote_requests ORDER BY id DESC LIMIT 500").all();
        return json({ requests: result.results || [] });
      }
      if (url.pathname === "/handbook") {
        const admin = await validAdmin(request, env);
        const employee = admin ? null : await validEmployee(request, env);
        if (!admin && !employee) return Response.redirect(new URL("/employee", request.url).toString(), 302);
        return new Response(handbookPage(), { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } });
      }
      if (url.pathname === "/admin") {
        const admin = await validAdmin(request, env);
        if (!admin) return Response.redirect(new URL("/", request.url).toString(), 302);
        return new Response(adminPage(admin.role), { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } });
      }
      if (url.pathname.startsWith("/api/")) return json({ error: "Not found." }, 404);
      return env.ASSETS.fetch(request);
    } catch (error) {
      return json({ error: "The request could not be completed." }, 500);
    }
  }
};+Number(d.total||0).toFixed(2);document.getElementById('profitTotal').textContent='try{const [a,b,c]=await Promise.all([fetch('/api/requests'),fetch('/api/employees'),fetch('/api/revenue')]);if([a,b,c].some(r=>r.status===401)){location.href='/';return}if(!a.ok||!b.ok||!c.ok)throw Error('Could not load all dashboard totals.');const [requests,employees,revenue]=await Promise.all([a.json(),b.json(),c.json()]);document.getElementById('ovCustomers').textContent=(requests.requests||[]).length;document.getElementById('ovEmployees').textContent=(employees.employees||[]).filter(x=>x.active).length;document.getElementById('ovRevenue').textContent='$'+Number(revenue.total_revenue||0).toFixed(2);document.getElementById('ovOutstanding').textContent='$'+Number(revenue.outstanding_total||0).toFixed(2);document.getElementById('overviewMessage').textContent='Dashboard updated just now.'}catch(e){document.getElementById('overviewMessage').textContent=e.message||'Could not load business overview.'}}
async function send(url,method,body){const r=await fetch(url,{method,headers:{'Content-Type':'application/json'},body:body?JSON.stringify(body):undefined});const d=await r.json();if(!r.ok)throw Error(d.error||'Request failed');return d}
const customerForm=document.getElementById('customerForm');if(customerForm)customerForm.onsubmit=async e=>{e.preventDefault();const f=e.currentTarget,b=Object.fromEntries(new FormData(f));const m=document.getElementById('customerMessage');try{await send('/api/requests','POST',b);f.reset();m.textContent='Customer added.';m.className='muted';await load();}catch(err){m.textContent=err.message;m.className='error'}};
 async function load(){try{const r=await fetch('/api/requests');if(r.status===401){location.href='/';return}const d=await r.json();document.getElementById('message').textContent=d.requests.length+' request(s)';document.getElementById('rows').innerHTML=d.requests.map(x=>'<tr><td>'+esc(new Date(x.created_at.replace(' ','T')+'Z').toLocaleString())+'</td><td>'+esc(x.name)+'<br>'+esc(x.company)+'</td><td>'+esc(x.email)+'<br>'+esc(x.phone)+'</td><td>'+esc(x.property_type)+'</td><td>'+esc(x.frequency)+'</td><td>'+esc(x.details)+'</td><td><button class="btn secondary" onclick="editRequest('+x.id+')">Edit</button><button class="btn danger" onclick="deleteRequest('+x.id+')">Delete</button></td></tr>').join('')||'<tr><td colspan="7">No quote requests yet.</td></tr>'}catch(e){document.getElementById('message').textContent='Could not load requests.'}}
async function loadClock(){try{const r=await fetch('/api/time-entries');if(r.status===401){location.href='/';return}const d=await r.json();document.getElementById('clockMessage').textContent=d.entries.length+' time entries';document.getElementById('clockRows').innerHTML=d.entries.map(x=>'<tr><td>'+esc(x.employee)+'</td><td>'+esc(x.action)+'</td><td>'+esc(new Date(x.created_at.replace(' ','T')+'Z').toLocaleString())+'</td><td><button class="btn secondary" onclick="editEntry('+x.id+',\''+x.action+'\','+JSON.stringify(x.created_at).replace(/"/g,"&quot;")+')">Edit</button><button class="btn danger" onclick="deleteEntry('+x.id+')">Delete</button></td></tr>').join('')||'<tr><td colspan="4">No time entries yet.</td></tr>'}catch(e){document.getElementById('clockMessage').textContent='Could not load time entries.'}}
async function loadEmployees(){try{const r=await fetch('/api/employees');if(r.status===401){location.href='/';return}const d=await r.json();document.getElementById('employeeRows').innerHTML=d.employees.map(x=>'<tr><td>'+esc(x.full_name)+'</td><td>'+esc(x.job_title||'Cleaning Technician')+'</td><td>'+esc(x.username)+'</td><td>$'+Number(x.pay_rate).toFixed(2)+'/hr</td><td>'+(x.active?'Active':'Disabled')+'</td><td><button class="btn secondary" onclick="editEmployee('+x.id+')">Edit</button><button class="btn danger" onclick="deleteEmployee('+x.id+')">Delete</button><button class="btn secondary" onclick="toggleEmployee('+x.id+','+(x.active?1:0)+')">'+(x.active?'Deactivate':'Reactivate')+'</button></td></tr>').join('')||'<tr><td colspan="6">No employee accounts yet.</td></tr>'}catch(e){document.getElementById('employeeMessage').textContent='Could not load employee accounts.'}}
window.editEmployee=async(id)=>{try{const r=await fetch('/api/employees');const d=await r.json();const x=d.employees.find(v=>v.id===id);if(!x)return;const full_name=prompt('Employee full name:',x.full_name);if(full_name===null)return;const changes={full_name};if(ADMIN_ROLE==='owner'){const job_title=prompt('Job title / rank:',x.job_title||'Cleaning Technician');if(job_title===null)return;changes.job_title=job_title;}const username=prompt('Login username:',x.username);if(username===null)return;changes.username=username;const password=prompt('New password (leave blank to keep current password):','');if(password===null)return;if(password)changes.password=password;await send('/api/employees/'+id,'PATCH',changes);document.getElementById('employeeMessage').textContent='Employee updated.';loadEmployees()}catch(e){alert(e.message)}};
window.toggleEmployee=async(id,active)=>{if(!confirm(active?'Deactivate this employee login? Their time records will be kept.':'Reactivate this employee login?'))return;try{await send('/api/employees/'+id,'PATCH',{active:!active});loadEmployees()}catch(e){alert(e.message)}};
window.deleteEmployee=async id=>{if(!confirm('Remove this employee from the active employee list and block their login? Their time-clock and vacation records will be kept for your business records.'))return;try{await send('/api/employees/'+id,'DELETE');document.getElementById('employeeMessage').textContent='Employee removed from the active list. Login blocked; historical records kept.';loadEmployees()}catch(e){alert(e.message)}};
async function loadPayments(){try{const r=await fetch('/api/requests');if(r.status===401){location.href='/';return}const d=await r.json();const requests=d.requests||[];window._paymentRequests=requests;document.getElementById('paymentMessage').textContent=requests.length+' quote(s)';document.getElementById('paymentRows').innerHTML=requests.map(x=>'<tr><td>'+esc(x.name)+'<br>'+esc(x.email)+'</td><td><input id="amount-'+x.id+'" type="number" min="0" step="0.01" value="'+Number(x.amount_due||0).toFixed(2)+'" style="width:105px"></td><td><input id="paylink-'+x.id+'" type="url" placeholder="Paste Stripe / Square link" value="'+esc(x.payment_url||'')+'" style="width:210px"></td><td><select id="paystatus-'+x.id+'"><option value="Unpaid" '+(x.payment_status!=='Paid'?'selected':'')+'>Unpaid</option><option value="Paid" '+(x.payment_status==='Paid'?'selected':'')+'>Paid</option></select></td><td><button class="btn secondary" onclick="savePayment('+x.id+')">Save</button><button class="btn" onclick="sendPaymentLink('+x.id+')">Email link</button></td></tr>').join('')||'<tr><td colspan="5">No quote requests yet.</td></tr>';const rev=await fetch('/api/revenue');if(rev.ok){const v=await rev.json();document.getElementById('revenueTotal').textContent='$'+Number(v.total_revenue||0).toFixed(2);document.getElementById('paidCount').textContent=String(v.paid_count||0);document.getElementById('outstandingTotal').textContent='$'+Number(v.outstanding_total||0).toFixed(2)}}catch(e){document.getElementById('paymentMessage').textContent='Could not load payments.'}}
window.savePayment=async id=>{try{const amount=Number(document.getElementById('amount-'+id).value),payment_url=document.getElementById('paylink-'+id).value.trim(),payment_status=document.getElementById('paystatus-'+id).value;if(!Number.isFinite(amount)||amount<0)throw Error('Enter a valid amount.');await send('/api/requests/'+id,'PATCH',{amount_due:amount,payment_url,payment_status});document.getElementById('paymentMessage').textContent='Payment details saved.';await loadPayments()}catch(e){alert(e.message)}};
window.sendPaymentLink=id=>{const amount=Number(document.getElementById('amount-'+id).value),link=document.getElementById('paylink-'+id).value.trim(),q=(window._paymentRequests||[]).find(x=>x.id===id);if(!link){alert('Add a payment link and save it first.');return}if(!/^https:\/\//i.test(link)){alert('Payment link must start with https://');return}const email=q&&q.email||'';if(!email){alert('This quote has no customer email address.');return}const subject=encodeURIComponent('Payment for The Top Right Cleaning');const body=encodeURIComponent('Hello '+(q.name||'')+',\n\nHere is your payment link for $'+amount.toFixed(2)+':\n'+link+'\n\nThank you,\nThe Top Right Cleaning');location.href='mailto:'+encodeURIComponent(email)+'?subject='+subject+'&body='+body};
async function loadTimeOff(){try{const r=await fetch('/api/time-off');if(r.status===401){location.href='/';return}const d=await r.json();document.getElementById('timeOffMessage').textContent=d.requests.length+' request(s)';document.getElementById('timeOffRows').innerHTML=d.requests.map(x=>'<tr><td>'+esc(x.employee_name)+'</td><td>'+esc(x.request_type)+'</td><td>'+esc(x.start_date)+' to '+esc(x.end_date)+'</td><td>'+esc(x.reason||'—')+'</td><td>'+esc(x.created_at)+'</td><td><strong>'+esc(x.status)+'</strong><br>'+(x.status==='Pending'?'<button class="btn secondary" onclick="updateTimeOff('+x.id+',&#39;Approved&#39;)">Approve</button><button class="btn danger" onclick="updateTimeOff('+x.id+',&#39;Denied&#39;)">Deny</button>':'')+'<button class="btn secondary" onclick="editTimeOff('+x.id+')">Edit</button><button class="btn danger" onclick="deleteTimeOff('+x.id+')">Delete</button></td></tr>').join('')||'<tr><td colspan="6">No time-off requests yet.</td></tr>'}catch(e){document.getElementById('timeOffMessage').textContent='Could not load time-off requests.'}}window.updateTimeOff=async(id,status)=>{try{await send('/api/time-off/'+id,'PATCH',{status});await loadTimeOff()}catch(e){alert(e.message)}};window.editTimeOff=async id=>{try{const r=await fetch('/api/time-off');const d=await r.json();const x=(d.requests||[]).find(v=>v.id===id);if(!x)return;const request_type=prompt('Request type (Vacation, Sick Leave, Personal):',x.request_type);if(request_type===null)return;const start_date=prompt('Start date (YYYY-MM-DD):',x.start_date);if(start_date===null)return;const end_date=prompt('End date (YYYY-MM-DD):',x.end_date);if(end_date===null)return;const reason=prompt('Reason:',x.reason||'');if(reason===null)return;await send('/api/time-off/'+id,'PATCH',{request_type,start_date,end_date,reason});await loadTimeOff()}catch(e){alert(e.message)}};window.deleteTimeOff=async id=>{if(!confirm('Permanently delete this time-off request?'))return;try{await send('/api/time-off/'+id,'DELETE');await loadTimeOff()}catch(e){alert(e.message)}};
window.editRequest=async id=>{const r=await fetch('/api/requests');const d=await r.json();const x=d.requests.find(v=>v.id===id);if(!x)return;const name=prompt('Customer name:',x.name);if(name===null)return;const company=prompt('Company:',x.company||'');if(company===null)return;const email=prompt('Email:',x.email);if(email===null)return;const phone=prompt('Phone:',x.phone||'');if(phone===null)return;const property_type=prompt('Property type:',x.property_type);if(property_type===null)return;const frequency=prompt('Cleaning frequency:',x.frequency||'');if(frequency===null)return;const details=prompt('Request details:',x.details||'');if(details===null)return;try{await send('/api/requests/'+id,'PATCH',{name,company,email,phone,property_type,frequency,details});load()}catch(e){alert(e.message)}};
window.deleteRequest=async id=>{if(!confirm('Permanently delete this customer quote request?'))return;try{await send('/api/requests/'+id,'DELETE');load()}catch(e){alert(e.message)}};
window.editEntry=async(id,action,created)=>{const nextAction=prompt('Entry action (Clock In or Clock Out):',action);if(nextAction===null)return;const date=prompt('Date and time (YYYY-MM-DD HH:MM:SS):',created);if(date===null)return;try{await send('/api/time-entries/'+id,'PATCH',{action:nextAction,created_at:date});loadClock()}catch(e){alert(e.message)}};
window.deleteEntry=async id=>{if(!confirm('Permanently delete this time-clock record?'))return;try{await send('/api/time-entries/'+id,'DELETE');loadClock()}catch(e){alert(e.message)}};
const employeeForm=document.getElementById('employeeForm');if(employeeForm)employeeForm.onsubmit=async e=>{e.preventDefault();const f=e.currentTarget,b=Object.fromEntries(new FormData(f));b.pay_rate=Number(b.pay_rate);const m=document.getElementById('employeeMessage');try{await send('/api/employees','POST',b);f.reset();m.textContent='Employee login created.';m.className='muted';loadEmployees()}catch(err){m.textContent=err.message;m.className='error'}};
document.getElementById('logout').onclick=async()=>{await fetch('/api/logout',{method:'POST'});location.href='/'};if(['owner','ceo'].includes(ADMIN_ROLE))loadOverview();if(allowedTabs.includes('requests'))load().then(()=>{if(ADMIN_ROLE==='finance')document.querySelectorAll('#rows button').forEach(b=>b.remove());if(['coo','operations'].includes(ADMIN_ROLE))document.querySelectorAll('#rows button.danger').forEach(b=>b.remove())});if(allowedTabs.includes('time'))loadClock().then(()=>{if(ADMIN_ROLE==='supervisor')document.querySelectorAll('#clockRows button').forEach(b=>b.remove())});if(allowedTabs.includes('employees'))loadEmployees().then(()=>{if(ADMIN_ROLE==='finance')document.querySelectorAll('#employeeRows button').forEach(b=>b.remove())});if(allowedTabs.includes('timeoff'))loadTimeOff().then(()=>{if(ADMIN_ROLE==='supervisor')document.querySelectorAll('#timeOffRows button').forEach(b=>b.remove())});if(allowedTabs.includes('payments'))loadPayments();
</script></body></html>`;
}
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    try {
      if (url.pathname === "/employee" || url.pathname === "/employee/") {
        return env.ASSETS.fetch(new Request(new URL("/employee.html", request.url).toString(), { headers: request.headers }));
      }
      if (url.pathname === "/api/employee/login" && request.method === "POST") {
        const body = await readJson(request);
        const username = String(body.username || "").trim().toLowerCase();
        const password = String(body.password || "");
        const employee = await env.DB.prepare("SELECT id, password_salt, password_hash FROM employees WHERE username = ? AND active = 1").bind(username).first();
        if (!employee || await passwordHash(password, employee.password_salt) !== employee.password_hash) return json({ error: "Incorrect employee username or password." }, 401);
        const token = await makeSession(env, employee.id);
        return json({ ok: true }, 200, { "set-cookie": EMPLOYEE_COOKIE + "=" + encodeURIComponent(token) + "; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=" + SESSION_SECONDS });
      }
      if (url.pathname === "/api/employee/logout" && request.method === "POST") {
        return json({ ok: true }, 200, { "set-cookie": EMPLOYEE_COOKIE + "=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0" });
      }
      if (url.pathname === "/api/employee/me" && request.method === "GET") {
        const id = await validEmployee(request, env);
        if (!id) return json({ error: "Sign in required." }, 401);
        const employee = await env.DB.prepare("SELECT full_name, job_title, username, pay_rate FROM employees WHERE id = ?").bind(id).first();
        return json({ employee });
      }
      if (url.pathname === "/api/employee/hours" && request.method === "GET") {
        const id = await validEmployee(request, env);
        if (!id) return json({ error: "Sign in required." }, 401);
        const result = await env.DB.prepare("SELECT action, created_at FROM employee_time_entries WHERE employee_id = ? ORDER BY id ASC").bind(id).all();
        let open = null, totalMs = 0;
        for (const entry of (result.results || [])) {
          const timestamp = new Date(entry.created_at.replace(" ", "T") + "Z").getTime();
          if (entry.action === "Clock In") open = timestamp;
          else if (open !== null) { totalMs += Math.max(0, timestamp - open); open = null; }
        }
        const currentMs = open === null ? 0 : Math.max(0, Date.now() - open);
        return json({ entries: (result.results || []).slice().reverse().slice(0, 100), total_seconds: Math.floor((totalMs + currentMs) / 1000), clocked_in: open !== null });
      }
      if (url.pathname === "/api/employee/clock" && request.method === "POST") {
        const id = await validEmployee(request, env);
        if (!id) return json({ error: "Please sign in again." }, 401);
        const body = await readJson(request), action = String(body.action || "");
        if (action !== "Clock In" && action !== "Clock Out") return json({ error: "Choose Clock In or Clock Out." }, 400);
        const employee = await env.DB.prepare("SELECT full_name FROM employees WHERE id = ?").bind(id).first();
        const last = await env.DB.prepare("SELECT action FROM employee_time_entries WHERE employee_id = ? ORDER BY id DESC LIMIT 1").bind(id).first();
        if ((action === "Clock In" && last && last.action === "Clock In") || (action === "Clock Out" && (!last || last.action === "Clock Out"))) return json({ error: action === "Clock In" ? "You are already clocked in." : "You are not clocked in." }, 409);
        await env.DB.prepare("INSERT INTO employee_time_entries (employee, employee_id, action, created_at) VALUES (?, ?, ?, datetime('now'))").bind(employee.full_name, id, action).run();
        return json({ ok: true, message: action === "Clock In" ? "You are clocked in." : "You are clocked out." }, 201);
      }
      if (url.pathname === "/api/employee/time-off" && request.method === "GET") {
        const id = await validEmployee(request, env);
        if (!id) return json({ error: "Sign in required." }, 401);
        const result = await env.DB.prepare("SELECT id, request_type, start_date, end_date, reason, status, admin_note, created_at FROM employee_time_off WHERE employee_id = ? ORDER BY id DESC LIMIT 100").bind(id).all();
        return json({ requests: result.results || [] });
      }
      if (url.pathname === "/api/employee/time-off" && request.method === "POST") {
        const id = await validEmployee(request, env);
        if (!id) return json({ error: "Please sign in again." }, 401);
        const body = await readJson(request);
        const type = String(body.request_type || "").trim(), start = String(body.start_date || "").trim(), end = String(body.end_date || "").trim(), reason = String(body.reason || "").trim();
        if (!["Vacation","Sick Leave","Personal"].includes(type) || !/^\d{4}-\d{2}-\d{2}$/.test(start) || !/^\d{4}-\d{2}-\d{2}$/.test(end) || start > end || reason.length > 1000) return json({ error: "Choose a request type, valid start and end dates, and a reason under 1,000 characters." }, 400);
        await env.DB.prepare("INSERT INTO employee_time_off (employee_id, request_type, start_date, end_date, reason, status, created_at) VALUES (?, ?, ?, ?, ?, 'Pending', datetime('now'))").bind(id, type, start, end, reason).run();
        return json({ ok: true, message: "Your time-off request was submitted to management." }, 201);
      }
      if (url.pathname === "/api/time-off" && request.method === "GET") {
        const admin = await validAdmin(request, env); if (!admin) return json({ error: "Sign in required." }, 401);
        if (!canAdmin(admin, ["owner","ceo","coo","operations","supervisor"])) return json({ error: "Your rank cannot view time-off requests." }, 403);
        const result = await env.DB.prepare("SELECT t.id, e.full_name AS employee_name, t.request_type, t.start_date, t.end_date, t.reason, t.status, t.created_at FROM employee_time_off t JOIN employees e ON e.id = t.employee_id ORDER BY CASE t.status WHEN 'Pending' THEN 0 ELSE 1 END, t.id DESC LIMIT 500").all();
        return json({ requests: result.results || [] });
      }
      const timeOffEdit = url.pathname.match(/^\/api\/time-off\/(\d+)$/);
      if (timeOffEdit && (request.method === "PATCH" || request.method === "DELETE")) {
        const admin = await validAdmin(request, env); if (!admin) return json({ error: "Sign in required." }, 401);
        if (!canAdmin(admin, ["owner","ceo","coo","operations"])) return json({ error: "Your rank cannot change time-off requests." }, 403);
        const id = Number(timeOffEdit[1]);
        const current = await env.DB.prepare("SELECT id FROM employee_time_off WHERE id = ?").bind(id).first();
        if (!current) return json({ error: "Time-off request not found." }, 404);
        if (request.method === "DELETE") {
          await env.DB.prepare("DELETE FROM employee_time_off WHERE id = ?").bind(id).run();
          return json({ ok: true, message: "Time-off request deleted." });
        }
        const body = await readJson(request);
        if (body.status !== undefined) {
          const status = String(body.status);
          if (!["Approved", "Denied"].includes(status)) return json({ error: "Choose Approved or Denied." }, 400);
          await env.DB.prepare("UPDATE employee_time_off SET status = ?, reviewed_at = datetime('now') WHERE id = ?").bind(status, id).run();
        } else {
          const type = String(body.request_type || "").trim();
          const start = String(body.start_date || "").trim();
          const end = String(body.end_date || "").trim();
          const reason = String(body.reason || "").trim();
          if (!["Vacation", "Sick Leave", "Personal"].includes(type) || !/^\\d{4}-\\d{2}-\\d{2}$/.test(start) || !/^\\d{4}-\\d{2}-\\d{2}$/.test(end) || start > end || reason.length > 1000) return json({ error: "Enter a valid request type, dates, and reason under 1,000 characters." }, 400);
          await env.DB.prepare("UPDATE employee_time_off SET request_type = ?, start_date = ?, end_date = ?, reason = ? WHERE id = ?").bind(type, start, end, reason, id).run();
        }
        return json({ ok: true });
      }
      if (url.pathname === "/api/employees" && request.method === "GET") {
        const admin = await validAdmin(request, env); if (!admin) return json({ error: "Sign in required." }, 401);
        if (!canAdmin(admin, ["owner","ceo","coo","operations","finance"])) return json({ error: "Your rank cannot view employee records." }, 403);
        const employeeFields = admin.role === "finance" ? "id, full_name, job_title, pay_rate, active" : "id, full_name, job_title, username, pay_rate, active";
        const result = await env.DB.prepare("SELECT " + employeeFields + " FROM employees WHERE active = 1 ORDER BY full_name").all();
        return json({ employees: result.results || [] });
      }
      if (url.pathname === "/api/employees" && request.method === "POST") {
        const admin = await validAdmin(request, env); if (!admin) return json({ error: "Sign in required." }, 401);
        if (!canAdmin(admin, ["owner","ceo","coo","operations"])) return json({ error: "Your rank cannot create employee accounts." }, 403);
        const body = await readJson(request);
        const name = String(body.full_name || "").trim();
        const assignedTitle = admin.role === "owner" ? String(body.job_title || "Rank 8 — Cleaning Technician").trim() : "Rank 8 — Cleaning Technician";
        if (assignedTitle.toLowerCase().includes("rank 1") || assignedTitle.toLowerCase().includes("founder")) return json({ error: "Owner accounts use the separate owner login." }, 403);
        const username = String(body.username || "").trim().toLowerCase();
        const password = String(body.password || "");
        const rate = Number(body.pay_rate);
        if (!name || name.length > 100 || !/^[a-z0-9._-]{3,40}$/.test(username) || password.length < 8 || password.length > 200 || !Number.isFinite(rate) || rate < 0 || rate > 500) return json({ error: "Enter a name, username (3–40 letters/numbers), password (at least 8 characters), and hourly rate from $0 to $500." }, 400);
        const duplicate = await env.DB.prepare("SELECT id FROM employees WHERE username = ? COLLATE NOCASE").bind(username).first();
        if (duplicate) return json({ error: "That username is already in use. Choose a different username." }, 409);
        try {
          const salt = randomSalt(), hash = await passwordHash(password, salt);
          await env.DB.prepare("INSERT INTO employees (full_name, job_title, username, password_salt, password_hash, pay_rate, active, created_at) VALUES (?, ?, ?, ?, ?, ?, 1, datetime('now'))").bind(name, assignedTitle.slice(0,100), username, salt, hash, rate).run();
        } catch (error) {
          console.error("Employee account creation failed:", error);
          return json({ error: "Employee account creation failed: " + String(error?.message || "Unknown error").slice(0, 240) }, 500);
        }
        return json({ ok: true, message: "Employee login created successfully." }, 201);
      }
      const employeeEdit = url.pathname.match(/^\/api\/employees\/(\d+)$/);
      if (employeeEdit && (request.method === "PATCH" || request.method === "DELETE")) {
        const admin = await validAdmin(request, env); if (!admin) return json({ error: "Sign in required." }, 401);
        if (!canAdmin(admin, ["owner","ceo","coo","operations","finance"])) return json({ error: "Your rank cannot edit employee records." }, 403);
        const id = Number(employeeEdit[1]);
        const current = await env.DB.prepare("SELECT id FROM employees WHERE id = ?").bind(id).first();
        if (!current) return json({ error: "Employee not found." }, 404);
        if (request.method === "DELETE") {
          if (!canAdmin(admin, ["owner","ceo","coo","operations"])) return json({ error: "Your rank cannot deactivate employee accounts." }, 403);
          await env.DB.prepare("UPDATE employees SET active = 0 WHERE id = ?").bind(id).run();
          return json({ ok: true, message: "Employee removed from active list; login blocked and historical records retained." });
        }
        const body = await readJson(request);
        if (admin.role !== "owner" && body.job_title !== undefined) return json({ error: "Only the founders and owners can change employee ranks." }, 403);
        if (admin.role === "finance" && Object.keys(body).some(k => k !== "pay_rate")) return json({ error: "Finance access is limited to pay-rate records." }, 403);
        if (body.pay_rate !== undefined && !["owner","finance"].includes(admin.role)) return json({ error: "Only owners or Finance can change pay rates." }, 403);
        const updates = [];
        const values = [];
        if (body.full_name !== undefined) { const v=String(body.full_name).trim(); if(!v||v.length>100)return json({error:"Enter a valid employee name."},400); updates.push("full_name = ?");values.push(v); }
        if (body.job_title !== undefined) { const v=String(body.job_title).trim(); if(!v||v.length>100)return json({error:"Enter a valid job title or rank (1–100 characters)."},400); updates.push("job_title = ?");values.push(v); }
        if (body.username !== undefined) { const v=String(body.username).trim().toLowerCase();if(!/^[a-z0-9._-]{3,40}$/.test(v))return json({error:"Username must be 3–40 letters, numbers, dots, underscores, or hyphens."},400);updates.push("username = ?");values.push(v); }
        if (body.pay_rate !== undefined) { const v=Number(body.pay_rate);if(!Number.isFinite(v)||v<0||v>500)return json({error:"Hourly rate must be from $0 to $500."},400);updates.push("pay_rate = ?");values.push(v); }
        if (body.active !== undefined) { updates.push("active = ?");values.push(body.active?1:0); }
        if (body.password !== undefined && String(body.password).length) { const p=String(body.password);if(p.length<8||p.length>200)return json({error:"New password must be at least 8 characters."},400);const salt=randomSalt();updates.push("password_salt = ?","password_hash = ?");values.push(salt,await passwordHash(p,salt)); }
        if (!updates.length) return json({error:"No changes supplied."},400);
        values.push(id);
        try { await env.DB.prepare("UPDATE employees SET "+updates.join(", ")+" WHERE id = ?").bind(...values).run(); }
        catch { return json({error:"Could not update employee. The username may already be in use."},409); }
        return json({ok:true});
      }
      const requestEdit = url.pathname.match(/^\/api\/requests\/(\d+)$/);
      if (requestEdit && (request.method === "PATCH" || request.method === "DELETE")) {
        const admin = await validAdmin(request, env); if (!admin) return json({error:"Sign in required."},401);
        if (request.method === "DELETE" && !canAdmin(admin, ["owner","ceo"])) return json({error:"Only owners or the CEO can delete customer requests."},403);
        if (request.method === "PATCH" && !canAdmin(admin, ["owner","ceo","coo","finance","operations"])) return json({error:"Your rank cannot edit customer requests."},403);
        const id=Number(requestEdit[1]);
        const existing=await env.DB.prepare("SELECT id, name, company, email, phone, property_type, frequency, details, amount_due, payment_url, payment_status, paid_amount FROM quote_requests WHERE id = ?").bind(id).first();
        if(!existing)return json({error:"Quote request not found."},404);
        if(request.method==="DELETE"){await env.DB.prepare("DELETE FROM quote_requests WHERE id = ?").bind(id).run();return json({ok:true});}
        const body=await readJson(request);
        if (admin.role === "finance" && Object.keys(body).some(k => !["amount_due","payment_url","payment_status"].includes(k))) return json({error:"Finance access is limited to payment fields."},403);
        if (["name","company","email","phone","property_type","frequency","details"].some(k=>body[k]!==undefined)) {
          const name=String(body.name??existing.name).trim(),email=String(body.email??existing.email).trim(),property=String(body.property_type??existing.property_type).trim();
          if(!name||name.length>120||!email||email.length>254||!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)||!property||property.length>100)return json({error:"Enter a valid name, email, and property type."},400);
          await env.DB.prepare("UPDATE quote_requests SET name=?, company=?, email=?, phone=?, property_type=?, frequency=?, details=? WHERE id=?").bind(name,String(body.company??existing.company??"").slice(0,160),email,String(body.phone??existing.phone??"").slice(0,60),property,String(body.frequency??existing.frequency??"").slice(0,80),String(body.details??existing.details??"").slice(0,4000),id).run();
        }
        if (body.amount_due !== undefined || body.payment_url !== undefined || body.payment_status !== undefined) {
          const amount=body.amount_due===undefined?Number(existing.amount_due||0):Number(body.amount_due);
          const link=body.payment_url===undefined?existing.payment_url:String(body.payment_url||"").trim();
          const status=body.payment_status===undefined?String(existing.payment_status||"Unpaid"):String(body.payment_status);
          if(!Number.isFinite(amount)||amount<0||amount>10000000)return json({error:"Enter a valid amount."},400);
          if(link&&link.length>2000)return json({error:"Payment link is too long."},400);
          if(link&&!/^https:\/\//i.test(link))return json({error:"Payment link must start with https://"},400);
          if(!["Unpaid","Paid"].includes(status))return json({error:"Payment status must be Unpaid or Paid."},400);
          const paid= status==="Paid" ? amount : 0;
          await env.DB.prepare("UPDATE quote_requests SET amount_due=?, payment_url=?, payment_status=?, paid_amount=?, paid_at=CASE WHEN ?='Paid' THEN COALESCE(paid_at,datetime('now')) ELSE NULL END WHERE id=?").bind(amount,link,status,paid,status,id).run();
        }
        return json({ok:true});
      }
      const timeEdit = url.pathname.match(/^\/api\/time-entries\/(\d+)$/);
      if (timeEdit && (request.method === "PATCH" || request.method === "DELETE")) {
        const admin = await validAdmin(request, env); if (!admin) return json({error:"Sign in required."},401);
        if (request.method === "DELETE" && !canAdmin(admin, ["owner","ceo"])) return json({error:"Only owners or the CEO can delete time records."},403);
        if (request.method === "PATCH" && !canAdmin(admin, ["owner","ceo","coo","finance"])) return json({error:"Your rank cannot edit time records."},403);
        const id=Number(timeEdit[1]);
        const current=await env.DB.prepare("SELECT id FROM employee_time_entries WHERE id = ?").bind(id).first();
        if(!current)return json({error:"Time record not found."},404);
        if(request.method==="DELETE"){await env.DB.prepare("DELETE FROM employee_time_entries WHERE id = ?").bind(id).run();return json({ok:true});}
        const body=await readJson(request),action=String(body.action||""),created=String(body.created_at||"").trim();
        if(action!=="Clock In"&&action!=="Clock Out")return json({error:"Action must be Clock In or Clock Out."},400);
        if(!/^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}$/.test(created))return json({error:"Use date and time format YYYY-MM-DD HH:MM:SS."},400);
        await env.DB.prepare("UPDATE employee_time_entries SET action=?, created_at=? WHERE id=?").bind(action,created.replace("T"," "),id).run();
        return json({ok:true});
      }
      if (url.pathname === "/api/jobs" && (request.method === "GET" || request.method === "POST")) {
        const admin = await validAdmin(request, env); if (!admin) return json({error:"Sign in required."},401);
        if (!canAdmin(admin, ["owner","ceo","coo","operations","supervisor"])) return json({error:"Your rank cannot manage cleaning schedules."},403);
        await ensureOperationsTables(env);
        if (request.method === "GET") {
          const result = await env.DB.prepare("SELECT j.id,j.customer_name,j.location,j.service_date,j.start_time,j.employee_id,j.status,j.notes,e.full_name AS employee_name FROM cleaning_jobs j LEFT JOIN employees e ON e.id=j.employee_id ORDER BY j.service_date DESC,j.start_time DESC LIMIT 500").all();
          return json({jobs:result.results||[]});
        }
        const b=await readJson(request),customer=String(b.customer_name||"").trim(),location=String(b.location||"").trim(),date=String(b.service_date||""),time=String(b.start_time||""),notes=String(b.notes||"").trim(),employeeId=b.employee_id?Number(b.employee_id):null;
        if(!customer||customer.length>160||!/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/.test(date)||(time&&!/^([01][0-9]|2[0-3]):[0-5][0-9]$/.test(time))||location.length>300||notes.length>1000)return json({error:"Enter a customer, valid service date, and valid optional time, location, and notes."},400);
        if(employeeId!==null){const e=await env.DB.prepare("SELECT id FROM employees WHERE id=? AND active=1").bind(employeeId).first();if(!e)return json({error:"Choose an active employee."},400);}
        await env.DB.prepare("INSERT INTO cleaning_jobs (customer_name,location,service_date,start_time,employee_id,status,notes) VALUES (?,?,?,?,?,'Scheduled',?)").bind(customer,location,date,time||null,employeeId,notes).run();
        return json({ok:true},201);
      }
      const jobEdit=url.pathname.match(/^\/api\/jobs\/(\d+)$/);
      if(jobEdit&&(request.method==="PATCH"||request.method==="DELETE")){
        const admin=await validAdmin(request,env);if(!admin)return json({error:"Sign in required."},401);
        if(!canAdmin(admin,["owner","ceo","coo","operations"]))return json({error:"Your rank cannot change cleaning jobs."},403);
        await ensureOperationsTables(env);const id=Number(jobEdit[1]);
        if(request.method==="DELETE"){await env.DB.prepare("DELETE FROM cleaning_jobs WHERE id=?").bind(id).run();return json({ok:true});}
        const b=await readJson(request),status=String(b.status||"");
        if(!["Scheduled","In Progress","Completed","Cancelled"].includes(status))return json({error:"Choose a valid job status."},400);
        await env.DB.prepare("UPDATE cleaning_jobs SET status=? WHERE id=?").bind(status,id).run();return json({ok:true});
      }
      if (url.pathname === "/api/expenses" && (request.method === "GET" || request.method === "POST")) {
        const admin=await validAdmin(request,env);if(!admin)return json({error:"Sign in required."},401);
        if(!canAdmin(admin,["owner","ceo","finance"]))return json({error:"Your rank cannot view or record expenses."},403);
        await ensureOperationsTables(env);
        if(request.method==="GET"){
          const rows=await env.DB.prepare("SELECT id,category,amount,vendor,expense_date,notes FROM business_expenses ORDER BY expense_date DESC,id DESC LIMIT 500").all();
          const total=await env.DB.prepare("SELECT COALESCE(SUM(amount),0) AS total FROM business_expenses").first();
          const rev=await env.DB.prepare("SELECT COALESCE(SUM(paid_amount),0) AS revenue FROM quote_requests").first();
          return json({expenses:rows.results||[],total:Number(total?.total||0),revenue:Number(rev?.revenue||0),profit:Number(rev?.revenue||0)-Number(total?.total||0)});
        }
        const b=await readJson(request),category=String(b.category||"").trim(),amount=Number(b.amount),vendor=String(b.vendor||"").trim(),date=String(b.expense_date||""),notes=String(b.notes||"").trim();
        if(!category||category.length>80||!Number.isFinite(amount)||amount<=0||amount>10000000||!/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/.test(date)||vendor.length>160||notes.length>1000)return json({error:"Enter a category, valid amount and date. Vendor and notes must be under their limits."},400);
        await env.DB.prepare("INSERT INTO business_expenses(category,amount,vendor,expense_date,notes) VALUES(?,?,?,?,?)").bind(category,amount,vendor,date,notes).run();return json({ok:true},201);
      }
      const expenseEdit=url.pathname.match(/^\/api\/expenses\/(\d+)$/);
      if(expenseEdit&&request.method==="DELETE"){
        const admin=await validAdmin(request,env);if(!admin)return json({error:"Sign in required."},401);
        if(!canAdmin(admin,["owner","ceo","finance"]))return json({error:"Your rank cannot delete expenses."},403);
        await ensureOperationsTables(env);await env.DB.prepare("DELETE FROM business_expenses WHERE id=?").bind(Number(expenseEdit[1])).run();return json({ok:true});
      }
      if (url.pathname === "/api/login" && request.method === "POST") {
        const body = await readJson(request);
        const username = String(body.username || "").trim().toLowerCase();
        const password = String(body.password || "");
        const configuredUsername = String(env.ADMIN_USERNAME || "").trim();
        const configuredPassword = String(env.ADMIN_PASSWORD || "");
        if (!configuredUsername || !configuredPassword) {
          return json({ error: "Admin login is not fully configured. Check ADMIN_USERNAME and ADMIN_PASSWORD in this Worker environment." }, 503);
        }
        if (!env.SESSION_SECRET) {
          return json({ error: "Admin login is missing SESSION_SECRET in this Worker environment." }, 503);
        }
        if (username === configuredUsername.toLowerCase()) {
          if (password !== configuredPassword) return json({ error: "Incorrect username or password. Check that the credentials match the secrets for this website environment." }, 401);
          const token = await makeSession(env, configuredUsername);
          return json({ ok: true, role: "owner" }, 200, { "set-cookie": COOKIE_NAME + "=" + encodeURIComponent(token) + "; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=" + SESSION_SECONDS });
        }
        const employee = await env.DB.prepare("SELECT id, password_salt, password_hash, job_title FROM employees WHERE username = ? COLLATE NOCASE AND active = 1").bind(username).first();
        if (!employee || await passwordHash(password, employee.password_salt) !== employee.password_hash) return json({ error: "Incorrect username or password." }, 401);
        const role = roleForTitle(employee.job_title);
        if (!["ceo", "coo", "finance", "operations", "supervisor"].includes(role)) return json({ error: "This rank uses the Employee Portal. Please sign in at /employee." }, 403);
        const token = await makeSession(env, "employee:" + employee.id);
        return json({ ok: true, role }, 200, { "set-cookie": COOKIE_NAME + "=" + encodeURIComponent(token) + "; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=" + SESSION_SECONDS });
      }
      if (url.pathname === "/api/logout" && request.method === "POST") return json({ ok: true }, 200, { "set-cookie": COOKIE_NAME + "=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0" });
      if (url.pathname === "/api/quotes" && request.method === "POST") {
        const body = await readJson(request);
        const name = String(body.name || "").trim(), email = String(body.email || "").trim(), property = String(body.type || "").trim();
        if (!name || !email || !property || name.length > 120 || email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return json({ error: "Please provide a valid name, email, and property type." }, 400);
        await env.DB.prepare("INSERT INTO quote_requests (name, company, email, phone, property_type, frequency, details, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, datetime('now'))").bind(name, String(body.company || "").slice(0, 160), email, String(body.phone || "").slice(0, 60), property.slice(0, 100), String(body.frequency || "").slice(0, 80), String(body.details || "").slice(0, 4000)).run();
        return json({ ok: true }, 201);
      }
      if (url.pathname === "/api/time-entries" && request.method === "GET") {
        const admin = await validAdmin(request, env); if (!admin) return json({ error: "Sign in required." }, 401);
        if (!canAdmin(admin, ["owner","ceo","coo","operations","finance","supervisor"])) return json({ error: "Your rank cannot view time records." }, 403);
        const result = await env.DB.prepare("SELECT id, employee, action, created_at FROM employee_time_entries ORDER BY id DESC LIMIT 500").all();
        return json({ entries: result.results || [] });
      }
      if (url.pathname === "/api/revenue" && request.method === "GET") {
        const admin = await validAdmin(request, env); if (!admin) return json({error:"Sign in required."},401);
        if (!canAdmin(admin, ["owner","ceo","finance"])) return json({error:"Your rank cannot view financial reports."},403);
        const totals=await env.DB.prepare("SELECT COALESCE(SUM(paid_amount),0) AS total_revenue, SUM(CASE WHEN payment_status='Paid' THEN 1 ELSE 0 END) AS paid_count, COALESCE(SUM(CASE WHEN COALESCE(payment_status,'Unpaid')!='Paid' THEN amount_due ELSE 0 END),0) AS outstanding_total FROM quote_requests").first();
        return json(totals||{total_revenue:0,paid_count:0,outstanding_total:0});
      }
      if (url.pathname === "/api/requests" && request.method === "POST") {
        const admin = await validAdmin(request, env); if (!admin) return json({ error: "Sign in required." }, 401);
        if (!canAdmin(admin, ["owner","ceo","coo","operations"])) return json({ error: "Your rank cannot create customer records." }, 403);
        const body = await readJson(request);
        const name = String(body.name || "").trim(), email = String(body.email || "").trim(), property = String(body.type || "").trim();
        if (!name || name.length > 120 || !email || email.length > 254 || !/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(email) || !property || property.length > 100) return json({ error: "Enter a valid customer name, email, and property type." }, 400);
        await env.DB.prepare("INSERT INTO quote_requests (name, company, email, phone, property_type, frequency, details, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, datetime('now'))").bind(name, String(body.company || "").slice(0, 160), email, String(body.phone || "").slice(0, 60), property, String(body.frequency || "").slice(0, 80), String(body.details || "").slice(0, 4000)).run();
        return json({ ok: true }, 201);
      }
      if (url.pathname === "/api/requests" && request.method === "GET") {
        const admin = await validAdmin(request, env); if (!admin) return json({ error: "Sign in required." }, 401);
        if (!canAdmin(admin, ["owner","ceo","coo","finance","operations"])) return json({ error: "Your rank cannot view customer requests." }, 403);
        const result = await env.DB.prepare("SELECT id, name, company, email, phone, property_type, frequency, details, created_at, amount_due, payment_url, payment_status, paid_amount FROM quote_requests ORDER BY id DESC LIMIT 500").all();
        return json({ requests: result.results || [] });
      }
      if (url.pathname === "/handbook") {
        const admin = await validAdmin(request, env);
        const employee = admin ? null : await validEmployee(request, env);
        if (!admin && !employee) return Response.redirect(new URL("/employee", request.url).toString(), 302);
        return new Response(handbookPage(), { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } });
      }
      if (url.pathname === "/admin") {
        const admin = await validAdmin(request, env);
        if (!admin) return Response.redirect(new URL("/", request.url).toString(), 302);
        return new Response(adminPage(admin.role), { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } });
      }
      if (url.pathname.startsWith("/api/")) return json({ error: "Not found." }, 404);
      return env.ASSETS.fetch(request);
    } catch (error) {
      return json({ error: "The request could not be completed." }, 500);
    }
  }
};+Number(d.profit||0).toFixed(2);document.getElementById('expenseRows').innerHTML=(d.expenses||[]).map(x=>'<tr><td>'+esc(x.expense_date)+'</td><td>'+esc(x.category)+'</td><td>'+esc(x.vendor||'')+'<br>'+esc(x.notes||'')+'</td><td>try{const [a,b,c]=await Promise.all([fetch('/api/requests'),fetch('/api/employees'),fetch('/api/revenue')]);if([a,b,c].some(r=>r.status===401)){location.href='/';return}if(!a.ok||!b.ok||!c.ok)throw Error('Could not load all dashboard totals.');const [requests,employees,revenue]=await Promise.all([a.json(),b.json(),c.json()]);document.getElementById('ovCustomers').textContent=(requests.requests||[]).length;document.getElementById('ovEmployees').textContent=(employees.employees||[]).filter(x=>x.active).length;document.getElementById('ovRevenue').textContent='$'+Number(revenue.total_revenue||0).toFixed(2);document.getElementById('ovOutstanding').textContent='$'+Number(revenue.outstanding_total||0).toFixed(2);document.getElementById('overviewMessage').textContent='Dashboard updated just now.'}catch(e){document.getElementById('overviewMessage').textContent=e.message||'Could not load business overview.'}}
async function send(url,method,body){const r=await fetch(url,{method,headers:{'Content-Type':'application/json'},body:body?JSON.stringify(body):undefined});const d=await r.json();if(!r.ok)throw Error(d.error||'Request failed');return d}
const customerForm=document.getElementById('customerForm');if(customerForm)customerForm.onsubmit=async e=>{e.preventDefault();const f=e.currentTarget,b=Object.fromEntries(new FormData(f));const m=document.getElementById('customerMessage');try{await send('/api/requests','POST',b);f.reset();m.textContent='Customer added.';m.className='muted';await load();}catch(err){m.textContent=err.message;m.className='error'}};
 async function load(){try{const r=await fetch('/api/requests');if(r.status===401){location.href='/';return}const d=await r.json();document.getElementById('message').textContent=d.requests.length+' request(s)';document.getElementById('rows').innerHTML=d.requests.map(x=>'<tr><td>'+esc(new Date(x.created_at.replace(' ','T')+'Z').toLocaleString())+'</td><td>'+esc(x.name)+'<br>'+esc(x.company)+'</td><td>'+esc(x.email)+'<br>'+esc(x.phone)+'</td><td>'+esc(x.property_type)+'</td><td>'+esc(x.frequency)+'</td><td>'+esc(x.details)+'</td><td><button class="btn secondary" onclick="editRequest('+x.id+')">Edit</button><button class="btn danger" onclick="deleteRequest('+x.id+')">Delete</button></td></tr>').join('')||'<tr><td colspan="7">No quote requests yet.</td></tr>'}catch(e){document.getElementById('message').textContent='Could not load requests.'}}
async function loadClock(){try{const r=await fetch('/api/time-entries');if(r.status===401){location.href='/';return}const d=await r.json();document.getElementById('clockMessage').textContent=d.entries.length+' time entries';document.getElementById('clockRows').innerHTML=d.entries.map(x=>'<tr><td>'+esc(x.employee)+'</td><td>'+esc(x.action)+'</td><td>'+esc(new Date(x.created_at.replace(' ','T')+'Z').toLocaleString())+'</td><td><button class="btn secondary" onclick="editEntry('+x.id+',\''+x.action+'\','+JSON.stringify(x.created_at).replace(/"/g,"&quot;")+')">Edit</button><button class="btn danger" onclick="deleteEntry('+x.id+')">Delete</button></td></tr>').join('')||'<tr><td colspan="4">No time entries yet.</td></tr>'}catch(e){document.getElementById('clockMessage').textContent='Could not load time entries.'}}
async function loadEmployees(){try{const r=await fetch('/api/employees');if(r.status===401){location.href='/';return}const d=await r.json();document.getElementById('employeeRows').innerHTML=d.employees.map(x=>'<tr><td>'+esc(x.full_name)+'</td><td>'+esc(x.job_title||'Cleaning Technician')+'</td><td>'+esc(x.username)+'</td><td>$'+Number(x.pay_rate).toFixed(2)+'/hr</td><td>'+(x.active?'Active':'Disabled')+'</td><td><button class="btn secondary" onclick="editEmployee('+x.id+')">Edit</button><button class="btn danger" onclick="deleteEmployee('+x.id+')">Delete</button><button class="btn secondary" onclick="toggleEmployee('+x.id+','+(x.active?1:0)+')">'+(x.active?'Deactivate':'Reactivate')+'</button></td></tr>').join('')||'<tr><td colspan="6">No employee accounts yet.</td></tr>'}catch(e){document.getElementById('employeeMessage').textContent='Could not load employee accounts.'}}
window.editEmployee=async(id)=>{try{const r=await fetch('/api/employees');const d=await r.json();const x=d.employees.find(v=>v.id===id);if(!x)return;const full_name=prompt('Employee full name:',x.full_name);if(full_name===null)return;const changes={full_name};if(ADMIN_ROLE==='owner'){const job_title=prompt('Job title / rank:',x.job_title||'Cleaning Technician');if(job_title===null)return;changes.job_title=job_title;}const username=prompt('Login username:',x.username);if(username===null)return;changes.username=username;const password=prompt('New password (leave blank to keep current password):','');if(password===null)return;if(password)changes.password=password;await send('/api/employees/'+id,'PATCH',changes);document.getElementById('employeeMessage').textContent='Employee updated.';loadEmployees()}catch(e){alert(e.message)}};
window.toggleEmployee=async(id,active)=>{if(!confirm(active?'Deactivate this employee login? Their time records will be kept.':'Reactivate this employee login?'))return;try{await send('/api/employees/'+id,'PATCH',{active:!active});loadEmployees()}catch(e){alert(e.message)}};
window.deleteEmployee=async id=>{if(!confirm('Remove this employee from the active employee list and block their login? Their time-clock and vacation records will be kept for your business records.'))return;try{await send('/api/employees/'+id,'DELETE');document.getElementById('employeeMessage').textContent='Employee removed from the active list. Login blocked; historical records kept.';loadEmployees()}catch(e){alert(e.message)}};
async function loadPayments(){try{const r=await fetch('/api/requests');if(r.status===401){location.href='/';return}const d=await r.json();const requests=d.requests||[];window._paymentRequests=requests;document.getElementById('paymentMessage').textContent=requests.length+' quote(s)';document.getElementById('paymentRows').innerHTML=requests.map(x=>'<tr><td>'+esc(x.name)+'<br>'+esc(x.email)+'</td><td><input id="amount-'+x.id+'" type="number" min="0" step="0.01" value="'+Number(x.amount_due||0).toFixed(2)+'" style="width:105px"></td><td><input id="paylink-'+x.id+'" type="url" placeholder="Paste Stripe / Square link" value="'+esc(x.payment_url||'')+'" style="width:210px"></td><td><select id="paystatus-'+x.id+'"><option value="Unpaid" '+(x.payment_status!=='Paid'?'selected':'')+'>Unpaid</option><option value="Paid" '+(x.payment_status==='Paid'?'selected':'')+'>Paid</option></select></td><td><button class="btn secondary" onclick="savePayment('+x.id+')">Save</button><button class="btn" onclick="sendPaymentLink('+x.id+')">Email link</button></td></tr>').join('')||'<tr><td colspan="5">No quote requests yet.</td></tr>';const rev=await fetch('/api/revenue');if(rev.ok){const v=await rev.json();document.getElementById('revenueTotal').textContent='$'+Number(v.total_revenue||0).toFixed(2);document.getElementById('paidCount').textContent=String(v.paid_count||0);document.getElementById('outstandingTotal').textContent='$'+Number(v.outstanding_total||0).toFixed(2)}}catch(e){document.getElementById('paymentMessage').textContent='Could not load payments.'}}
window.savePayment=async id=>{try{const amount=Number(document.getElementById('amount-'+id).value),payment_url=document.getElementById('paylink-'+id).value.trim(),payment_status=document.getElementById('paystatus-'+id).value;if(!Number.isFinite(amount)||amount<0)throw Error('Enter a valid amount.');await send('/api/requests/'+id,'PATCH',{amount_due:amount,payment_url,payment_status});document.getElementById('paymentMessage').textContent='Payment details saved.';await loadPayments()}catch(e){alert(e.message)}};
window.sendPaymentLink=id=>{const amount=Number(document.getElementById('amount-'+id).value),link=document.getElementById('paylink-'+id).value.trim(),q=(window._paymentRequests||[]).find(x=>x.id===id);if(!link){alert('Add a payment link and save it first.');return}if(!/^https:\/\//i.test(link)){alert('Payment link must start with https://');return}const email=q&&q.email||'';if(!email){alert('This quote has no customer email address.');return}const subject=encodeURIComponent('Payment for The Top Right Cleaning');const body=encodeURIComponent('Hello '+(q.name||'')+',\n\nHere is your payment link for $'+amount.toFixed(2)+':\n'+link+'\n\nThank you,\nThe Top Right Cleaning');location.href='mailto:'+encodeURIComponent(email)+'?subject='+subject+'&body='+body};
async function loadTimeOff(){try{const r=await fetch('/api/time-off');if(r.status===401){location.href='/';return}const d=await r.json();document.getElementById('timeOffMessage').textContent=d.requests.length+' request(s)';document.getElementById('timeOffRows').innerHTML=d.requests.map(x=>'<tr><td>'+esc(x.employee_name)+'</td><td>'+esc(x.request_type)+'</td><td>'+esc(x.start_date)+' to '+esc(x.end_date)+'</td><td>'+esc(x.reason||'—')+'</td><td>'+esc(x.created_at)+'</td><td><strong>'+esc(x.status)+'</strong><br>'+(x.status==='Pending'?'<button class="btn secondary" onclick="updateTimeOff('+x.id+',&#39;Approved&#39;)">Approve</button><button class="btn danger" onclick="updateTimeOff('+x.id+',&#39;Denied&#39;)">Deny</button>':'')+'<button class="btn secondary" onclick="editTimeOff('+x.id+')">Edit</button><button class="btn danger" onclick="deleteTimeOff('+x.id+')">Delete</button></td></tr>').join('')||'<tr><td colspan="6">No time-off requests yet.</td></tr>'}catch(e){document.getElementById('timeOffMessage').textContent='Could not load time-off requests.'}}window.updateTimeOff=async(id,status)=>{try{await send('/api/time-off/'+id,'PATCH',{status});await loadTimeOff()}catch(e){alert(e.message)}};window.editTimeOff=async id=>{try{const r=await fetch('/api/time-off');const d=await r.json();const x=(d.requests||[]).find(v=>v.id===id);if(!x)return;const request_type=prompt('Request type (Vacation, Sick Leave, Personal):',x.request_type);if(request_type===null)return;const start_date=prompt('Start date (YYYY-MM-DD):',x.start_date);if(start_date===null)return;const end_date=prompt('End date (YYYY-MM-DD):',x.end_date);if(end_date===null)return;const reason=prompt('Reason:',x.reason||'');if(reason===null)return;await send('/api/time-off/'+id,'PATCH',{request_type,start_date,end_date,reason});await loadTimeOff()}catch(e){alert(e.message)}};window.deleteTimeOff=async id=>{if(!confirm('Permanently delete this time-off request?'))return;try{await send('/api/time-off/'+id,'DELETE');await loadTimeOff()}catch(e){alert(e.message)}};
window.editRequest=async id=>{const r=await fetch('/api/requests');const d=await r.json();const x=d.requests.find(v=>v.id===id);if(!x)return;const name=prompt('Customer name:',x.name);if(name===null)return;const company=prompt('Company:',x.company||'');if(company===null)return;const email=prompt('Email:',x.email);if(email===null)return;const phone=prompt('Phone:',x.phone||'');if(phone===null)return;const property_type=prompt('Property type:',x.property_type);if(property_type===null)return;const frequency=prompt('Cleaning frequency:',x.frequency||'');if(frequency===null)return;const details=prompt('Request details:',x.details||'');if(details===null)return;try{await send('/api/requests/'+id,'PATCH',{name,company,email,phone,property_type,frequency,details});load()}catch(e){alert(e.message)}};
window.deleteRequest=async id=>{if(!confirm('Permanently delete this customer quote request?'))return;try{await send('/api/requests/'+id,'DELETE');load()}catch(e){alert(e.message)}};
window.editEntry=async(id,action,created)=>{const nextAction=prompt('Entry action (Clock In or Clock Out):',action);if(nextAction===null)return;const date=prompt('Date and time (YYYY-MM-DD HH:MM:SS):',created);if(date===null)return;try{await send('/api/time-entries/'+id,'PATCH',{action:nextAction,created_at:date});loadClock()}catch(e){alert(e.message)}};
window.deleteEntry=async id=>{if(!confirm('Permanently delete this time-clock record?'))return;try{await send('/api/time-entries/'+id,'DELETE');loadClock()}catch(e){alert(e.message)}};
const employeeForm=document.getElementById('employeeForm');if(employeeForm)employeeForm.onsubmit=async e=>{e.preventDefault();const f=e.currentTarget,b=Object.fromEntries(new FormData(f));b.pay_rate=Number(b.pay_rate);const m=document.getElementById('employeeMessage');try{await send('/api/employees','POST',b);f.reset();m.textContent='Employee login created.';m.className='muted';loadEmployees()}catch(err){m.textContent=err.message;m.className='error'}};
document.getElementById('logout').onclick=async()=>{await fetch('/api/logout',{method:'POST'});location.href='/'};if(['owner','ceo'].includes(ADMIN_ROLE))loadOverview();if(allowedTabs.includes('requests'))load().then(()=>{if(ADMIN_ROLE==='finance')document.querySelectorAll('#rows button').forEach(b=>b.remove());if(['coo','operations'].includes(ADMIN_ROLE))document.querySelectorAll('#rows button.danger').forEach(b=>b.remove())});if(allowedTabs.includes('time'))loadClock().then(()=>{if(ADMIN_ROLE==='supervisor')document.querySelectorAll('#clockRows button').forEach(b=>b.remove())});if(allowedTabs.includes('employees'))loadEmployees().then(()=>{if(ADMIN_ROLE==='finance')document.querySelectorAll('#employeeRows button').forEach(b=>b.remove())});if(allowedTabs.includes('timeoff'))loadTimeOff().then(()=>{if(ADMIN_ROLE==='supervisor')document.querySelectorAll('#timeOffRows button').forEach(b=>b.remove())});if(allowedTabs.includes('payments'))loadPayments();
</script></body></html>`;
}
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    try {
      if (url.pathname === "/employee" || url.pathname === "/employee/") {
        return env.ASSETS.fetch(new Request(new URL("/employee.html", request.url).toString(), { headers: request.headers }));
      }
      if (url.pathname === "/api/employee/login" && request.method === "POST") {
        const body = await readJson(request);
        const username = String(body.username || "").trim().toLowerCase();
        const password = String(body.password || "");
        const employee = await env.DB.prepare("SELECT id, password_salt, password_hash FROM employees WHERE username = ? AND active = 1").bind(username).first();
        if (!employee || await passwordHash(password, employee.password_salt) !== employee.password_hash) return json({ error: "Incorrect employee username or password." }, 401);
        const token = await makeSession(env, employee.id);
        return json({ ok: true }, 200, { "set-cookie": EMPLOYEE_COOKIE + "=" + encodeURIComponent(token) + "; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=" + SESSION_SECONDS });
      }
      if (url.pathname === "/api/employee/logout" && request.method === "POST") {
        return json({ ok: true }, 200, { "set-cookie": EMPLOYEE_COOKIE + "=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0" });
      }
      if (url.pathname === "/api/employee/me" && request.method === "GET") {
        const id = await validEmployee(request, env);
        if (!id) return json({ error: "Sign in required." }, 401);
        const employee = await env.DB.prepare("SELECT full_name, job_title, username, pay_rate FROM employees WHERE id = ?").bind(id).first();
        return json({ employee });
      }
      if (url.pathname === "/api/employee/hours" && request.method === "GET") {
        const id = await validEmployee(request, env);
        if (!id) return json({ error: "Sign in required." }, 401);
        const result = await env.DB.prepare("SELECT action, created_at FROM employee_time_entries WHERE employee_id = ? ORDER BY id ASC").bind(id).all();
        let open = null, totalMs = 0;
        for (const entry of (result.results || [])) {
          const timestamp = new Date(entry.created_at.replace(" ", "T") + "Z").getTime();
          if (entry.action === "Clock In") open = timestamp;
          else if (open !== null) { totalMs += Math.max(0, timestamp - open); open = null; }
        }
        const currentMs = open === null ? 0 : Math.max(0, Date.now() - open);
        return json({ entries: (result.results || []).slice().reverse().slice(0, 100), total_seconds: Math.floor((totalMs + currentMs) / 1000), clocked_in: open !== null });
      }
      if (url.pathname === "/api/employee/clock" && request.method === "POST") {
        const id = await validEmployee(request, env);
        if (!id) return json({ error: "Please sign in again." }, 401);
        const body = await readJson(request), action = String(body.action || "");
        if (action !== "Clock In" && action !== "Clock Out") return json({ error: "Choose Clock In or Clock Out." }, 400);
        const employee = await env.DB.prepare("SELECT full_name FROM employees WHERE id = ?").bind(id).first();
        const last = await env.DB.prepare("SELECT action FROM employee_time_entries WHERE employee_id = ? ORDER BY id DESC LIMIT 1").bind(id).first();
        if ((action === "Clock In" && last && last.action === "Clock In") || (action === "Clock Out" && (!last || last.action === "Clock Out"))) return json({ error: action === "Clock In" ? "You are already clocked in." : "You are not clocked in." }, 409);
        await env.DB.prepare("INSERT INTO employee_time_entries (employee, employee_id, action, created_at) VALUES (?, ?, ?, datetime('now'))").bind(employee.full_name, id, action).run();
        return json({ ok: true, message: action === "Clock In" ? "You are clocked in." : "You are clocked out." }, 201);
      }
      if (url.pathname === "/api/employee/time-off" && request.method === "GET") {
        const id = await validEmployee(request, env);
        if (!id) return json({ error: "Sign in required." }, 401);
        const result = await env.DB.prepare("SELECT id, request_type, start_date, end_date, reason, status, admin_note, created_at FROM employee_time_off WHERE employee_id = ? ORDER BY id DESC LIMIT 100").bind(id).all();
        return json({ requests: result.results || [] });
      }
      if (url.pathname === "/api/employee/time-off" && request.method === "POST") {
        const id = await validEmployee(request, env);
        if (!id) return json({ error: "Please sign in again." }, 401);
        const body = await readJson(request);
        const type = String(body.request_type || "").trim(), start = String(body.start_date || "").trim(), end = String(body.end_date || "").trim(), reason = String(body.reason || "").trim();
        if (!["Vacation","Sick Leave","Personal"].includes(type) || !/^\d{4}-\d{2}-\d{2}$/.test(start) || !/^\d{4}-\d{2}-\d{2}$/.test(end) || start > end || reason.length > 1000) return json({ error: "Choose a request type, valid start and end dates, and a reason under 1,000 characters." }, 400);
        await env.DB.prepare("INSERT INTO employee_time_off (employee_id, request_type, start_date, end_date, reason, status, created_at) VALUES (?, ?, ?, ?, ?, 'Pending', datetime('now'))").bind(id, type, start, end, reason).run();
        return json({ ok: true, message: "Your time-off request was submitted to management." }, 201);
      }
      if (url.pathname === "/api/time-off" && request.method === "GET") {
        const admin = await validAdmin(request, env); if (!admin) return json({ error: "Sign in required." }, 401);
        if (!canAdmin(admin, ["owner","ceo","coo","operations","supervisor"])) return json({ error: "Your rank cannot view time-off requests." }, 403);
        const result = await env.DB.prepare("SELECT t.id, e.full_name AS employee_name, t.request_type, t.start_date, t.end_date, t.reason, t.status, t.created_at FROM employee_time_off t JOIN employees e ON e.id = t.employee_id ORDER BY CASE t.status WHEN 'Pending' THEN 0 ELSE 1 END, t.id DESC LIMIT 500").all();
        return json({ requests: result.results || [] });
      }
      const timeOffEdit = url.pathname.match(/^\/api\/time-off\/(\d+)$/);
      if (timeOffEdit && (request.method === "PATCH" || request.method === "DELETE")) {
        const admin = await validAdmin(request, env); if (!admin) return json({ error: "Sign in required." }, 401);
        if (!canAdmin(admin, ["owner","ceo","coo","operations"])) return json({ error: "Your rank cannot change time-off requests." }, 403);
        const id = Number(timeOffEdit[1]);
        const current = await env.DB.prepare("SELECT id FROM employee_time_off WHERE id = ?").bind(id).first();
        if (!current) return json({ error: "Time-off request not found." }, 404);
        if (request.method === "DELETE") {
          await env.DB.prepare("DELETE FROM employee_time_off WHERE id = ?").bind(id).run();
          return json({ ok: true, message: "Time-off request deleted." });
        }
        const body = await readJson(request);
        if (body.status !== undefined) {
          const status = String(body.status);
          if (!["Approved", "Denied"].includes(status)) return json({ error: "Choose Approved or Denied." }, 400);
          await env.DB.prepare("UPDATE employee_time_off SET status = ?, reviewed_at = datetime('now') WHERE id = ?").bind(status, id).run();
        } else {
          const type = String(body.request_type || "").trim();
          const start = String(body.start_date || "").trim();
          const end = String(body.end_date || "").trim();
          const reason = String(body.reason || "").trim();
          if (!["Vacation", "Sick Leave", "Personal"].includes(type) || !/^\\d{4}-\\d{2}-\\d{2}$/.test(start) || !/^\\d{4}-\\d{2}-\\d{2}$/.test(end) || start > end || reason.length > 1000) return json({ error: "Enter a valid request type, dates, and reason under 1,000 characters." }, 400);
          await env.DB.prepare("UPDATE employee_time_off SET request_type = ?, start_date = ?, end_date = ?, reason = ? WHERE id = ?").bind(type, start, end, reason, id).run();
        }
        return json({ ok: true });
      }
      if (url.pathname === "/api/employees" && request.method === "GET") {
        const admin = await validAdmin(request, env); if (!admin) return json({ error: "Sign in required." }, 401);
        if (!canAdmin(admin, ["owner","ceo","coo","operations","finance"])) return json({ error: "Your rank cannot view employee records." }, 403);
        const employeeFields = admin.role === "finance" ? "id, full_name, job_title, pay_rate, active" : "id, full_name, job_title, username, pay_rate, active";
        const result = await env.DB.prepare("SELECT " + employeeFields + " FROM employees WHERE active = 1 ORDER BY full_name").all();
        return json({ employees: result.results || [] });
      }
      if (url.pathname === "/api/employees" && request.method === "POST") {
        const admin = await validAdmin(request, env); if (!admin) return json({ error: "Sign in required." }, 401);
        if (!canAdmin(admin, ["owner","ceo","coo","operations"])) return json({ error: "Your rank cannot create employee accounts." }, 403);
        const body = await readJson(request);
        const name = String(body.full_name || "").trim();
        const assignedTitle = admin.role === "owner" ? String(body.job_title || "Rank 8 — Cleaning Technician").trim() : "Rank 8 — Cleaning Technician";
        if (assignedTitle.toLowerCase().includes("rank 1") || assignedTitle.toLowerCase().includes("founder")) return json({ error: "Owner accounts use the separate owner login." }, 403);
        const username = String(body.username || "").trim().toLowerCase();
        const password = String(body.password || "");
        const rate = Number(body.pay_rate);
        if (!name || name.length > 100 || !/^[a-z0-9._-]{3,40}$/.test(username) || password.length < 8 || password.length > 200 || !Number.isFinite(rate) || rate < 0 || rate > 500) return json({ error: "Enter a name, username (3–40 letters/numbers), password (at least 8 characters), and hourly rate from $0 to $500." }, 400);
        const duplicate = await env.DB.prepare("SELECT id FROM employees WHERE username = ? COLLATE NOCASE").bind(username).first();
        if (duplicate) return json({ error: "That username is already in use. Choose a different username." }, 409);
        try {
          const salt = randomSalt(), hash = await passwordHash(password, salt);
          await env.DB.prepare("INSERT INTO employees (full_name, job_title, username, password_salt, password_hash, pay_rate, active, created_at) VALUES (?, ?, ?, ?, ?, ?, 1, datetime('now'))").bind(name, assignedTitle.slice(0,100), username, salt, hash, rate).run();
        } catch (error) {
          console.error("Employee account creation failed:", error);
          return json({ error: "Employee account creation failed: " + String(error?.message || "Unknown error").slice(0, 240) }, 500);
        }
        return json({ ok: true, message: "Employee login created successfully." }, 201);
      }
      const employeeEdit = url.pathname.match(/^\/api\/employees\/(\d+)$/);
      if (employeeEdit && (request.method === "PATCH" || request.method === "DELETE")) {
        const admin = await validAdmin(request, env); if (!admin) return json({ error: "Sign in required." }, 401);
        if (!canAdmin(admin, ["owner","ceo","coo","operations","finance"])) return json({ error: "Your rank cannot edit employee records." }, 403);
        const id = Number(employeeEdit[1]);
        const current = await env.DB.prepare("SELECT id FROM employees WHERE id = ?").bind(id).first();
        if (!current) return json({ error: "Employee not found." }, 404);
        if (request.method === "DELETE") {
          if (!canAdmin(admin, ["owner","ceo","coo","operations"])) return json({ error: "Your rank cannot deactivate employee accounts." }, 403);
          await env.DB.prepare("UPDATE employees SET active = 0 WHERE id = ?").bind(id).run();
          return json({ ok: true, message: "Employee removed from active list; login blocked and historical records retained." });
        }
        const body = await readJson(request);
        if (admin.role !== "owner" && body.job_title !== undefined) return json({ error: "Only the founders and owners can change employee ranks." }, 403);
        if (admin.role === "finance" && Object.keys(body).some(k => k !== "pay_rate")) return json({ error: "Finance access is limited to pay-rate records." }, 403);
        if (body.pay_rate !== undefined && !["owner","finance"].includes(admin.role)) return json({ error: "Only owners or Finance can change pay rates." }, 403);
        const updates = [];
        const values = [];
        if (body.full_name !== undefined) { const v=String(body.full_name).trim(); if(!v||v.length>100)return json({error:"Enter a valid employee name."},400); updates.push("full_name = ?");values.push(v); }
        if (body.job_title !== undefined) { const v=String(body.job_title).trim(); if(!v||v.length>100)return json({error:"Enter a valid job title or rank (1–100 characters)."},400); updates.push("job_title = ?");values.push(v); }
        if (body.username !== undefined) { const v=String(body.username).trim().toLowerCase();if(!/^[a-z0-9._-]{3,40}$/.test(v))return json({error:"Username must be 3–40 letters, numbers, dots, underscores, or hyphens."},400);updates.push("username = ?");values.push(v); }
        if (body.pay_rate !== undefined) { const v=Number(body.pay_rate);if(!Number.isFinite(v)||v<0||v>500)return json({error:"Hourly rate must be from $0 to $500."},400);updates.push("pay_rate = ?");values.push(v); }
        if (body.active !== undefined) { updates.push("active = ?");values.push(body.active?1:0); }
        if (body.password !== undefined && String(body.password).length) { const p=String(body.password);if(p.length<8||p.length>200)return json({error:"New password must be at least 8 characters."},400);const salt=randomSalt();updates.push("password_salt = ?","password_hash = ?");values.push(salt,await passwordHash(p,salt)); }
        if (!updates.length) return json({error:"No changes supplied."},400);
        values.push(id);
        try { await env.DB.prepare("UPDATE employees SET "+updates.join(", ")+" WHERE id = ?").bind(...values).run(); }
        catch { return json({error:"Could not update employee. The username may already be in use."},409); }
        return json({ok:true});
      }
      const requestEdit = url.pathname.match(/^\/api\/requests\/(\d+)$/);
      if (requestEdit && (request.method === "PATCH" || request.method === "DELETE")) {
        const admin = await validAdmin(request, env); if (!admin) return json({error:"Sign in required."},401);
        if (request.method === "DELETE" && !canAdmin(admin, ["owner","ceo"])) return json({error:"Only owners or the CEO can delete customer requests."},403);
        if (request.method === "PATCH" && !canAdmin(admin, ["owner","ceo","coo","finance","operations"])) return json({error:"Your rank cannot edit customer requests."},403);
        const id=Number(requestEdit[1]);
        const existing=await env.DB.prepare("SELECT id, name, company, email, phone, property_type, frequency, details, amount_due, payment_url, payment_status, paid_amount FROM quote_requests WHERE id = ?").bind(id).first();
        if(!existing)return json({error:"Quote request not found."},404);
        if(request.method==="DELETE"){await env.DB.prepare("DELETE FROM quote_requests WHERE id = ?").bind(id).run();return json({ok:true});}
        const body=await readJson(request);
        if (admin.role === "finance" && Object.keys(body).some(k => !["amount_due","payment_url","payment_status"].includes(k))) return json({error:"Finance access is limited to payment fields."},403);
        if (["name","company","email","phone","property_type","frequency","details"].some(k=>body[k]!==undefined)) {
          const name=String(body.name??existing.name).trim(),email=String(body.email??existing.email).trim(),property=String(body.property_type??existing.property_type).trim();
          if(!name||name.length>120||!email||email.length>254||!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)||!property||property.length>100)return json({error:"Enter a valid name, email, and property type."},400);
          await env.DB.prepare("UPDATE quote_requests SET name=?, company=?, email=?, phone=?, property_type=?, frequency=?, details=? WHERE id=?").bind(name,String(body.company??existing.company??"").slice(0,160),email,String(body.phone??existing.phone??"").slice(0,60),property,String(body.frequency??existing.frequency??"").slice(0,80),String(body.details??existing.details??"").slice(0,4000),id).run();
        }
        if (body.amount_due !== undefined || body.payment_url !== undefined || body.payment_status !== undefined) {
          const amount=body.amount_due===undefined?Number(existing.amount_due||0):Number(body.amount_due);
          const link=body.payment_url===undefined?existing.payment_url:String(body.payment_url||"").trim();
          const status=body.payment_status===undefined?String(existing.payment_status||"Unpaid"):String(body.payment_status);
          if(!Number.isFinite(amount)||amount<0||amount>10000000)return json({error:"Enter a valid amount."},400);
          if(link&&link.length>2000)return json({error:"Payment link is too long."},400);
          if(link&&!/^https:\/\//i.test(link))return json({error:"Payment link must start with https://"},400);
          if(!["Unpaid","Paid"].includes(status))return json({error:"Payment status must be Unpaid or Paid."},400);
          const paid= status==="Paid" ? amount : 0;
          await env.DB.prepare("UPDATE quote_requests SET amount_due=?, payment_url=?, payment_status=?, paid_amount=?, paid_at=CASE WHEN ?='Paid' THEN COALESCE(paid_at,datetime('now')) ELSE NULL END WHERE id=?").bind(amount,link,status,paid,status,id).run();
        }
        return json({ok:true});
      }
      const timeEdit = url.pathname.match(/^\/api\/time-entries\/(\d+)$/);
      if (timeEdit && (request.method === "PATCH" || request.method === "DELETE")) {
        const admin = await validAdmin(request, env); if (!admin) return json({error:"Sign in required."},401);
        if (request.method === "DELETE" && !canAdmin(admin, ["owner","ceo"])) return json({error:"Only owners or the CEO can delete time records."},403);
        if (request.method === "PATCH" && !canAdmin(admin, ["owner","ceo","coo","finance"])) return json({error:"Your rank cannot edit time records."},403);
        const id=Number(timeEdit[1]);
        const current=await env.DB.prepare("SELECT id FROM employee_time_entries WHERE id = ?").bind(id).first();
        if(!current)return json({error:"Time record not found."},404);
        if(request.method==="DELETE"){await env.DB.prepare("DELETE FROM employee_time_entries WHERE id = ?").bind(id).run();return json({ok:true});}
        const body=await readJson(request),action=String(body.action||""),created=String(body.created_at||"").trim();
        if(action!=="Clock In"&&action!=="Clock Out")return json({error:"Action must be Clock In or Clock Out."},400);
        if(!/^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}$/.test(created))return json({error:"Use date and time format YYYY-MM-DD HH:MM:SS."},400);
        await env.DB.prepare("UPDATE employee_time_entries SET action=?, created_at=? WHERE id=?").bind(action,created.replace("T"," "),id).run();
        return json({ok:true});
      }
      if (url.pathname === "/api/jobs" && (request.method === "GET" || request.method === "POST")) {
        const admin = await validAdmin(request, env); if (!admin) return json({error:"Sign in required."},401);
        if (!canAdmin(admin, ["owner","ceo","coo","operations","supervisor"])) return json({error:"Your rank cannot manage cleaning schedules."},403);
        await ensureOperationsTables(env);
        if (request.method === "GET") {
          const result = await env.DB.prepare("SELECT j.id,j.customer_name,j.location,j.service_date,j.start_time,j.employee_id,j.status,j.notes,e.full_name AS employee_name FROM cleaning_jobs j LEFT JOIN employees e ON e.id=j.employee_id ORDER BY j.service_date DESC,j.start_time DESC LIMIT 500").all();
          return json({jobs:result.results||[]});
        }
        const b=await readJson(request),customer=String(b.customer_name||"").trim(),location=String(b.location||"").trim(),date=String(b.service_date||""),time=String(b.start_time||""),notes=String(b.notes||"").trim(),employeeId=b.employee_id?Number(b.employee_id):null;
        if(!customer||customer.length>160||!/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/.test(date)||(time&&!/^([01][0-9]|2[0-3]):[0-5][0-9]$/.test(time))||location.length>300||notes.length>1000)return json({error:"Enter a customer, valid service date, and valid optional time, location, and notes."},400);
        if(employeeId!==null){const e=await env.DB.prepare("SELECT id FROM employees WHERE id=? AND active=1").bind(employeeId).first();if(!e)return json({error:"Choose an active employee."},400);}
        await env.DB.prepare("INSERT INTO cleaning_jobs (customer_name,location,service_date,start_time,employee_id,status,notes) VALUES (?,?,?,?,?,'Scheduled',?)").bind(customer,location,date,time||null,employeeId,notes).run();
        return json({ok:true},201);
      }
      const jobEdit=url.pathname.match(/^\/api\/jobs\/(\d+)$/);
      if(jobEdit&&(request.method==="PATCH"||request.method==="DELETE")){
        const admin=await validAdmin(request,env);if(!admin)return json({error:"Sign in required."},401);
        if(!canAdmin(admin,["owner","ceo","coo","operations"]))return json({error:"Your rank cannot change cleaning jobs."},403);
        await ensureOperationsTables(env);const id=Number(jobEdit[1]);
        if(request.method==="DELETE"){await env.DB.prepare("DELETE FROM cleaning_jobs WHERE id=?").bind(id).run();return json({ok:true});}
        const b=await readJson(request),status=String(b.status||"");
        if(!["Scheduled","In Progress","Completed","Cancelled"].includes(status))return json({error:"Choose a valid job status."},400);
        await env.DB.prepare("UPDATE cleaning_jobs SET status=? WHERE id=?").bind(status,id).run();return json({ok:true});
      }
      if (url.pathname === "/api/expenses" && (request.method === "GET" || request.method === "POST")) {
        const admin=await validAdmin(request,env);if(!admin)return json({error:"Sign in required."},401);
        if(!canAdmin(admin,["owner","ceo","finance"]))return json({error:"Your rank cannot view or record expenses."},403);
        await ensureOperationsTables(env);
        if(request.method==="GET"){
          const rows=await env.DB.prepare("SELECT id,category,amount,vendor,expense_date,notes FROM business_expenses ORDER BY expense_date DESC,id DESC LIMIT 500").all();
          const total=await env.DB.prepare("SELECT COALESCE(SUM(amount),0) AS total FROM business_expenses").first();
          const rev=await env.DB.prepare("SELECT COALESCE(SUM(paid_amount),0) AS revenue FROM quote_requests").first();
          return json({expenses:rows.results||[],total:Number(total?.total||0),revenue:Number(rev?.revenue||0),profit:Number(rev?.revenue||0)-Number(total?.total||0)});
        }
        const b=await readJson(request),category=String(b.category||"").trim(),amount=Number(b.amount),vendor=String(b.vendor||"").trim(),date=String(b.expense_date||""),notes=String(b.notes||"").trim();
        if(!category||category.length>80||!Number.isFinite(amount)||amount<=0||amount>10000000||!/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/.test(date)||vendor.length>160||notes.length>1000)return json({error:"Enter a category, valid amount and date. Vendor and notes must be under their limits."},400);
        await env.DB.prepare("INSERT INTO business_expenses(category,amount,vendor,expense_date,notes) VALUES(?,?,?,?,?)").bind(category,amount,vendor,date,notes).run();return json({ok:true},201);
      }
      const expenseEdit=url.pathname.match(/^\/api\/expenses\/(\d+)$/);
      if(expenseEdit&&request.method==="DELETE"){
        const admin=await validAdmin(request,env);if(!admin)return json({error:"Sign in required."},401);
        if(!canAdmin(admin,["owner","ceo","finance"]))return json({error:"Your rank cannot delete expenses."},403);
        await ensureOperationsTables(env);await env.DB.prepare("DELETE FROM business_expenses WHERE id=?").bind(Number(expenseEdit[1])).run();return json({ok:true});
      }
      if (url.pathname === "/api/login" && request.method === "POST") {
        const body = await readJson(request);
        const username = String(body.username || "").trim().toLowerCase();
        const password = String(body.password || "");
        const configuredUsername = String(env.ADMIN_USERNAME || "").trim();
        const configuredPassword = String(env.ADMIN_PASSWORD || "");
        if (!configuredUsername || !configuredPassword) {
          return json({ error: "Admin login is not fully configured. Check ADMIN_USERNAME and ADMIN_PASSWORD in this Worker environment." }, 503);
        }
        if (!env.SESSION_SECRET) {
          return json({ error: "Admin login is missing SESSION_SECRET in this Worker environment." }, 503);
        }
        if (username === configuredUsername.toLowerCase()) {
          if (password !== configuredPassword) return json({ error: "Incorrect username or password. Check that the credentials match the secrets for this website environment." }, 401);
          const token = await makeSession(env, configuredUsername);
          return json({ ok: true, role: "owner" }, 200, { "set-cookie": COOKIE_NAME + "=" + encodeURIComponent(token) + "; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=" + SESSION_SECONDS });
        }
        const employee = await env.DB.prepare("SELECT id, password_salt, password_hash, job_title FROM employees WHERE username = ? COLLATE NOCASE AND active = 1").bind(username).first();
        if (!employee || await passwordHash(password, employee.password_salt) !== employee.password_hash) return json({ error: "Incorrect username or password." }, 401);
        const role = roleForTitle(employee.job_title);
        if (!["ceo", "coo", "finance", "operations", "supervisor"].includes(role)) return json({ error: "This rank uses the Employee Portal. Please sign in at /employee." }, 403);
        const token = await makeSession(env, "employee:" + employee.id);
        return json({ ok: true, role }, 200, { "set-cookie": COOKIE_NAME + "=" + encodeURIComponent(token) + "; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=" + SESSION_SECONDS });
      }
      if (url.pathname === "/api/logout" && request.method === "POST") return json({ ok: true }, 200, { "set-cookie": COOKIE_NAME + "=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0" });
      if (url.pathname === "/api/quotes" && request.method === "POST") {
        const body = await readJson(request);
        const name = String(body.name || "").trim(), email = String(body.email || "").trim(), property = String(body.type || "").trim();
        if (!name || !email || !property || name.length > 120 || email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return json({ error: "Please provide a valid name, email, and property type." }, 400);
        await env.DB.prepare("INSERT INTO quote_requests (name, company, email, phone, property_type, frequency, details, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, datetime('now'))").bind(name, String(body.company || "").slice(0, 160), email, String(body.phone || "").slice(0, 60), property.slice(0, 100), String(body.frequency || "").slice(0, 80), String(body.details || "").slice(0, 4000)).run();
        return json({ ok: true }, 201);
      }
      if (url.pathname === "/api/time-entries" && request.method === "GET") {
        const admin = await validAdmin(request, env); if (!admin) return json({ error: "Sign in required." }, 401);
        if (!canAdmin(admin, ["owner","ceo","coo","operations","finance","supervisor"])) return json({ error: "Your rank cannot view time records." }, 403);
        const result = await env.DB.prepare("SELECT id, employee, action, created_at FROM employee_time_entries ORDER BY id DESC LIMIT 500").all();
        return json({ entries: result.results || [] });
      }
      if (url.pathname === "/api/revenue" && request.method === "GET") {
        const admin = await validAdmin(request, env); if (!admin) return json({error:"Sign in required."},401);
        if (!canAdmin(admin, ["owner","ceo","finance"])) return json({error:"Your rank cannot view financial reports."},403);
        const totals=await env.DB.prepare("SELECT COALESCE(SUM(paid_amount),0) AS total_revenue, SUM(CASE WHEN payment_status='Paid' THEN 1 ELSE 0 END) AS paid_count, COALESCE(SUM(CASE WHEN COALESCE(payment_status,'Unpaid')!='Paid' THEN amount_due ELSE 0 END),0) AS outstanding_total FROM quote_requests").first();
        return json(totals||{total_revenue:0,paid_count:0,outstanding_total:0});
      }
      if (url.pathname === "/api/requests" && request.method === "POST") {
        const admin = await validAdmin(request, env); if (!admin) return json({ error: "Sign in required." }, 401);
        if (!canAdmin(admin, ["owner","ceo","coo","operations"])) return json({ error: "Your rank cannot create customer records." }, 403);
        const body = await readJson(request);
        const name = String(body.name || "").trim(), email = String(body.email || "").trim(), property = String(body.type || "").trim();
        if (!name || name.length > 120 || !email || email.length > 254 || !/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(email) || !property || property.length > 100) return json({ error: "Enter a valid customer name, email, and property type." }, 400);
        await env.DB.prepare("INSERT INTO quote_requests (name, company, email, phone, property_type, frequency, details, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, datetime('now'))").bind(name, String(body.company || "").slice(0, 160), email, String(body.phone || "").slice(0, 60), property, String(body.frequency || "").slice(0, 80), String(body.details || "").slice(0, 4000)).run();
        return json({ ok: true }, 201);
      }
      if (url.pathname === "/api/requests" && request.method === "GET") {
        const admin = await validAdmin(request, env); if (!admin) return json({ error: "Sign in required." }, 401);
        if (!canAdmin(admin, ["owner","ceo","coo","finance","operations"])) return json({ error: "Your rank cannot view customer requests." }, 403);
        const result = await env.DB.prepare("SELECT id, name, company, email, phone, property_type, frequency, details, created_at, amount_due, payment_url, payment_status, paid_amount FROM quote_requests ORDER BY id DESC LIMIT 500").all();
        return json({ requests: result.results || [] });
      }
      if (url.pathname === "/handbook") {
        const admin = await validAdmin(request, env);
        const employee = admin ? null : await validEmployee(request, env);
        if (!admin && !employee) return Response.redirect(new URL("/employee", request.url).toString(), 302);
        return new Response(handbookPage(), { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } });
      }
      if (url.pathname === "/admin") {
        const admin = await validAdmin(request, env);
        if (!admin) return Response.redirect(new URL("/", request.url).toString(), 302);
        return new Response(adminPage(admin.role), { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } });
      }
      if (url.pathname.startsWith("/api/")) return json({ error: "Not found." }, 404);
      return env.ASSETS.fetch(request);
    } catch (error) {
      return json({ error: "The request could not be completed." }, 500);
    }
  }
};+Number(x.amount).toFixed(2)+'</td><td><button class="btn danger" onclick="deleteExpense('+x.id+')">Delete</button></td></tr>').join('')||'<tr><td colspan="5">No expenses recorded.</td></tr>';document.getElementById('expenseMessage').textContent=(d.expenses||[]).length+' expense record(s)'}catch(e){document.getElementById('expenseMessage').textContent='Could not load expenses.'}}
const expenseForm=document.getElementById('expenseForm');if(expenseForm)expenseForm.onsubmit=async e=>{e.preventDefault();const f=e.currentTarget,b=Object.fromEntries(new FormData(f));b.amount=Number(b.amount);try{await send('/api/expenses','POST',b);f.reset();document.getElementById('expenseMessage').textContent='Expense saved.';loadExpenses()}catch(err){document.getElementById('expenseMessage').textContent=err.message}};
window.deleteExpense=async id=>{if(!confirm('Permanently delete this expense record?'))return;try{await send('/api/expenses/'+id,'DELETE');loadExpenses()}catch(e){alert(e.message)}};
async function loadOverview(){try{const [a,b,c]=await Promise.all([fetch('/api/requests'),fetch('/api/employees'),fetch('/api/revenue')]);if([a,b,c].some(r=>r.status===401)){location.href='/';return}if(!a.ok||!b.ok||!c.ok)throw Error('Could not load all dashboard totals.');const [requests,employees,revenue]=await Promise.all([a.json(),b.json(),c.json()]);document.getElementById('ovCustomers').textContent=(requests.requests||[]).length;document.getElementById('ovEmployees').textContent=(employees.employees||[]).filter(x=>x.active).length;document.getElementById('ovRevenue').textContent='$'+Number(revenue.total_revenue||0).toFixed(2);document.getElementById('ovOutstanding').textContent='$'+Number(revenue.outstanding_total||0).toFixed(2);document.getElementById('overviewMessage').textContent='Dashboard updated just now.'}catch(e){document.getElementById('overviewMessage').textContent=e.message||'Could not load business overview.'}}
async function send(url,method,body){const r=await fetch(url,{method,headers:{'Content-Type':'application/json'},body:body?JSON.stringify(body):undefined});const d=await r.json();if(!r.ok)throw Error(d.error||'Request failed');return d}
const customerForm=document.getElementById('customerForm');if(customerForm)customerForm.onsubmit=async e=>{e.preventDefault();const f=e.currentTarget,b=Object.fromEntries(new FormData(f));const m=document.getElementById('customerMessage');try{await send('/api/requests','POST',b);f.reset();m.textContent='Customer added.';m.className='muted';await load();}catch(err){m.textContent=err.message;m.className='error'}};
 async function load(){try{const r=await fetch('/api/requests');if(r.status===401){location.href='/';return}const d=await r.json();document.getElementById('message').textContent=d.requests.length+' request(s)';document.getElementById('rows').innerHTML=d.requests.map(x=>'<tr><td>'+esc(new Date(x.created_at.replace(' ','T')+'Z').toLocaleString())+'</td><td>'+esc(x.name)+'<br>'+esc(x.company)+'</td><td>'+esc(x.email)+'<br>'+esc(x.phone)+'</td><td>'+esc(x.property_type)+'</td><td>'+esc(x.frequency)+'</td><td>'+esc(x.details)+'</td><td><button class="btn secondary" onclick="editRequest('+x.id+')">Edit</button><button class="btn danger" onclick="deleteRequest('+x.id+')">Delete</button></td></tr>').join('')||'<tr><td colspan="7">No quote requests yet.</td></tr>'}catch(e){document.getElementById('message').textContent='Could not load requests.'}}
async function loadClock(){try{const r=await fetch('/api/time-entries');if(r.status===401){location.href='/';return}const d=await r.json();document.getElementById('clockMessage').textContent=d.entries.length+' time entries';document.getElementById('clockRows').innerHTML=d.entries.map(x=>'<tr><td>'+esc(x.employee)+'</td><td>'+esc(x.action)+'</td><td>'+esc(new Date(x.created_at.replace(' ','T')+'Z').toLocaleString())+'</td><td><button class="btn secondary" onclick="editEntry('+x.id+',\''+x.action+'\','+JSON.stringify(x.created_at).replace(/"/g,"&quot;")+')">Edit</button><button class="btn danger" onclick="deleteEntry('+x.id+')">Delete</button></td></tr>').join('')||'<tr><td colspan="4">No time entries yet.</td></tr>'}catch(e){document.getElementById('clockMessage').textContent='Could not load time entries.'}}
async function loadEmployees(){try{const r=await fetch('/api/employees');if(r.status===401){location.href='/';return}const d=await r.json();document.getElementById('employeeRows').innerHTML=d.employees.map(x=>'<tr><td>'+esc(x.full_name)+'</td><td>'+esc(x.job_title||'Cleaning Technician')+'</td><td>'+esc(x.username)+'</td><td>$'+Number(x.pay_rate).toFixed(2)+'/hr</td><td>'+(x.active?'Active':'Disabled')+'</td><td><button class="btn secondary" onclick="editEmployee('+x.id+')">Edit</button><button class="btn danger" onclick="deleteEmployee('+x.id+')">Delete</button><button class="btn secondary" onclick="toggleEmployee('+x.id+','+(x.active?1:0)+')">'+(x.active?'Deactivate':'Reactivate')+'</button></td></tr>').join('')||'<tr><td colspan="6">No employee accounts yet.</td></tr>'}catch(e){document.getElementById('employeeMessage').textContent='Could not load employee accounts.'}}
window.editEmployee=async(id)=>{try{const r=await fetch('/api/employees');const d=await r.json();const x=d.employees.find(v=>v.id===id);if(!x)return;const full_name=prompt('Employee full name:',x.full_name);if(full_name===null)return;const changes={full_name};if(ADMIN_ROLE==='owner'){const job_title=prompt('Job title / rank:',x.job_title||'Cleaning Technician');if(job_title===null)return;changes.job_title=job_title;}const username=prompt('Login username:',x.username);if(username===null)return;changes.username=username;const password=prompt('New password (leave blank to keep current password):','');if(password===null)return;if(password)changes.password=password;await send('/api/employees/'+id,'PATCH',changes);document.getElementById('employeeMessage').textContent='Employee updated.';loadEmployees()}catch(e){alert(e.message)}};
window.toggleEmployee=async(id,active)=>{if(!confirm(active?'Deactivate this employee login? Their time records will be kept.':'Reactivate this employee login?'))return;try{await send('/api/employees/'+id,'PATCH',{active:!active});loadEmployees()}catch(e){alert(e.message)}};
window.deleteEmployee=async id=>{if(!confirm('Remove this employee from the active employee list and block their login? Their time-clock and vacation records will be kept for your business records.'))return;try{await send('/api/employees/'+id,'DELETE');document.getElementById('employeeMessage').textContent='Employee removed from the active list. Login blocked; historical records kept.';loadEmployees()}catch(e){alert(e.message)}};
async function loadPayments(){try{const r=await fetch('/api/requests');if(r.status===401){location.href='/';return}const d=await r.json();const requests=d.requests||[];window._paymentRequests=requests;document.getElementById('paymentMessage').textContent=requests.length+' quote(s)';document.getElementById('paymentRows').innerHTML=requests.map(x=>'<tr><td>'+esc(x.name)+'<br>'+esc(x.email)+'</td><td><input id="amount-'+x.id+'" type="number" min="0" step="0.01" value="'+Number(x.amount_due||0).toFixed(2)+'" style="width:105px"></td><td><input id="paylink-'+x.id+'" type="url" placeholder="Paste Stripe / Square link" value="'+esc(x.payment_url||'')+'" style="width:210px"></td><td><select id="paystatus-'+x.id+'"><option value="Unpaid" '+(x.payment_status!=='Paid'?'selected':'')+'>Unpaid</option><option value="Paid" '+(x.payment_status==='Paid'?'selected':'')+'>Paid</option></select></td><td><button class="btn secondary" onclick="savePayment('+x.id+')">Save</button><button class="btn" onclick="sendPaymentLink('+x.id+')">Email link</button></td></tr>').join('')||'<tr><td colspan="5">No quote requests yet.</td></tr>';const rev=await fetch('/api/revenue');if(rev.ok){const v=await rev.json();document.getElementById('revenueTotal').textContent='$'+Number(v.total_revenue||0).toFixed(2);document.getElementById('paidCount').textContent=String(v.paid_count||0);document.getElementById('outstandingTotal').textContent='$'+Number(v.outstanding_total||0).toFixed(2)}}catch(e){document.getElementById('paymentMessage').textContent='Could not load payments.'}}
window.savePayment=async id=>{try{const amount=Number(document.getElementById('amount-'+id).value),payment_url=document.getElementById('paylink-'+id).value.trim(),payment_status=document.getElementById('paystatus-'+id).value;if(!Number.isFinite(amount)||amount<0)throw Error('Enter a valid amount.');await send('/api/requests/'+id,'PATCH',{amount_due:amount,payment_url,payment_status});document.getElementById('paymentMessage').textContent='Payment details saved.';await loadPayments()}catch(e){alert(e.message)}};
window.sendPaymentLink=id=>{const amount=Number(document.getElementById('amount-'+id).value),link=document.getElementById('paylink-'+id).value.trim(),q=(window._paymentRequests||[]).find(x=>x.id===id);if(!link){alert('Add a payment link and save it first.');return}if(!/^https:\/\//i.test(link)){alert('Payment link must start with https://');return}const email=q&&q.email||'';if(!email){alert('This quote has no customer email address.');return}const subject=encodeURIComponent('Payment for The Top Right Cleaning');const body=encodeURIComponent('Hello '+(q.name||'')+',\n\nHere is your payment link for $'+amount.toFixed(2)+':\n'+link+'\n\nThank you,\nThe Top Right Cleaning');location.href='mailto:'+encodeURIComponent(email)+'?subject='+subject+'&body='+body};
async function loadTimeOff(){try{const r=await fetch('/api/time-off');if(r.status===401){location.href='/';return}const d=await r.json();document.getElementById('timeOffMessage').textContent=d.requests.length+' request(s)';document.getElementById('timeOffRows').innerHTML=d.requests.map(x=>'<tr><td>'+esc(x.employee_name)+'</td><td>'+esc(x.request_type)+'</td><td>'+esc(x.start_date)+' to '+esc(x.end_date)+'</td><td>'+esc(x.reason||'—')+'</td><td>'+esc(x.created_at)+'</td><td><strong>'+esc(x.status)+'</strong><br>'+(x.status==='Pending'?'<button class="btn secondary" onclick="updateTimeOff('+x.id+',&#39;Approved&#39;)">Approve</button><button class="btn danger" onclick="updateTimeOff('+x.id+',&#39;Denied&#39;)">Deny</button>':'')+'<button class="btn secondary" onclick="editTimeOff('+x.id+')">Edit</button><button class="btn danger" onclick="deleteTimeOff('+x.id+')">Delete</button></td></tr>').join('')||'<tr><td colspan="6">No time-off requests yet.</td></tr>'}catch(e){document.getElementById('timeOffMessage').textContent='Could not load time-off requests.'}}window.updateTimeOff=async(id,status)=>{try{await send('/api/time-off/'+id,'PATCH',{status});await loadTimeOff()}catch(e){alert(e.message)}};window.editTimeOff=async id=>{try{const r=await fetch('/api/time-off');const d=await r.json();const x=(d.requests||[]).find(v=>v.id===id);if(!x)return;const request_type=prompt('Request type (Vacation, Sick Leave, Personal):',x.request_type);if(request_type===null)return;const start_date=prompt('Start date (YYYY-MM-DD):',x.start_date);if(start_date===null)return;const end_date=prompt('End date (YYYY-MM-DD):',x.end_date);if(end_date===null)return;const reason=prompt('Reason:',x.reason||'');if(reason===null)return;await send('/api/time-off/'+id,'PATCH',{request_type,start_date,end_date,reason});await loadTimeOff()}catch(e){alert(e.message)}};window.deleteTimeOff=async id=>{if(!confirm('Permanently delete this time-off request?'))return;try{await send('/api/time-off/'+id,'DELETE');await loadTimeOff()}catch(e){alert(e.message)}};
window.editRequest=async id=>{const r=await fetch('/api/requests');const d=await r.json();const x=d.requests.find(v=>v.id===id);if(!x)return;const name=prompt('Customer name:',x.name);if(name===null)return;const company=prompt('Company:',x.company||'');if(company===null)return;const email=prompt('Email:',x.email);if(email===null)return;const phone=prompt('Phone:',x.phone||'');if(phone===null)return;const property_type=prompt('Property type:',x.property_type);if(property_type===null)return;const frequency=prompt('Cleaning frequency:',x.frequency||'');if(frequency===null)return;const details=prompt('Request details:',x.details||'');if(details===null)return;try{await send('/api/requests/'+id,'PATCH',{name,company,email,phone,property_type,frequency,details});load()}catch(e){alert(e.message)}};
window.deleteRequest=async id=>{if(!confirm('Permanently delete this customer quote request?'))return;try{await send('/api/requests/'+id,'DELETE');load()}catch(e){alert(e.message)}};
window.editEntry=async(id,action,created)=>{const nextAction=prompt('Entry action (Clock In or Clock Out):',action);if(nextAction===null)return;const date=prompt('Date and time (YYYY-MM-DD HH:MM:SS):',created);if(date===null)return;try{await send('/api/time-entries/'+id,'PATCH',{action:nextAction,created_at:date});loadClock()}catch(e){alert(e.message)}};
window.deleteEntry=async id=>{if(!confirm('Permanently delete this time-clock record?'))return;try{await send('/api/time-entries/'+id,'DELETE');loadClock()}catch(e){alert(e.message)}};
const employeeForm=document.getElementById('employeeForm');if(employeeForm)employeeForm.onsubmit=async e=>{e.preventDefault();const f=e.currentTarget,b=Object.fromEntries(new FormData(f));b.pay_rate=Number(b.pay_rate);const m=document.getElementById('employeeMessage');try{await send('/api/employees','POST',b);f.reset();m.textContent='Employee login created.';m.className='muted';loadEmployees()}catch(err){m.textContent=err.message;m.className='error'}};
document.getElementById('logout').onclick=async()=>{await fetch('/api/logout',{method:'POST'});location.href='/'};if(['owner','ceo'].includes(ADMIN_ROLE))loadOverview();if(allowedTabs.includes('requests'))load().then(()=>{if(ADMIN_ROLE==='finance')document.querySelectorAll('#rows button').forEach(b=>b.remove());if(['coo','operations'].includes(ADMIN_ROLE))document.querySelectorAll('#rows button.danger').forEach(b=>b.remove())});if(allowedTabs.includes('time'))loadClock().then(()=>{if(ADMIN_ROLE==='supervisor')document.querySelectorAll('#clockRows button').forEach(b=>b.remove())});if(allowedTabs.includes('employees'))loadEmployees().then(()=>{if(ADMIN_ROLE==='finance')document.querySelectorAll('#employeeRows button').forEach(b=>b.remove())});if(allowedTabs.includes('timeoff'))loadTimeOff().then(()=>{if(ADMIN_ROLE==='supervisor')document.querySelectorAll('#timeOffRows button').forEach(b=>b.remove())});if(allowedTabs.includes('payments'))loadPayments();
</script></body></html>`;
}
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    try {
      if (url.pathname === "/employee" || url.pathname === "/employee/") {
        return env.ASSETS.fetch(new Request(new URL("/employee.html", request.url).toString(), { headers: request.headers }));
      }
      if (url.pathname === "/api/employee/login" && request.method === "POST") {
        const body = await readJson(request);
        const username = String(body.username || "").trim().toLowerCase();
        const password = String(body.password || "");
        const employee = await env.DB.prepare("SELECT id, password_salt, password_hash FROM employees WHERE username = ? AND active = 1").bind(username).first();
        if (!employee || await passwordHash(password, employee.password_salt) !== employee.password_hash) return json({ error: "Incorrect employee username or password." }, 401);
        const token = await makeSession(env, employee.id);
        return json({ ok: true }, 200, { "set-cookie": EMPLOYEE_COOKIE + "=" + encodeURIComponent(token) + "; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=" + SESSION_SECONDS });
      }
      if (url.pathname === "/api/employee/logout" && request.method === "POST") {
        return json({ ok: true }, 200, { "set-cookie": EMPLOYEE_COOKIE + "=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0" });
      }
      if (url.pathname === "/api/employee/me" && request.method === "GET") {
        const id = await validEmployee(request, env);
        if (!id) return json({ error: "Sign in required." }, 401);
        const employee = await env.DB.prepare("SELECT full_name, job_title, username, pay_rate FROM employees WHERE id = ?").bind(id).first();
        return json({ employee });
      }
      if (url.pathname === "/api/employee/hours" && request.method === "GET") {
        const id = await validEmployee(request, env);
        if (!id) return json({ error: "Sign in required." }, 401);
        const result = await env.DB.prepare("SELECT action, created_at FROM employee_time_entries WHERE employee_id = ? ORDER BY id ASC").bind(id).all();
        let open = null, totalMs = 0;
        for (const entry of (result.results || [])) {
          const timestamp = new Date(entry.created_at.replace(" ", "T") + "Z").getTime();
          if (entry.action === "Clock In") open = timestamp;
          else if (open !== null) { totalMs += Math.max(0, timestamp - open); open = null; }
        }
        const currentMs = open === null ? 0 : Math.max(0, Date.now() - open);
        return json({ entries: (result.results || []).slice().reverse().slice(0, 100), total_seconds: Math.floor((totalMs + currentMs) / 1000), clocked_in: open !== null });
      }
      if (url.pathname === "/api/employee/clock" && request.method === "POST") {
        const id = await validEmployee(request, env);
        if (!id) return json({ error: "Please sign in again." }, 401);
        const body = await readJson(request), action = String(body.action || "");
        if (action !== "Clock In" && action !== "Clock Out") return json({ error: "Choose Clock In or Clock Out." }, 400);
        const employee = await env.DB.prepare("SELECT full_name FROM employees WHERE id = ?").bind(id).first();
        const last = await env.DB.prepare("SELECT action FROM employee_time_entries WHERE employee_id = ? ORDER BY id DESC LIMIT 1").bind(id).first();
        if ((action === "Clock In" && last && last.action === "Clock In") || (action === "Clock Out" && (!last || last.action === "Clock Out"))) return json({ error: action === "Clock In" ? "You are already clocked in." : "You are not clocked in." }, 409);
        await env.DB.prepare("INSERT INTO employee_time_entries (employee, employee_id, action, created_at) VALUES (?, ?, ?, datetime('now'))").bind(employee.full_name, id, action).run();
        return json({ ok: true, message: action === "Clock In" ? "You are clocked in." : "You are clocked out." }, 201);
      }
      if (url.pathname === "/api/employee/time-off" && request.method === "GET") {
        const id = await validEmployee(request, env);
        if (!id) return json({ error: "Sign in required." }, 401);
        const result = await env.DB.prepare("SELECT id, request_type, start_date, end_date, reason, status, admin_note, created_at FROM employee_time_off WHERE employee_id = ? ORDER BY id DESC LIMIT 100").bind(id).all();
        return json({ requests: result.results || [] });
      }
      if (url.pathname === "/api/employee/time-off" && request.method === "POST") {
        const id = await validEmployee(request, env);
        if (!id) return json({ error: "Please sign in again." }, 401);
        const body = await readJson(request);
        const type = String(body.request_type || "").trim(), start = String(body.start_date || "").trim(), end = String(body.end_date || "").trim(), reason = String(body.reason || "").trim();
        if (!["Vacation","Sick Leave","Personal"].includes(type) || !/^\d{4}-\d{2}-\d{2}$/.test(start) || !/^\d{4}-\d{2}-\d{2}$/.test(end) || start > end || reason.length > 1000) return json({ error: "Choose a request type, valid start and end dates, and a reason under 1,000 characters." }, 400);
        await env.DB.prepare("INSERT INTO employee_time_off (employee_id, request_type, start_date, end_date, reason, status, created_at) VALUES (?, ?, ?, ?, ?, 'Pending', datetime('now'))").bind(id, type, start, end, reason).run();
        return json({ ok: true, message: "Your time-off request was submitted to management." }, 201);
      }
      if (url.pathname === "/api/time-off" && request.method === "GET") {
        const admin = await validAdmin(request, env); if (!admin) return json({ error: "Sign in required." }, 401);
        if (!canAdmin(admin, ["owner","ceo","coo","operations","supervisor"])) return json({ error: "Your rank cannot view time-off requests." }, 403);
        const result = await env.DB.prepare("SELECT t.id, e.full_name AS employee_name, t.request_type, t.start_date, t.end_date, t.reason, t.status, t.created_at FROM employee_time_off t JOIN employees e ON e.id = t.employee_id ORDER BY CASE t.status WHEN 'Pending' THEN 0 ELSE 1 END, t.id DESC LIMIT 500").all();
        return json({ requests: result.results || [] });
      }
      const timeOffEdit = url.pathname.match(/^\/api\/time-off\/(\d+)$/);
      if (timeOffEdit && (request.method === "PATCH" || request.method === "DELETE")) {
        const admin = await validAdmin(request, env); if (!admin) return json({ error: "Sign in required." }, 401);
        if (!canAdmin(admin, ["owner","ceo","coo","operations"])) return json({ error: "Your rank cannot change time-off requests." }, 403);
        const id = Number(timeOffEdit[1]);
        const current = await env.DB.prepare("SELECT id FROM employee_time_off WHERE id = ?").bind(id).first();
        if (!current) return json({ error: "Time-off request not found." }, 404);
        if (request.method === "DELETE") {
          await env.DB.prepare("DELETE FROM employee_time_off WHERE id = ?").bind(id).run();
          return json({ ok: true, message: "Time-off request deleted." });
        }
        const body = await readJson(request);
        if (body.status !== undefined) {
          const status = String(body.status);
          if (!["Approved", "Denied"].includes(status)) return json({ error: "Choose Approved or Denied." }, 400);
          await env.DB.prepare("UPDATE employee_time_off SET status = ?, reviewed_at = datetime('now') WHERE id = ?").bind(status, id).run();
        } else {
          const type = String(body.request_type || "").trim();
          const start = String(body.start_date || "").trim();
          const end = String(body.end_date || "").trim();
          const reason = String(body.reason || "").trim();
          if (!["Vacation", "Sick Leave", "Personal"].includes(type) || !/^\\d{4}-\\d{2}-\\d{2}$/.test(start) || !/^\\d{4}-\\d{2}-\\d{2}$/.test(end) || start > end || reason.length > 1000) return json({ error: "Enter a valid request type, dates, and reason under 1,000 characters." }, 400);
          await env.DB.prepare("UPDATE employee_time_off SET request_type = ?, start_date = ?, end_date = ?, reason = ? WHERE id = ?").bind(type, start, end, reason, id).run();
        }
        return json({ ok: true });
      }
      if (url.pathname === "/api/employees" && request.method === "GET") {
        const admin = await validAdmin(request, env); if (!admin) return json({ error: "Sign in required." }, 401);
        if (!canAdmin(admin, ["owner","ceo","coo","operations","finance"])) return json({ error: "Your rank cannot view employee records." }, 403);
        const employeeFields = admin.role === "finance" ? "id, full_name, job_title, pay_rate, active" : "id, full_name, job_title, username, pay_rate, active";
        const result = await env.DB.prepare("SELECT " + employeeFields + " FROM employees WHERE active = 1 ORDER BY full_name").all();
        return json({ employees: result.results || [] });
      }
      if (url.pathname === "/api/employees" && request.method === "POST") {
        const admin = await validAdmin(request, env); if (!admin) return json({ error: "Sign in required." }, 401);
        if (!canAdmin(admin, ["owner","ceo","coo","operations"])) return json({ error: "Your rank cannot create employee accounts." }, 403);
        const body = await readJson(request);
        const name = String(body.full_name || "").trim();
        const assignedTitle = admin.role === "owner" ? String(body.job_title || "Rank 8 — Cleaning Technician").trim() : "Rank 8 — Cleaning Technician";
        if (assignedTitle.toLowerCase().includes("rank 1") || assignedTitle.toLowerCase().includes("founder")) return json({ error: "Owner accounts use the separate owner login." }, 403);
        const username = String(body.username || "").trim().toLowerCase();
        const password = String(body.password || "");
        const rate = Number(body.pay_rate);
        if (!name || name.length > 100 || !/^[a-z0-9._-]{3,40}$/.test(username) || password.length < 8 || password.length > 200 || !Number.isFinite(rate) || rate < 0 || rate > 500) return json({ error: "Enter a name, username (3–40 letters/numbers), password (at least 8 characters), and hourly rate from $0 to $500." }, 400);
        const duplicate = await env.DB.prepare("SELECT id FROM employees WHERE username = ? COLLATE NOCASE").bind(username).first();
        if (duplicate) return json({ error: "That username is already in use. Choose a different username." }, 409);
        try {
          const salt = randomSalt(), hash = await passwordHash(password, salt);
          await env.DB.prepare("INSERT INTO employees (full_name, job_title, username, password_salt, password_hash, pay_rate, active, created_at) VALUES (?, ?, ?, ?, ?, ?, 1, datetime('now'))").bind(name, assignedTitle.slice(0,100), username, salt, hash, rate).run();
        } catch (error) {
          console.error("Employee account creation failed:", error);
          return json({ error: "Employee account creation failed: " + String(error?.message || "Unknown error").slice(0, 240) }, 500);
        }
        return json({ ok: true, message: "Employee login created successfully." }, 201);
      }
      const employeeEdit = url.pathname.match(/^\/api\/employees\/(\d+)$/);
      if (employeeEdit && (request.method === "PATCH" || request.method === "DELETE")) {
        const admin = await validAdmin(request, env); if (!admin) return json({ error: "Sign in required." }, 401);
        if (!canAdmin(admin, ["owner","ceo","coo","operations","finance"])) return json({ error: "Your rank cannot edit employee records." }, 403);
        const id = Number(employeeEdit[1]);
        const current = await env.DB.prepare("SELECT id FROM employees WHERE id = ?").bind(id).first();
        if (!current) return json({ error: "Employee not found." }, 404);
        if (request.method === "DELETE") {
          if (!canAdmin(admin, ["owner","ceo","coo","operations"])) return json({ error: "Your rank cannot deactivate employee accounts." }, 403);
          await env.DB.prepare("UPDATE employees SET active = 0 WHERE id = ?").bind(id).run();
          return json({ ok: true, message: "Employee removed from active list; login blocked and historical records retained." });
        }
        const body = await readJson(request);
        if (admin.role !== "owner" && body.job_title !== undefined) return json({ error: "Only the founders and owners can change employee ranks." }, 403);
        if (admin.role === "finance" && Object.keys(body).some(k => k !== "pay_rate")) return json({ error: "Finance access is limited to pay-rate records." }, 403);
        if (body.pay_rate !== undefined && !["owner","finance"].includes(admin.role)) return json({ error: "Only owners or Finance can change pay rates." }, 403);
        const updates = [];
        const values = [];
        if (body.full_name !== undefined) { const v=String(body.full_name).trim(); if(!v||v.length>100)return json({error:"Enter a valid employee name."},400); updates.push("full_name = ?");values.push(v); }
        if (body.job_title !== undefined) { const v=String(body.job_title).trim(); if(!v||v.length>100)return json({error:"Enter a valid job title or rank (1–100 characters)."},400); updates.push("job_title = ?");values.push(v); }
        if (body.username !== undefined) { const v=String(body.username).trim().toLowerCase();if(!/^[a-z0-9._-]{3,40}$/.test(v))return json({error:"Username must be 3–40 letters, numbers, dots, underscores, or hyphens."},400);updates.push("username = ?");values.push(v); }
        if (body.pay_rate !== undefined) { const v=Number(body.pay_rate);if(!Number.isFinite(v)||v<0||v>500)return json({error:"Hourly rate must be from $0 to $500."},400);updates.push("pay_rate = ?");values.push(v); }
        if (body.active !== undefined) { updates.push("active = ?");values.push(body.active?1:0); }
        if (body.password !== undefined && String(body.password).length) { const p=String(body.password);if(p.length<8||p.length>200)return json({error:"New password must be at least 8 characters."},400);const salt=randomSalt();updates.push("password_salt = ?","password_hash = ?");values.push(salt,await passwordHash(p,salt)); }
        if (!updates.length) return json({error:"No changes supplied."},400);
        values.push(id);
        try { await env.DB.prepare("UPDATE employees SET "+updates.join(", ")+" WHERE id = ?").bind(...values).run(); }
        catch { return json({error:"Could not update employee. The username may already be in use."},409); }
        return json({ok:true});
      }
      const requestEdit = url.pathname.match(/^\/api\/requests\/(\d+)$/);
      if (requestEdit && (request.method === "PATCH" || request.method === "DELETE")) {
        const admin = await validAdmin(request, env); if (!admin) return json({error:"Sign in required."},401);
        if (request.method === "DELETE" && !canAdmin(admin, ["owner","ceo"])) return json({error:"Only owners or the CEO can delete customer requests."},403);
        if (request.method === "PATCH" && !canAdmin(admin, ["owner","ceo","coo","finance","operations"])) return json({error:"Your rank cannot edit customer requests."},403);
        const id=Number(requestEdit[1]);
        const existing=await env.DB.prepare("SELECT id, name, company, email, phone, property_type, frequency, details, amount_due, payment_url, payment_status, paid_amount FROM quote_requests WHERE id = ?").bind(id).first();
        if(!existing)return json({error:"Quote request not found."},404);
        if(request.method==="DELETE"){await env.DB.prepare("DELETE FROM quote_requests WHERE id = ?").bind(id).run();return json({ok:true});}
        const body=await readJson(request);
        if (admin.role === "finance" && Object.keys(body).some(k => !["amount_due","payment_url","payment_status"].includes(k))) return json({error:"Finance access is limited to payment fields."},403);
        if (["name","company","email","phone","property_type","frequency","details"].some(k=>body[k]!==undefined)) {
          const name=String(body.name??existing.name).trim(),email=String(body.email??existing.email).trim(),property=String(body.property_type??existing.property_type).trim();
          if(!name||name.length>120||!email||email.length>254||!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)||!property||property.length>100)return json({error:"Enter a valid name, email, and property type."},400);
          await env.DB.prepare("UPDATE quote_requests SET name=?, company=?, email=?, phone=?, property_type=?, frequency=?, details=? WHERE id=?").bind(name,String(body.company??existing.company??"").slice(0,160),email,String(body.phone??existing.phone??"").slice(0,60),property,String(body.frequency??existing.frequency??"").slice(0,80),String(body.details??existing.details??"").slice(0,4000),id).run();
        }
        if (body.amount_due !== undefined || body.payment_url !== undefined || body.payment_status !== undefined) {
          const amount=body.amount_due===undefined?Number(existing.amount_due||0):Number(body.amount_due);
          const link=body.payment_url===undefined?existing.payment_url:String(body.payment_url||"").trim();
          const status=body.payment_status===undefined?String(existing.payment_status||"Unpaid"):String(body.payment_status);
          if(!Number.isFinite(amount)||amount<0||amount>10000000)return json({error:"Enter a valid amount."},400);
          if(link&&link.length>2000)return json({error:"Payment link is too long."},400);
          if(link&&!/^https:\/\//i.test(link))return json({error:"Payment link must start with https://"},400);
          if(!["Unpaid","Paid"].includes(status))return json({error:"Payment status must be Unpaid or Paid."},400);
          const paid= status==="Paid" ? amount : 0;
          await env.DB.prepare("UPDATE quote_requests SET amount_due=?, payment_url=?, payment_status=?, paid_amount=?, paid_at=CASE WHEN ?='Paid' THEN COALESCE(paid_at,datetime('now')) ELSE NULL END WHERE id=?").bind(amount,link,status,paid,status,id).run();
        }
        return json({ok:true});
      }
      const timeEdit = url.pathname.match(/^\/api\/time-entries\/(\d+)$/);
      if (timeEdit && (request.method === "PATCH" || request.method === "DELETE")) {
        const admin = await validAdmin(request, env); if (!admin) return json({error:"Sign in required."},401);
        if (request.method === "DELETE" && !canAdmin(admin, ["owner","ceo"])) return json({error:"Only owners or the CEO can delete time records."},403);
        if (request.method === "PATCH" && !canAdmin(admin, ["owner","ceo","coo","finance"])) return json({error:"Your rank cannot edit time records."},403);
        const id=Number(timeEdit[1]);
        const current=await env.DB.prepare("SELECT id FROM employee_time_entries WHERE id = ?").bind(id).first();
        if(!current)return json({error:"Time record not found."},404);
        if(request.method==="DELETE"){await env.DB.prepare("DELETE FROM employee_time_entries WHERE id = ?").bind(id).run();return json({ok:true});}
        const body=await readJson(request),action=String(body.action||""),created=String(body.created_at||"").trim();
        if(action!=="Clock In"&&action!=="Clock Out")return json({error:"Action must be Clock In or Clock Out."},400);
        if(!/^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}$/.test(created))return json({error:"Use date and time format YYYY-MM-DD HH:MM:SS."},400);
        await env.DB.prepare("UPDATE employee_time_entries SET action=?, created_at=? WHERE id=?").bind(action,created.replace("T"," "),id).run();
        return json({ok:true});
      }
      if (url.pathname === "/api/jobs" && (request.method === "GET" || request.method === "POST")) {
        const admin = await validAdmin(request, env); if (!admin) return json({error:"Sign in required."},401);
        if (!canAdmin(admin, ["owner","ceo","coo","operations","supervisor"])) return json({error:"Your rank cannot manage cleaning schedules."},403);
        await ensureOperationsTables(env);
        if (request.method === "GET") {
          const result = await env.DB.prepare("SELECT j.id,j.customer_name,j.location,j.service_date,j.start_time,j.employee_id,j.status,j.notes,e.full_name AS employee_name FROM cleaning_jobs j LEFT JOIN employees e ON e.id=j.employee_id ORDER BY j.service_date DESC,j.start_time DESC LIMIT 500").all();
          return json({jobs:result.results||[]});
        }
        const b=await readJson(request),customer=String(b.customer_name||"").trim(),location=String(b.location||"").trim(),date=String(b.service_date||""),time=String(b.start_time||""),notes=String(b.notes||"").trim(),employeeId=b.employee_id?Number(b.employee_id):null;
        if(!customer||customer.length>160||!/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/.test(date)||(time&&!/^([01][0-9]|2[0-3]):[0-5][0-9]$/.test(time))||location.length>300||notes.length>1000)return json({error:"Enter a customer, valid service date, and valid optional time, location, and notes."},400);
        if(employeeId!==null){const e=await env.DB.prepare("SELECT id FROM employees WHERE id=? AND active=1").bind(employeeId).first();if(!e)return json({error:"Choose an active employee."},400);}
        await env.DB.prepare("INSERT INTO cleaning_jobs (customer_name,location,service_date,start_time,employee_id,status,notes) VALUES (?,?,?,?,?,'Scheduled',?)").bind(customer,location,date,time||null,employeeId,notes).run();
        return json({ok:true},201);
      }
      const jobEdit=url.pathname.match(/^\/api\/jobs\/(\d+)$/);
      if(jobEdit&&(request.method==="PATCH"||request.method==="DELETE")){
        const admin=await validAdmin(request,env);if(!admin)return json({error:"Sign in required."},401);
        if(!canAdmin(admin,["owner","ceo","coo","operations"]))return json({error:"Your rank cannot change cleaning jobs."},403);
        await ensureOperationsTables(env);const id=Number(jobEdit[1]);
        if(request.method==="DELETE"){await env.DB.prepare("DELETE FROM cleaning_jobs WHERE id=?").bind(id).run();return json({ok:true});}
        const b=await readJson(request),status=String(b.status||"");
        if(!["Scheduled","In Progress","Completed","Cancelled"].includes(status))return json({error:"Choose a valid job status."},400);
        await env.DB.prepare("UPDATE cleaning_jobs SET status=? WHERE id=?").bind(status,id).run();return json({ok:true});
      }
      if (url.pathname === "/api/expenses" && (request.method === "GET" || request.method === "POST")) {
        const admin=await validAdmin(request,env);if(!admin)return json({error:"Sign in required."},401);
        if(!canAdmin(admin,["owner","ceo","finance"]))return json({error:"Your rank cannot view or record expenses."},403);
        await ensureOperationsTables(env);
        if(request.method==="GET"){
          const rows=await env.DB.prepare("SELECT id,category,amount,vendor,expense_date,notes FROM business_expenses ORDER BY expense_date DESC,id DESC LIMIT 500").all();
          const total=await env.DB.prepare("SELECT COALESCE(SUM(amount),0) AS total FROM business_expenses").first();
          const rev=await env.DB.prepare("SELECT COALESCE(SUM(paid_amount),0) AS revenue FROM quote_requests").first();
          return json({expenses:rows.results||[],total:Number(total?.total||0),revenue:Number(rev?.revenue||0),profit:Number(rev?.revenue||0)-Number(total?.total||0)});
        }
        const b=await readJson(request),category=String(b.category||"").trim(),amount=Number(b.amount),vendor=String(b.vendor||"").trim(),date=String(b.expense_date||""),notes=String(b.notes||"").trim();
        if(!category||category.length>80||!Number.isFinite(amount)||amount<=0||amount>10000000||!/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/.test(date)||vendor.length>160||notes.length>1000)return json({error:"Enter a category, valid amount and date. Vendor and notes must be under their limits."},400);
        await env.DB.prepare("INSERT INTO business_expenses(category,amount,vendor,expense_date,notes) VALUES(?,?,?,?,?)").bind(category,amount,vendor,date,notes).run();return json({ok:true},201);
      }
      const expenseEdit=url.pathname.match(/^\/api\/expenses\/(\d+)$/);
      if(expenseEdit&&request.method==="DELETE"){
        const admin=await validAdmin(request,env);if(!admin)return json({error:"Sign in required."},401);
        if(!canAdmin(admin,["owner","ceo","finance"]))return json({error:"Your rank cannot delete expenses."},403);
        await ensureOperationsTables(env);await env.DB.prepare("DELETE FROM business_expenses WHERE id=?").bind(Number(expenseEdit[1])).run();return json({ok:true});
      }
      if (url.pathname === "/api/login" && request.method === "POST") {
        const body = await readJson(request);
        const username = String(body.username || "").trim().toLowerCase();
        const password = String(body.password || "");
        const configuredUsername = String(env.ADMIN_USERNAME || "").trim();
        const configuredPassword = String(env.ADMIN_PASSWORD || "");
        if (!configuredUsername || !configuredPassword) {
          return json({ error: "Admin login is not fully configured. Check ADMIN_USERNAME and ADMIN_PASSWORD in this Worker environment." }, 503);
        }
        if (!env.SESSION_SECRET) {
          return json({ error: "Admin login is missing SESSION_SECRET in this Worker environment." }, 503);
        }
        if (username === configuredUsername.toLowerCase()) {
          if (password !== configuredPassword) return json({ error: "Incorrect username or password. Check that the credentials match the secrets for this website environment." }, 401);
          const token = await makeSession(env, configuredUsername);
          return json({ ok: true, role: "owner" }, 200, { "set-cookie": COOKIE_NAME + "=" + encodeURIComponent(token) + "; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=" + SESSION_SECONDS });
        }
        const employee = await env.DB.prepare("SELECT id, password_salt, password_hash, job_title FROM employees WHERE username = ? COLLATE NOCASE AND active = 1").bind(username).first();
        if (!employee || await passwordHash(password, employee.password_salt) !== employee.password_hash) return json({ error: "Incorrect username or password." }, 401);
        const role = roleForTitle(employee.job_title);
        if (!["ceo", "coo", "finance", "operations", "supervisor"].includes(role)) return json({ error: "This rank uses the Employee Portal. Please sign in at /employee." }, 403);
        const token = await makeSession(env, "employee:" + employee.id);
        return json({ ok: true, role }, 200, { "set-cookie": COOKIE_NAME + "=" + encodeURIComponent(token) + "; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=" + SESSION_SECONDS });
      }
      if (url.pathname === "/api/logout" && request.method === "POST") return json({ ok: true }, 200, { "set-cookie": COOKIE_NAME + "=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0" });
      if (url.pathname === "/api/quotes" && request.method === "POST") {
        const body = await readJson(request);
        const name = String(body.name || "").trim(), email = String(body.email || "").trim(), property = String(body.type || "").trim();
        if (!name || !email || !property || name.length > 120 || email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return json({ error: "Please provide a valid name, email, and property type." }, 400);
        await env.DB.prepare("INSERT INTO quote_requests (name, company, email, phone, property_type, frequency, details, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, datetime('now'))").bind(name, String(body.company || "").slice(0, 160), email, String(body.phone || "").slice(0, 60), property.slice(0, 100), String(body.frequency || "").slice(0, 80), String(body.details || "").slice(0, 4000)).run();
        return json({ ok: true }, 201);
      }
      if (url.pathname === "/api/time-entries" && request.method === "GET") {
        const admin = await validAdmin(request, env); if (!admin) return json({ error: "Sign in required." }, 401);
        if (!canAdmin(admin, ["owner","ceo","coo","operations","finance","supervisor"])) return json({ error: "Your rank cannot view time records." }, 403);
        const result = await env.DB.prepare("SELECT id, employee, action, created_at FROM employee_time_entries ORDER BY id DESC LIMIT 500").all();
        return json({ entries: result.results || [] });
      }
      if (url.pathname === "/api/revenue" && request.method === "GET") {
        const admin = await validAdmin(request, env); if (!admin) return json({error:"Sign in required."},401);
        if (!canAdmin(admin, ["owner","ceo","finance"])) return json({error:"Your rank cannot view financial reports."},403);
        const totals=await env.DB.prepare("SELECT COALESCE(SUM(paid_amount),0) AS total_revenue, SUM(CASE WHEN payment_status='Paid' THEN 1 ELSE 0 END) AS paid_count, COALESCE(SUM(CASE WHEN COALESCE(payment_status,'Unpaid')!='Paid' THEN amount_due ELSE 0 END),0) AS outstanding_total FROM quote_requests").first();
        return json(totals||{total_revenue:0,paid_count:0,outstanding_total:0});
      }
      if (url.pathname === "/api/requests" && request.method === "POST") {
        const admin = await validAdmin(request, env); if (!admin) return json({ error: "Sign in required." }, 401);
        if (!canAdmin(admin, ["owner","ceo","coo","operations"])) return json({ error: "Your rank cannot create customer records." }, 403);
        const body = await readJson(request);
        const name = String(body.name || "").trim(), email = String(body.email || "").trim(), property = String(body.type || "").trim();
        if (!name || name.length > 120 || !email || email.length > 254 || !/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(email) || !property || property.length > 100) return json({ error: "Enter a valid customer name, email, and property type." }, 400);
        await env.DB.prepare("INSERT INTO quote_requests (name, company, email, phone, property_type, frequency, details, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, datetime('now'))").bind(name, String(body.company || "").slice(0, 160), email, String(body.phone || "").slice(0, 60), property, String(body.frequency || "").slice(0, 80), String(body.details || "").slice(0, 4000)).run();
        return json({ ok: true }, 201);
      }
      if (url.pathname === "/api/requests" && request.method === "GET") {
        const admin = await validAdmin(request, env); if (!admin) return json({ error: "Sign in required." }, 401);
        if (!canAdmin(admin, ["owner","ceo","coo","finance","operations"])) return json({ error: "Your rank cannot view customer requests." }, 403);
        const result = await env.DB.prepare("SELECT id, name, company, email, phone, property_type, frequency, details, created_at, amount_due, payment_url, payment_status, paid_amount FROM quote_requests ORDER BY id DESC LIMIT 500").all();
        return json({ requests: result.results || [] });
      }
      if (url.pathname === "/handbook") {
        const admin = await validAdmin(request, env);
        const employee = admin ? null : await validEmployee(request, env);
        if (!admin && !employee) return Response.redirect(new URL("/employee", request.url).toString(), 302);
        return new Response(handbookPage(), { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } });
      }
      if (url.pathname === "/admin") {
        const admin = await validAdmin(request, env);
        if (!admin) return Response.redirect(new URL("/", request.url).toString(), 302);
        return new Response(adminPage(admin.role), { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } });
      }
      if (url.pathname.startsWith("/api/")) return json({ error: "Not found." }, 404);
      return env.ASSETS.fetch(request);
    } catch (error) {
      return json({ error: "The request could not be completed." }, 500);
    }
  }
};