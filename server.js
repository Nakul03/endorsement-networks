require("dotenv").config();
const express = require("express"),
  mongoose = require("mongoose"),
  jwt = require("jsonwebtoken"),
  crypto = require("crypto"),
  path = require("path");
const { MONGO_URI, JWT_SECRET, ADMIN_EMAIL, PORT = 3000 } = process.env;
if (!MONGO_URI || !JWT_SECRET) {
  console.error("Set MONGO_URI and JWT_SECRET in .env");
  process.exit(1);
}
// Password helpers: built-in scrypt (no extra dependency). Swap these two functions for bcrypt later.
const hash = (s) => {
  const salt = crypto.randomBytes(16).toString("hex");
  return salt + ":" + crypto.scryptSync(s, salt, 32).toString("hex");
};
const check = (s, h) => {
  const [salt, k] = h.split(":");
  return crypto.timingSafeEqual(Buffer.from(k, "hex"), crypto.scryptSync(s, salt, 32));
};
const norm = (s) =>
    String(s || "")
      .trim()
      .toLowerCase(),
  OID = mongoose.Schema.Types.ObjectId;
const Q = [
  "What was your first pet’s name?",
  "What street did you grow up on?",
  "What was your childhood nickname?",
  "What is your favourite teacher’s surname?",
];
const User = mongoose.model(
  "User",
  new mongoose.Schema(
    {
      name: String,
      email: { type: String, unique: true },
      pass: String,
      question: String,
      answer: String,
      level: { type: Number, default: 3 },
      parent: { type: OID, default: null },
    },
    { timestamps: true },
  ),
);
const endoSchema = new mongoose.Schema(
  { from: OID, to: OID, skill: String, level: Number },
  { timestamps: true },
);
endoSchema.index({ from: 1, to: 1 }, { unique: true }); // one endorsement per pair of people
const Endo = mongoose.model("Endo", endoSchema);
const Req = mongoose.model(
  "Req",
  new mongoose.Schema(
    { from: OID, to: OID, skill: String, status: { type: String, default: "pending" } },
    { timestamps: true },
  ),
);
const Clear = mongoose.model("Clear", new mongoose.Schema({ key: { type: String, unique: true } }));
const Audit = mongoose.model("Audit", new mongoose.Schema({ text: String }, { timestamps: true }));
const W = { 1: 5, 2: 3, 3: 1 };
const tok = (u) => jwt.sign({ id: u.id }, JWT_SECRET, { expiresIn: "7d" });
const pub = (u) => ({
  id: u.id,
  name: u.name,
  email: u.email,
  level: u.level,
  parent: u.parent ? String(u.parent) : null,
});
const bad = (m, status = 400) => {
  const e = new Error(m);
  e.status = status;
  throw e;
};
const h = (f) => (q, s) =>
  f(q, s).catch((e) => s.status(e.status || 400).json({ error: e.message }));
const oid = (x) => (mongoose.isValidObjectId(x) ? String(x) : bad("Invalid id"));
const log = (by, t) => Audit.create({ text: by.name + " " + t });
const hits = {};
const limit = (key, max) => {
  const n = Date.now(),
    a = (hits[key] || []).filter((t) => n - t < 9e5);
  if (a.length >= max) bad("Too many attempts. Please try again in 15 minutes.", 429);
  a.push(n);
  hits[key] = a;
};
const fakeQ = (e) => Q[[...e].reduce((a, c) => a + c.charCodeAt(0), 0) % Q.length]; // same answer for unknown emails, so we don't reveal who has an account
const auth = async (q, s, n) => {
  try {
    const { id } = jwt.verify((q.headers.authorization || "").slice(7), JWT_SECRET);
    q.user = await User.findById(id);
    if (!q.user) throw 0;
    n();
  } catch {
    s.status(401).json({ error: "Please log in" });
  }
};
const need = (lv) => (q, s, n) =>
  q.user.level <= lv ? n() : s.status(403).json({ error: "Not allowed" });
const anc = (users, u) => {
  const m = Object.fromEntries(users.map((x) => [x.id, x])),
    a = [];
  let p = u.parent && m[String(u.parent)];
  while (p) {
    a.push(p);
    p = p.parent && m[String(p.parent)];
  }
  return a;
};
const monthUsed = (id) => {
  const d = new Date();
  d.setDate(1);
  d.setHours(0, 0, 0, 0);
  return Endo.countDocuments({ from: id, createdAt: { $gte: d } });
};
const lastSteward = async (t) => t.level == 1 && (await User.countDocuments({ level: 1 })) < 2;

// Fake-endorsement detection: mutual (A<->B) and 3-rings (A->B->C->A). Flagged = 0 pts until a Steward clears it.
async function graph() {
  const [users, es, cl] = await Promise.all([
    User.find(),
    Endo.find().sort("-createdAt"),
    Clear.find(),
  ]);
  const m = {},
    ids = new Set(),
    flags = [],
    seen = new Set(),
    cleared = new Set(cl.map((c) => c.key));
  es.forEach((e) => (m[e.from + ">" + e.to] = e));
  es.forEach((e) => {
    const r = m[e.to + ">" + e.from];
    if (r) {
      const k = [e.from, e.to].sort().join("|");
      if (!seen.has(k)) {
        seen.add(k);
        flags.push({
          key: k,
          type: "Mutual",
          users: [String(e.from), String(e.to)],
          ids: [e.id, r.id],
        });
      }
    }
    es.forEach((f) => {
      if (
        String(f.from) == String(e.to) &&
        String(f.to) != String(e.from) &&
        String(f.to) != String(e.to)
      ) {
        const g = m[f.to + ">" + e.from];
        if (g) {
          const us = [e.from, e.to, f.to].map(String),
            k = "ring:" + [...us].sort().join("|");
          if (!seen.has(k)) {
            seen.add(k);
            flags.push({ key: k, type: "Ring", users: us, ids: [e.id, f.id, g.id] });
          }
        }
      }
    });
  });
  flags.forEach((f) => {
    f.cleared = cleared.has(f.key);
    if (!f.cleared) f.ids.forEach((i) => ids.add(String(i)));
  });
  const L = {},
    pts = {};
  users.forEach((u) => {
    L[u.id] = u.level;
    pts[u.id] = 0;
  });
  es.forEach((e) => {
    if (!ids.has(String(e.id)) && pts[e.to] !== undefined)
      pts[e.to] += W[e.level || L[e.from]] || 1;
  }); // weight = endorser's level AT THE TIME
  return { users, es, flags, pts, bad: ids };
}
const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, "public")));
app.get("/", (q, s) => s.sendFile(path.join(__dirname, "public", "index.html")));

app.post(
  "/api/signup",
  h(async (q, s) => {
    const { name, email, password, question, answer } = q.body,
      em = norm(email);
    if (!name || !em || !password || !question || !answer) bad("Please fill every field");
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(em)) bad("Please enter a valid email address");
    if (name.trim().length > 60) bad("Name is too long");
    if (password.length < 6) bad("Password must be at least 6 characters");
    if (await User.findOne({ email: em })) bad("That email is already registered");
    try {
      const u = await User.create({
        name: name.trim(),
        email: em,
        pass: hash(password),
        question,
        answer: hash(norm(answer)),
        level: em === norm(ADMIN_EMAIL) ? 1 : 3,
      });
      s.json({ token: tok(u) });
    } catch (e) {
      if (e.code === 11000) bad("That email is already registered");
      throw e;
    }
  }),
);
app.post(
  "/api/login",
  h(async (q, s) => {
    const em = norm(q.body.email);
    limit("l" + q.ip + em, 10);
    const u = await User.findOne({ email: em });
    if (!u || !check(q.body.password || "", u.pass)) bad("Wrong email or password", 401);
    s.json({ token: tok(u) });
  }),
);
app.post(
  "/api/forgot/question",
  h(async (q, s) => {
    const em = norm(q.body.email);
    limit("q" + q.ip, 20);
    const u = await User.findOne({ email: em });
    s.json({ question: u ? u.question : fakeQ(em) });
  }),
);
app.post(
  "/api/forgot/reset",
  h(async (q, s) => {
    const em = norm(q.body.email);
    limit("r" + q.ip + em, 5);
    const u = await User.findOne({ email: em });
    if (!u || !check(norm(q.body.answer), u.answer)) bad("Incorrect answer");
    if (!q.body.newPassword || q.body.newPassword.length < 6)
      bad("Password must be at least 6 characters");
    u.pass = hash(q.body.newPassword);
    await u.save();
    s.json({ ok: true });
  }),
);

app.get(
  "/api/state",
  auth,
  h(async (q, s) => {
    const g = await graph(),
      me = q.user;
    const inTree = (uid) => {
      const u = g.users.find((x) => x.id == uid);
      return me.level == 1 || uid == me.id || (u && anc(g.users, u).some((a) => a.id == me.id));
    };
    const flags = me.level > 2 ? [] : g.flags.filter((f) => f.users.some(inTree));
    const reqs = await Req.find({ $or: [{ from: me.id }, { to: me.id }] }).sort("-createdAt");
    const audit =
      me.level == 1
        ? (await Audit.find().sort("-createdAt").limit(15)).map((a) => ({
            text: a.text,
            at: a.createdAt,
          }))
        : [];
    s.json({
      me: pub(me),
      users: g.users.map(pub),
      pts: g.pts,
      audit,
      quota: me.level == 3 ? { used: await monthUsed(me.id), max: 5 } : null,
      edges: g.es.map((e) => ({
        id: e.id,
        from: String(e.from),
        to: String(e.to),
        skill: e.skill,
        at: e.createdAt,
        flagged: g.bad.has(String(e.id)),
      })),
      feed: g.es
        .slice(0, 25)
        .map((e) => ({
          id: e.id,
          from: String(e.from),
          to: String(e.to),
          skill: e.skill,
          at: e.createdAt,
          flagged: g.bad.has(String(e.id)),
        })),
      flags,
      reqs: reqs.map((r) => ({
        id: r.id,
        from: String(r.from),
        to: String(r.to),
        skill: r.skill,
        status: r.status,
      })),
      stats: {
        total: g.es.length,
        flagged: g.bad.size,
        rate: g.es.length ? Math.round((g.bad.size / g.es.length) * 100) : 0,
        open: g.flags.filter((f) => !f.cleared).length,
      },
    });
  }),
);

app.post(
  "/api/endorse",
  auth,
  h(async (q, s) => {
    const to = oid(q.body.to),
      skill = String(q.body.skill || "")
        .trim()
        .slice(0, 60);
    if (!skill) bad("Add a skill or contribution");
    if (to == q.user.id) bad("You can’t endorse yourself");
    const t = await User.findById(to);
    if (!t) bad("User not found");
    if (t.level != 3) bad("Only students can receive endorsements");
    if (q.user.level == 3 && (await monthUsed(q.user.id)) >= 5)
      bad("You’ve used all 5 endorsements for this month");
    try {
      await Endo.create({ from: q.user.id, to, skill, level: q.user.level });
    } catch (e) {
      if (e.code === 11000) bad("You’ve already endorsed this person");
      throw e;
    }
    s.json({ ok: true });
  }),
);
app.delete(
  "/api/endorse/:id",
  auth,
  h(async (q, s) => {
    const e = await Endo.findById(oid(q.params.id));
    if (!e) bad("Endorsement not found", 404);
    if (String(e.from) != q.user.id && q.user.level != 1) bad("Not allowed", 403);
    await e.deleteOne();
    if (String(e.from) != q.user.id) await log(q.user, "removed an endorsement");
    s.json({ ok: true });
  }),
);
app.post(
  "/api/requests",
  auth,
  h(async (q, s) => {
    const users = await User.find(),
      to = oid(q.body.to),
      skill = String(q.body.skill || "")
        .trim()
        .slice(0, 60);
    if (q.user.level != 3) bad("Only students request endorsements");
    if (!skill) bad("Add a skill");
    if (!anc(users, q.user).some((a) => a.id == to))
      bad("You can only request from your Guide or Steward");
    if (await Endo.findOne({ from: to, to: q.user.id })) bad("They’ve already endorsed you");
    if (await Req.findOne({ from: q.user.id, to, status: "pending" }))
      bad("You already have a pending request with them");
    await Req.create({ from: q.user.id, to, skill });
    s.json({ ok: true });
  }),
);
app.post(
  "/api/requests/:id/:act",
  auth,
  h(async (q, s) => {
    const r = await Req.findById(oid(q.params.id));
    if (!r || String(r.to) != q.user.id || r.status != "pending") bad("Request not found");
    if (q.params.act == "ok") {
      try {
        await Endo.create({ from: q.user.id, to: r.from, skill: r.skill, level: q.user.level });
      } catch (e) {
        if (e.code !== 11000) throw e;
      }
      r.status = "endorsed";
    } else r.status = "declined";
    await r.save();
    s.json({ ok: true });
  }),
);
app.post(
  "/api/flags/clear",
  auth,
  need(1),
  h(async (q, s) => {
    const key = String(q.body.key || "");
    if (!key) bad("Missing key");
    await Clear.updateOne({ key }, { key }, { upsert: true });
    await log(
      q.user,
      "marked a " + (key.startsWith("ring:") ? "ring" : "mutual") + " flag as genuine",
    );
    s.json({ ok: true });
  }),
);
app.put(
  "/api/admin/users/:id",
  auth,
  need(1),
  h(async (q, s) => {
    const id = oid(q.params.id),
      level = +q.body.level,
      parent = q.body.parent ? oid(q.body.parent) : null,
      t = await User.findById(id);
    if (!t) bad("User not found");
    if (![1, 2, 3].includes(level)) bad("Invalid level");
    const p = parent && (await User.findById(parent));
    if (parent == id) bad("A user can’t be their own parent");
    if (level == 1 && parent) bad("Steward has no parent");
    if (level == 2 && (!p || p.level != 1)) bad("A Guide must sit under a Steward");
    if (level == 3 && parent && (!p || p.level != 2)) bad("A Student must sit under a Guide");
    if (level != 1 && (await lastSteward(t))) bad("There must be at least one Steward");
    const changed = t.level != level;
    await User.findByIdAndUpdate(id, { level, parent });
    if (changed) await User.updateMany({ parent: id }, { parent: null }); // people under a demoted/promoted user become unplaced
    await log(
      q.user,
      `set ${t.name} to ${["", "Steward", "Guide", "Student"][level]}${p ? " under " + p.name : ""}`,
    );
    s.json({ ok: true });
  }),
);
app.delete(
  "/api/admin/users/:id",
  auth,
  need(1),
  h(async (q, s) => {
    const id = oid(q.params.id),
      t = await User.findById(id);
    if (!t) bad("User not found");
    if (id == q.user.id) bad("You can’t remove yourself");
    if (await lastSteward(t)) bad("There must be at least one Steward");
    await Promise.all([
      User.deleteOne({ _id: id }),
      Endo.deleteMany({ $or: [{ from: id }, { to: id }] }),
      Req.deleteMany({ $or: [{ from: id }, { to: id }] }),
      User.updateMany({ parent: id }, { parent: null }),
    ]);
    await log(q.user, "removed " + t.name);
    s.json({ ok: true });
  }),
);

app.post(
  "/api/admin/demo",
  auth,
  need(1),
  h(async (q, s) => {
    if (await User.findOne({ email: "demo.guide1@demo.local" })) bad("Demo data is already loaded");
    const mk = (n, i, l, p) =>
      User.create({
        name: n,
        email: "demo." + i + "@demo.local",
        pass: hash("demo123"),
        question: Q[0],
        answer: hash("rex"),
        level: l,
        parent: p,
      });
    const g1 = await mk("Anita Rao", "guide1", 2, q.user.id),
      g2 = await mk("Karan Mehta", "guide2", 2, q.user.id);
    const names = [
        ["Riya Shah", g1],
        ["Sam Patel", g1],
        ["Meera Iyer", g1],
        ["Dev Kapoor", g2],
        ["Isha Nair", g2],
        ["Zoya Khan", g2],
        ["Arjun Das", g2],
      ],
      st = [];
    for (const [i, [n, g]] of names.entries()) st.push(await mk(n, "s" + i, 3, g.id));
    const ago = (d) => new Date(Date.now() - d * 864e5);
    const E = [
      [g1, 0, "Research", 3, 2],
      [g1, 1, "Teamwork", 20, 2],
      [g2, 3, "Coding", 40, 2],
      [g2, 4, "Design", 10, 2],
      [g2, 5, "Leadership", 65, 2],
      [q.user, 2, "Presentation", 5, 1],
      [st[0], 1, "Teamwork", 12, 3],
      [st[1], 0, "Teamwork", 11, 3],
      [st[3], 4, "Coding", 30, 3],
      [st[4], 5, "Design", 28, 3],
      [st[5], 3, "Writing", 27, 3],
      [st[2], 0, "Clear explanations", 8, 3],
    ];
    for (const [f, t, k, d, l] of E)
      await Endo.create({ from: f.id, to: st[t].id, skill: k, level: l, createdAt: ago(d) });
    await log(q.user, "loaded demo data");
    s.json({ ok: true });
  }),
);

mongoose
  .connect(MONGO_URI)
  .then(async () => {
    await Endo.init();
    app.listen(PORT, () => console.log("Running on http://localhost:" + PORT));
  })
  .catch((e) => console.error("Mongo error:", e.message));
