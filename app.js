import crypto from "crypto";
import express from "express";
import cors from "cors";
import bcrypt from "bcryptjs";
import { connectDB } from "./db.js";
import { Product, Category, Company, AuthConfig } from "./models.js";

const app = express();
app.use(cors());
app.use(express.json({ limit: "2mb" }));

const TOKEN_TTL_MS = 7 * 24 * 60 * 60 * 1000;

function getAuthSecret() {
  return process.env.AUTH_SECRET || "ramdut-store-dev-secret-change-me";
}

function signToken() {
  const payload = Buffer.from(
    JSON.stringify({ exp: Date.now() + TOKEN_TTL_MS })
  ).toString("base64url");
  const sig = crypto
    .createHmac("sha256", getAuthSecret())
    .update(payload)
    .digest("base64url");
  return `${payload}.${sig}`;
}

function verifyToken(token) {
  if (!token || typeof token !== "string") return false;
  const parts = token.split(".");
  if (parts.length !== 2) return false;
  const [payload, sig] = parts;
  const expected = crypto
    .createHmac("sha256", getAuthSecret())
    .update(payload)
    .digest("base64url");
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expected);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return false;
  }
  try {
    const parsed = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    return Number.isFinite(parsed.exp) && Date.now() < parsed.exp;
  } catch {
    return false;
  }
}

function requireAuth(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7).trim() : "";
  if (!verifyToken(token)) {
    return res.status(401).json({ error: "અધિકૃત નથી. કૃપા કરીને ફરી લૉગિન કરો." });
  }
  next();
}

async function getOrInitAuthConfig() {
  let doc = await AuthConfig.findOne({ key: "main" });
  if (!doc) {
    const defaultPin = String(process.env.DEFAULT_PIN || "1234");
    const pinHash = await bcrypt.hash(defaultPin, 10);
    doc = await AuthConfig.create({ key: "main", pinHash });
  }
  return doc;
}

function parseNumericId(raw) {
  const n = Number(raw);
  return Number.isFinite(n) ? n : null;
}

function escapeRegex(str) {
  return String(str).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function parsePagination(query, defaultLimit = 25) {
  const page = Math.max(1, parseInt(query.page, 10) || 1);
  const limit = Math.min(100, Math.max(1, parseInt(query.limit, 10) || defaultLimit));
  return { page, limit, skip: (page - 1) * limit };
}

// Health check for UptimeRobot / cron-job.org keep-warm pings
app.get("/api/health", async (req, res) => {
  try {
    await connectDB();
    res.json({ ok: true, status: "connected", ts: Date.now() });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

// Login with PIN
app.post("/api/auth/login", async (req, res) => {
  try {
    await connectDB();
    const pin = String(req.body?.pin ?? "").trim();
    if (!pin) {
      return res.status(400).json({ error: "પાસવર્ડ દાખલ કરો." });
    }

    const authDoc = await getOrInitAuthConfig();
    const match = await bcrypt.compare(pin, authDoc.pinHash);
    if (!match) {
      return res.status(401).json({ error: "ખોટો પાસવર્ડ. ફરી પ્રયાસ કરો." });
    }

    const token = signToken();
    res.json({ token, expiresAt: Date.now() + TOKEN_TTL_MS });
  } catch (err) {
    console.error("Login error:", err);
    res.status(500).json({ error: "ડેટાબેઝ સાથે જોડાણ થઈ શક્યું નથી." });
  }
});

// Update PIN
app.put("/api/auth/password", requireAuth, async (req, res) => {
  try {
    await connectDB();
    const oldPin = String(req.body?.oldPin ?? "").trim();
    const newPin = String(req.body?.newPin ?? "").trim();

    if (newPin.length < 4) {
      return res.status(400).json({ error: "નવો પાસવર્ડ ઓછામાં ઓછા 4 અંકનો રાખો." });
    }

    const authDoc = await getOrInitAuthConfig();
    const match = await bcrypt.compare(oldPin, authDoc.pinHash);
    if (!match) {
      return res.status(400).json({ error: "હાલનો પાસવર્ડ ખોટો છે." });
    }

    authDoc.pinHash = await bcrypt.hash(newPin, 10);
    await authDoc.save();
    res.json({ ok: true });
  } catch (err) {
    console.error("Password update error:", err);
    res.status(500).json({ error: "પાસવર્ડ બદલવામાં ભૂલ આવી." });
  }
});

// Fetch all data in one fast round-trip (kept for compatibility)
app.get("/api/data", requireAuth, async (req, res) => {
  try {
    await connectDB();
    const [products, categories, companies] = await Promise.all([
      Product.find({}).sort({ id: 1 }).lean(),
      Category.find({}).sort({ id: 1 }).lean(),
      Company.find({}).sort({ name: 1 }).lean()
    ]);
    res.json({ products, categories, companies });
  } catch (err) {
    console.error("Fetch data error:", err);
    res.status(500).json({ error: "માહિતી લોડ થઈ શકી નથી." });
  }
});

// Paginated products list (supports search, company filter, and ?all=true for CSV export)
app.get("/api/products", requireAuth, async (req, res) => {
  try {
    await connectDB();
    if (req.query.all === "true") {
      const products = await Product.find({}).sort({ id: 1 }).lean();
      return res.json({ products, total: products.length });
    }

    const { page, limit, skip } = parsePagination(req.query, 10);
    const search = String(req.query.search || "").trim();
    const company = String(req.query.company || "").trim();

    const filter = {};
    if (company) {
      filter.company = company;
    }
    if (search) {
      const regex = new RegExp(escapeRegex(search), "i");
      filter.$or = [{ name: regex }, { company: regex }];
    }

    const [products, total, prodCompanies, regCompanies, summaryAgg] = await Promise.all([
      Product.find(filter).sort({ id: 1 }).skip(skip).limit(limit).lean(),
      Product.countDocuments(filter),
      Product.distinct("company"),
      Company.find({}, { name: 1, _id: 0 }).lean(),
      company
        ? Product.aggregate([
            { $match: filter },
            { $group: { _id: null, totalValue: { $sum: "$netPrice" } } }
          ])
        : Promise.resolve([])
    ]);

    const nameSet = new Set();
    regCompanies.forEach((c) => c.name && nameSet.add(c.name.trim()));
    prodCompanies.forEach((c) => c && String(c).trim() && nameSet.add(String(c).trim()));
    const companyNames = Array.from(nameSet).sort((a, b) => a.localeCompare(b, "gu"));

    res.json({
      products,
      total,
      page,
      limit,
      totalPages: Math.max(1, Math.ceil(total / limit)),
      companyNames,
      totalValue: summaryAgg[0]?.totalValue || 0
    });
  } catch (err) {
    console.error("Fetch products error:", err);
    res.status(500).json({ error: "વસ્તુઓ લોડ થઈ શકી નથી." });
  }
});

// Paginated companies list with product counts and total value
app.get("/api/companies", requireAuth, async (req, res) => {
  try {
    await connectDB();
    const search = String(req.query.search || "").trim();

    const [regCompanies, prodAgg] = await Promise.all([
      Company.find({}).lean(),
      Product.aggregate([
        { $match: { company: { $nin: [null, ""] } } },
        {
          $group: {
            _id: "$company",
            count: { $sum: 1 },
            totalValue: { $sum: "$netPrice" }
          }
        }
      ])
    ]);

    const map = new Map();
    for (const c of regCompanies) {
      const name = String(c.name || "").trim();
      if (name && !map.has(name)) {
        map.set(name, { id: c.id, name, count: 0, totalValue: 0 });
      }
    }
    for (const row of prodAgg) {
      const name = String(row._id || "").trim();
      if (!name) continue;
      const existing = map.get(name);
      if (existing) {
        existing.count = row.count;
        existing.totalValue = row.totalValue;
      } else {
        map.set(name, { id: name, name, count: row.count, totalValue: row.totalValue });
      }
    }

    let allList = Array.from(map.values()).sort((a, b) =>
      a.name.localeCompare(b.name, "gu")
    );
    const totalAll = allList.length;

    if (search) {
      const q = search.toLocaleLowerCase();
      allList = allList.filter((c) => c.name.toLocaleLowerCase().includes(q));
    }

    if (req.query.all === "true") {
      return res.json({ companies: allList, total: allList.length, totalAll });
    }

    const { page, limit, skip } = parsePagination(req.query, 10);
    const total = allList.length;
    const companies = allList.slice(skip, skip + limit);

    res.json({
      companies,
      total,
      totalAll,
      page,
      limit,
      totalPages: Math.max(1, Math.ceil(total / limit))
    });
  } catch (err) {
    console.error("Fetch companies error:", err);
    res.status(500).json({ error: "કંપનીઓ લોડ થઈ શકી નથી." });
  }
});

// Paginated categories list with product counts
app.get("/api/categories", requireAuth, async (req, res) => {
  try {
    await connectDB();
    const { page, limit, skip } = parsePagination(req.query, 10);

    const [categories, total, countAgg] = await Promise.all([
      Category.find({}).sort({ id: 1 }).skip(skip).limit(limit).lean(),
      Category.countDocuments({}),
      Product.aggregate([
        { $group: { _id: "$category", count: { $sum: 1 } } }
      ])
    ]);

    const countMap = new Map(countAgg.map((r) => [r._id, r.count]));
    const enriched = categories.map((c) => ({
      ...c,
      productCount: countMap.get(c.name) || 0
    }));

    res.json({
      categories: enriched,
      total,
      page,
      limit,
      totalPages: Math.max(1, Math.ceil(total / limit))
    });
  } catch (err) {
    console.error("Fetch categories error:", err);
    res.status(500).json({ error: "કેટેગરી લોડ થઈ શકી નથી." });
  }
});

// Save (create/update) a product
app.post("/api/products", requireAuth, async (req, res) => {
  try {
    await connectDB();
    const body = req.body || {};
    const id = parseNumericId(body.id) ?? Date.now();
    const name = String(body.name || "").trim();
    const company = String(body.company || "").trim();
    const netPrice = Number(body.netPrice || 0);
    const category = String(body.category || "અન્ય").trim() || "અન્ય";
    const unit = body.unit === "kg" ? "kg" : "piece";
    const quantity = Number.isFinite(Number(body.quantity)) ? Number(body.quantity) : 0;

    if (!name || !Number.isFinite(netPrice) || netPrice < 0) {
      return res.status(400).json({ error: "માન્ય વસ્તુની માહિતી આપો." });
    }

    const product = await Product.findOneAndUpdate(
      { id },
      { id, name, company, netPrice, category, unit, quantity },
      { upsert: true, new: true, lean: true }
    );

    if (company) {
      const existingComp = await Company.findOne({ name: company }).lean();
      if (!existingComp) {
        const compId = Date.now();
        await Company.create({ id: compId, name: company });
      }
    }

    res.json({ product });
  } catch (err) {
    console.error("Save product error:", err);
    res.status(500).json({ error: "વસ્તુ સેવ કરવામાં ભૂલ આવી." });
  }
});

// Bulk import products from CSV/Excel
app.post("/api/products/import", requireAuth, async (req, res) => {
  try {
    await connectDB();
    const items = Array.isArray(req.body?.items) ? req.body.items : [];
    if (!items.length) {
      return res.status(400).json({ error: "ઈમ્પોર્ટ માટે માન્ય ડેટા નથી." });
    }

    const existingProducts = await Product.find({}).lean();
    const existingByKey = new Map();
    let maxId = 0;
    for (const p of existingProducts) {
      maxId = Math.max(maxId, Number(p.id) || 0);
      const k = `${String(p.company || "").trim().toLowerCase()}||${String(p.name || "").trim().toLowerCase()}`;
      existingByKey.set(k, p);
    }

    const existingCompanies = await Company.find({}).lean();
    const companySet = new Set(existingCompanies.map((c) => c.name));
    let compMaxId = existingCompanies.reduce((m, c) => Math.max(m, Number(c.id) || 0), 0);

    let idSeed = Math.max(Date.now(), maxId);
    const bulkOps = [];
    const newCompanies = [];
    let addedCount = 0;
    let updatedCount = 0;
    let unchangedCount = 0;

    for (const raw of items) {
      const company = String(raw.company || "").trim();
      const name = String(raw.name || "").trim();
      const netPrice = Number(raw.netPrice || 0);
      if (!name) continue;

      if (company && !companySet.has(company)) {
        companySet.add(company);
        compMaxId += 1;
        newCompanies.push({ id: compMaxId, name: company });
      }

      const key = `${company.toLowerCase()}||${name.toLowerCase()}`;
      const existing = existingByKey.get(key);

      if (existing) {
        if (Number(existing.netPrice || 0) === netPrice) {
          unchangedCount += 1;
          continue;
        }
        bulkOps.push({
          updateOne: {
            filter: { id: existing.id },
            update: { $set: { netPrice } }
          }
        });
        existingByKey.set(key, { ...existing, netPrice });
        updatedCount += 1;
      } else {
        idSeed += 1;
        const created = {
          id: idSeed,
          company,
          name,
          netPrice: Number.isFinite(netPrice) ? netPrice : 0,
          category: "અન્ય",
          unit: "piece",
          quantity: 0
        };
        bulkOps.push({ insertOne: { document: created } });
        existingByKey.set(key, created);
        addedCount += 1;
      }
    }

    if (newCompanies.length) {
      await Company.insertMany(newCompanies, { ordered: false }).catch(() => {});
    }
    if (bulkOps.length) {
      await Product.bulkWrite(bulkOps);
    }

    res.json({ addedCount, updatedCount, unchangedCount });
  } catch (err) {
    console.error("Import error:", err);
    res.status(500).json({ error: "ઈમ્પોર્ટ કરવામાં ભૂલ આવી." });
  }
});

// Delete a product
app.delete("/api/products/:id", requireAuth, async (req, res) => {
  try {
    await connectDB();
    const id = parseNumericId(req.params.id);
    if (id === null) {
      return res.status(400).json({ error: "અમાન્ય ID." });
    }
    await Product.deleteOne({ id });
    res.json({ ok: true });
  } catch (err) {
    console.error("Delete product error:", err);
    res.status(500).json({ error: "વસ્તુ ડિલીટ કરવામાં ભૂલ આવી." });
  }
});

// Save (create/update) a company
app.post("/api/companies", requireAuth, async (req, res) => {
  try {
    await connectDB();
    const name = String(req.body?.name || "").trim();
    const id = parseNumericId(req.body?.id) ?? Date.now();
    if (!name) {
      return res.status(400).json({ error: "કંપનીનું નામ લખો." });
    }
    const company = await Company.findOneAndUpdate(
      { id },
      { id, name },
      { upsert: true, new: true, lean: true }
    );
    res.json({ company });
  } catch (err) {
    console.error("Save company error:", err);
    res.status(500).json({ error: "કંપની સેવ કરવામાં ભૂલ આવી." });
  }
});

// Delete a company and clear company field on its products
app.delete("/api/companies/:id", requireAuth, async (req, res) => {
  try {
    await connectDB();
    const id = parseNumericId(req.params.id);
    const companyName = String(req.query.name || "").trim();

    if (id !== null) {
      await Company.deleteOne({ id });
    }
    if (companyName) {
      await Company.deleteMany({ name: companyName });
      await Product.updateMany({ company: companyName }, { $set: { company: "" } });
    }
    res.json({ ok: true });
  } catch (err) {
    console.error("Delete company error:", err);
    res.status(500).json({ error: "કંપની ડિલીટ કરવામાં ભૂલ આવી." });
  }
});

// Save (create/update) a category (and rename on products if oldName changed)
app.post("/api/categories", requireAuth, async (req, res) => {
  try {
    await connectDB();
    const id = parseNumericId(req.body?.id) ?? Date.now();
    const name = String(req.body?.name || "").trim();
    const unit = req.body?.unit === "piece" ? "piece" : "kg";
    const oldName = req.body?.oldName ? String(req.body.oldName).trim() : null;

    if (!name) {
      return res.status(400).json({ error: "કેટેગરીનું નામ લખો." });
    }

    const category = await Category.findOneAndUpdate(
      { id },
      { id, name, unit },
      { upsert: true, new: true, lean: true }
    );

    if (oldName && oldName !== name) {
      await Product.updateMany({ category: oldName }, { $set: { category: name } });
    }

    res.json({ category });
  } catch (err) {
    console.error("Save category error:", err);
    res.status(500).json({ error: "કેટેગરી સેવ કરવામાં ભૂલ આવી." });
  }
});

// Delete a category
app.delete("/api/categories/:id", requireAuth, async (req, res) => {
  try {
    await connectDB();
    const id = parseNumericId(req.params.id);
    if (id === null) {
      return res.status(400).json({ error: "અમાન્ય ID." });
    }
    await Category.deleteOne({ id });
    res.json({ ok: true });
  } catch (err) {
    console.error("Delete category error:", err);
    res.status(500).json({ error: "કેટેગરી ડિલીટ કરવામાં ભૂલ આવી." });
  }
});

export default app;
