// vibe-scanner dashboard server.
//
// One endpoint does the real work:
//   GET  /api/vibe-scan?domain=…   SSE stream — spawns `python -m scans.vibe_scan_cli`
//                                  and forwards each JSON line from stdout as one SSE frame.
// The former POST /api/assess GPT-4o proxy is removed (code review P2-10): the page
// writes its assessments with its own rules engine.
//
// Static dashboard lives in ./public — root path redirects to /vibe-scan.html.

require("dotenv").config({ path: require("path").join(__dirname, "..", ".env") });

const express   = require("express");
const cors      = require("cors");
const helmet    = require("helmet");
const { rateLimit } = require("express-rate-limit");
const path      = require("path");
const { spawn } = require("child_process");

const PORT             = parseInt(process.env.PORT || "8080", 10);
const ALLOWED_ORIGINS  = process.env.ALLOWED_ORIGINS
  ? process.env.ALLOWED_ORIGINS.split(",").map(s => s.trim())
  : false; // no cross-origin requests unless ALLOWED_ORIGINS is set

// A bare hostname: labels of letters, digits and hyphens, an alphabetic TLD.
const DOMAIN_RE = /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

const DASHBOARD_PASSWORD = process.env.DASHBOARD_PASSWORD;

const app = express();
// Behind the ALB every request carries X-Forwarded-For. Trust the single
// proxy hop so express-rate-limit can key on the real client IP instead of
// throwing ERR_ERL_UNEXPECTED_X_FORWARDED_FOR.
app.set("trust proxy", 1);
// Optional HTTP basic auth for the whole dashboard (set DASHBOARD_PASSWORD).
if (DASHBOARD_PASSWORD) {
  const basicAuth = require("express-basic-auth");
  app.use(basicAuth({
    users: { admin: DASHBOARD_PASSWORD },
    challenge: true,
    realm: "VibeScan Dashboard",
  }));
}

// Code review P2-47: CSP on. All script is served from this origin
// (public/vibe-scan.js, public/vendor/jspdf.umd.min.js); nothing inline.
app.use(helmet({
  contentSecurityPolicy: {
    useDefaults: false,
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      scriptSrcAttr: ["'none'"],
      styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
      imgSrc: ["'self'", "data:"],
      fontSrc: ["'self'", "data:", "https://fonts.gstatic.com"],
      connectSrc: ["'self'"],
      objectSrc: ["'none'"],
      baseUri: ["'none'"],
      formAction: ["'self'"],
      frameAncestors: ["'none'"],
    },
  },
}));
app.use(express.json());
app.use(cors({ origin: ALLOWED_ORIGINS }));
app.use("/api/", rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
}));
app.use(express.static(path.join(__dirname, "public")));

app.get("/api/health", (_req, res) => {
  res.json({ ok: true });
});

// SSE-streamed real scan. Spawns the Python CLI and forwards JSON-line events.
app.get("/api/vibe-scan", (req, res) => {
  // First filter here; scans/vibe_scan_cli.py applies the full check
  // (utils/net_guard.clean_domain: no IPs, ports, internal or denied hosts).
  const domain = (req.query.domain || "").toString().trim().toLowerCase();
  if (!DOMAIN_RE.test(domain)) {
    return res.status(400).json({ error: "Enter a company domain, for example acme.com." });
  }
  const name = (req.query.name || "").toString().trim().slice(0, 100).replace(/[^\p{L}\p{N} .&'-]/gu, "");
  const maxApps = Math.max(1, Math.min(50, parseInt(req.query.max_apps, 10) || 20));

  res.setHeader("Content-Type", "text/event-stream");
  res.setHeader("Cache-Control", "no-cache");
  res.setHeader("Connection", "keep-alive");
  res.setHeader("X-Accel-Buffering", "no");
  res.flushHeaders();

  const heartbeat = setInterval(() => res.write(": ping\n\n"), 15_000);
  const closeStream = () => { clearInterval(heartbeat); try { res.end(); } catch {} };

  // Project root is one level up — that's where scans/ lives. python3 picks up
  // a venv binary when the image is built that way; users running outside Docker
  // should activate their venv before `npm start`.
  const projectRoot = path.resolve(__dirname, "..");
  const pythonBin = process.env.PYTHON_BIN || "python3";
  const args = ["-m", "scans.vibe_scan_cli", "--domain", domain, "--max-apps", String(maxApps)];
  if (name) args.push("--name", name);

  // Code review P2-49: no user input in the logs.
  console.log(`[vibe-scan] scan started (max_apps=${maxApps})`);
  const child = spawn(pythonBin, args, { cwd: projectRoot, env: process.env });

  let buf = "";
  child.stdout.on("data", chunk => {
    buf += chunk.toString();
    const lines = buf.split("\n");
    buf = lines.pop() || "";
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      try {
        const evt = JSON.parse(trimmed);
        res.write(`data: ${JSON.stringify(evt)}\n\n`);
      } catch {
        console.warn(`[vibe-scan] non-JSON line from scanner (${trimmed.length} chars)`);
      }
    }
  });

  // Scanner stderr stays in the server log (no request input is passed to
  // Python logging); it is never sent to the caller (code review P2-49).
  child.stderr.on("data", chunk => {
    console.warn("[vibe-scan stderr]", chunk.toString().slice(0, 500));
  });

  child.on("error", err => {
    console.error("[vibe-scan] spawn error:", err);
    res.write(`data: ${JSON.stringify({ type: "error", message: "Failed to start scanner subprocess." })}\n\n`);
    closeStream();
  });

  child.on("close", code => {
    // Exit 2: the scanner refused the input and already sent its own message.
    if (code !== 0 && code !== 2) {
      console.warn(`[vibe-scan] child exited with code ${code}`);
      // A fixed message: no Python error text reaches the caller.
      res.write(`data: ${JSON.stringify({
        type: "error",
        message: "The scan could not be completed. Please try again later.",
      })}\n\n`);
    }
    closeStream();
  });

  req.on("close", () => {
    try { child.kill("SIGTERM"); } catch {}
    closeStream();
  });
});

app.get("/", (_req, res) => res.redirect("/vibe-scan.html"));

app.listen(PORT, () => {
  console.log(`vibe-scanner listening on :${PORT}`);
});
