/* ============================================================
 * IUTIAN Book Shop — access gate (v2)
 *
 * HTML prerequisites (in <head>, before this module):
 *   <script src="https://cdnjs.cloudflare.com/ajax/libs/crypto-js/4.1.1/crypto-js.min.js"></script>
 * ============================================================ */

import { initializeApp } from "https://www.gstatic.com/firebasejs/9.19.1/firebase-app.js";
import { getDatabase, ref, set, get, remove } from "https://www.gstatic.com/firebasejs/9.19.1/firebase-database.js";

/* ---------- Config ---------- */
const CONFIG = {
  maxAttempts: 3,
  pinLength: 4,
  attemptKey: "iutian_pin_attempts",
  blockedIpsKey: "blocked_ips",
  errorDisplayMs: 10_000,
  ipCheckMs: 10_000,
  vpnCheckMs: 60_000,
  pinRefreshMs: 5_000,
  geoBlockRadiusM: 250,
  // SECURITY: remove in production.
  masterPin: "1111",
  // SECURITY: plaintext PIN is written to RTDB. Only keep true if an admin UI needs it.
  storePlaintextPin: true,
};

const PATHS = {
  pin: "pin",
  hpin: "hpin",
  refreshPin: "refresh_pin",
  access: "access",
  ips: "blocked/details/admin/gateway/ips",
  locations: "blocked/details/admin/gateway/locations",
  devices: "blocked/details/admin/gateway/devices",
};

/* ---------- Firebase ---------- */
const firebaseConfig = {
  apiKey: "AIzaSyCzT77IureChCmwMkYq45oMVpmNTJgXYUw",
  authDomain: "iutianbookshop.firebaseapp.com",
  databaseURL: "https://iutianbookshop-default-rtdb.asia-southeast1.firebasedatabase.app",
  projectId: "iutianbookshop",
  storageBucket: "iutianbookshop.appspot.com",
  messagingSenderId: "300755004711",
  appId: "1:300755004711:web:fb9a9033b13b016cc78d02",
  measurementId: "G-64VGT3VT75",
};
const app = initializeApp(firebaseConfig);
const database = getDatabase(app);

const pinRef      = ref(database, PATHS.pin);
const hpinRef     = ref(database, PATHS.hpin);
const refreshRef  = ref(database, PATHS.refreshPin);
const accessRef   = ref(database, PATHS.access);

/* ---------- Crypto ---------- */
const Crypto = globalThis.CryptoJS;
if (!Crypto) console.error("[app.js] CryptoJS not loaded — hashing will fail.");

const sha256 = (s) => (Crypto ? Crypto.SHA256(String(s)).toString() : null);

/* ---------- DOM helpers ---------- */
const $id = (id) => (typeof document !== "undefined" ? document.getElementById(id) : null);

function showError(msg, ms = CONFIG.errorDisplayMs) {
  const el = $id("error-message");
  if (!el) { console.warn("[error]", msg); return; }
  el.textContent = msg;
  el.style.display = "block";
  clearTimeout(el._hideT);
  el._hideT = setTimeout(() => { el.style.display = "none"; }, ms);
}

function disablePinForm(delayMs = 0) {
  const run = () => {
    const pin = $id("pin");
    const btn = $id("pinForm")?.querySelector("button");
    if (pin) pin.disabled = true;
    if (btn) btn.disabled = true;
  };
  delayMs > 0 ? setTimeout(run, delayMs) : run();
}

/* ---------- Attempt persistence ---------- */
const getAttempts   = () => parseInt(localStorage.getItem(CONFIG.attemptKey) || "0", 10) || 0;
const setAttempts   = (n) => localStorage.setItem(CONFIG.attemptKey, String(n));
const resetAttempts = () => localStorage.removeItem(CONFIG.attemptKey);

/* ---------- Haversine distance (now actually usable) ---------- */
/**
 * @param {number} lat1  @param {number} lon1
 * @param {number} lat2  @param {number} lon2
 * @returns {number} distance in meters
 */
function calculateDistance(lat1, lon1, lat2, lon2) {
  const n1 = Number(lat1), n2 = Number(lat2);
  const e1 = Number(lon1), e2 = Number(lon2);
  if ([n1, n2, e1, e2].some(Number.isNaN)) return Infinity; // fail closed

  const R = 6_371_000; // meters
  const toRad = (d) => d * Math.PI / 180;
  const dLat = toRad(n2 - n1);
  const dLon = toRad(e2 - e1);
  const a = Math.sin(dLat / 2) ** 2
          + Math.cos(toRad(n1)) * Math.cos(toRad(n2)) * Math.sin(dLon / 2) ** 2;
  return 2 * R * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
}

/* ---------- Location ---------- */
/**
 * @returns {Promise<{lat:number, lon:number}>} numeric coords
 */
function getCurrentLocation() {
  return new Promise((resolve, reject) => {
    if (!navigator.geolocation) {
      reject(new Error("Error 40! Geolocation not supported."));
      return;
    }
    navigator.geolocation.getCurrentPosition(
      (pos) => resolve({
        lat: Number(pos.coords.latitude.toFixed(6)),
        lon: Number(pos.coords.longitude.toFixed(6)),
      }),
      (err) => {
        const msg = {
          [err.PERMISSION_DENIED]:    "Error 40! Access denied by the user.",
          [err.POSITION_UNAVAILABLE]: "Error 20! Location information is unavailable.",
          [err.TIMEOUT]:              "Error 30! Request timed out.",
        }[err.code] || "Error 10! Location lookup interrupted.";
        reject(new Error(msg));
      },
      { timeout: 10_000, maximumAge: 60_000 },
    );
  });
}

/** Canonical string form for storage — no underscores as decimals. */
function locationKey(lat, lon) {
  return `Lat_${lat}_Long_${lon}`;   // dots are safe in Firebase keys
}

/** Parse back from canonical form → numbers. */
function parseLocationKey(str) {
  const m = typeof str === "string" && str.match(/Lat_(-?[\d.]+)_Long_(-?[\d.]+)/);
  return m ? { lat: Number(m[1]), lon: Number(m[2]) } : null;
}

/* ---------- VPN / hosting detection ---------- */
const VPN_KEYWORDS = [
  "vpn", "proxy", "virtual private network", "virtual private server", "anonymizer",
  "openvpn", "wireguard", "softether", "anyconnect", "globalprotect", "pulse secure",
  "fortigate", "pfsense", "opnsense", "squid", "tor", "onion", "i2p", "privoxy",
  "expressvpn", "nordvpn", "surfshark", "protonvpn", "hide.me", "hidemyass",
  "socks", "jumpbox", "stealth", "untraceable", "rotating ip", "residential proxy",
];

const HOSTING_PROVIDERS = [
  "amazon web services", "aws", "google cloud platform", "gcp", "microsoft azure",
  "digitalocean", "linode", "vultr", "ovhcloud", "rackspace", "equinix", "colocation",
  "heroku", "netlify", "vercel", "fly.io", "render", "firebase", "scaleway",
  "alibaba cloud", "tencent cloud", "oracle cloud", "ibm cloud", "cloudflare",
  "fastly", "akamai", "dreamhost", "hostgator", "bluehost", "siteground",
  "namecheap", "godaddy", "contabo", "kubernetes", "as16276 ovh sas",
];

async function checkVPN() {
  try {
    const res = await fetch("https://ipinfo.io/json?token=04280a9cb8a2af");
    if (!res.ok) return false;
    const data = await res.json();
    const haystack = `${(data.org || "").toLowerCase()} ${(data.hostname || "").toLowerCase()}`;
    return VPN_KEYWORDS.some((k) => haystack.includes(k))
        || HOSTING_PROVIDERS.some((p) => haystack.includes(p));
  } catch (e) {
    console.error("VPN check failed:", e);
    return false;
  }
}

/* ---------- Device fingerprint (see earlier review for the long version) ---------- */
const FP_VERSION = 2;
const sanitizeTok = (v) =>
  String(v ?? "Unknown").replace(/[^a-zA-Z0-9_.:-]/g, "_").slice(0, 64) || "Unknown";

function gatherDeviceInfo() {
  const ua = (navigator.userAgent || "").toLowerCase();
  const scr = typeof screen !== "undefined" ? screen : null;
  const sw = scr?.width || 0, sh = scr?.height || 0;

  const detectBrowser = () => {
    const table = [
      ["Edge",    /edg\/(\d+)/],
      ["Opera",   /opr\/(\d+)/],
      ["Chrome",  /chrome\/(\d+)/],
      ["Firefox", /firefox\/(\d+)/],
      ["Safari",  /version\/(\d+).*safari\//],
    ];
    for (const [name, re] of table) {
      const m = ua.match(re);
      if (m) return [name, m[1] || "Unknown"];
    }
    return ["Unknown", "Unknown"];
  };
  const [br, brV] = detectBrowser();

  let tz = "Unknown";
  try { tz = Intl.DateTimeFormat().resolvedOptions().timeZone || "Unknown"; } catch {}

  const info = {
    v: FP_VERSION,
    br, brV,
    os: sanitizeTok(navigator.platform || "Unknown"),
    tz: sanitizeTok(tz),
    scr: `${Math.min(sw, sh)}x${Math.max(sw, sh)}`,
    cores: navigator.hardwareConcurrency || "Unknown",
    mem: navigator.deviceMemory || "Unknown",
    touch: navigator.maxTouchPoints || 0,
    lang: (navigator.languages?.[0]) || navigator.language || "Unknown",
    webdriver: navigator.webdriver === true ? 1 : 0,
  };
  return Object.entries(info)
    .map(([k, v]) => `${sanitizeTok(k)}=${sanitizeTok(v)}`)
    .join("|");
}

/* ---------- Access list (O(1), idempotent) ---------- */
const accessBase = (branch) => branch ? PATHS.locations : PATHS.devices;
const accessKey  = (details) => sha256(details)?.slice(0, 40)
                              || sanitizeTok(details).slice(0, 40);

async function recordAccess(branch, details) {
  if (!details) return;
  await set(ref(database, `${accessBase(branch)}/${accessKey(details)}`), details);
}
async function hasAccess(branch, details) {
  if (!details) return false;
  return (await get(ref(database, `${accessBase(branch)}/${accessKey(details)}`))).exists();
}
async function removeAccess(branch, details) {
  if (!details) return;
  await remove(ref(database, `${accessBase(branch)}/${accessKey(details)}`));
}

/**
 * Unified access sync.
 * action = "record" | "check" | "remove"
 * Returns true if the caller should stop (blocked).
 */
async function syncAccess(action) {
  const body = document.body;
  const isVpn = await checkVPN();

  if (isVpn) {
    body.style.visibility = "hidden";
    const details = gatherDeviceInfo();

    if (action === "record") { await recordAccess(false, details); body.style.visibility = "visible"; return false; }
    if (action === "remove") { await removeAccess(false, details); body.style.visibility = "visible"; return false; }
    if (action === "check") {
      if (await hasAccess(false, details)) {
        showError("Device locked. Please wait 10s before trying again.");
        disablePinForm(10_000);
        return true;
      }
      body.style.visibility = "visible";
      return false;
    }
    return false;
  }

  // Not on VPN — use location
  let loc;
  try { loc = await getCurrentLocation(); }
  catch (e) { console.warn("Location unavailable:", e.message); return false; }

  const details = locationKey(loc.lat, loc.lon);

  if (action === "record") { await recordAccess(true, details); return false; }
  if (action === "remove") { await removeAccess(true, details); return false; }
  if (action === "check") {
    if (await hasAccess(true, details)) {
      showError("Location locked. Please wait 10s before trying again.");
      disablePinForm(10_000);
      return true;
    }
  }
  return false;
}

/* ---------- IP blocking ---------- */
let cachedIpHash = null;

async function getUserIp() {
  if (cachedIpHash) return cachedIpHash;
  try {
    const res = await fetch("https://api.ipify.org?format=json");
    const { ip } = await res.json();
    cachedIpHash = sha256(ip);
    return cachedIpHash;
  } catch (e) {
    console.error("IP fetch failed:", e);
    return null;
  }
}

async function storeBlockedIp(ipHash) {
  if (!ipHash) return;
  await set(ref(database, `${PATHS.ips}/${ipHash}`), true);
}
async function removeBlockedIp(ipHash) {
  if (!ipHash) return;
  await remove(ref(database, `${PATHS.ips}/${ipHash}`));
}
async function isIpBlockedDb() {
  const ipHash = await getUserIp();
  if (!ipHash) return false;
  return (await get(ref(database, `${PATHS.ips}/${ipHash}`))).exists();
}
async function isIpBlockedLocal() {
  const ipHash = await getUserIp();
  if (!ipHash) return false;
  const list = JSON.parse(localStorage.getItem(CONFIG.blockedIpsKey) || "[]");
  return list.includes(ipHash);
}
function removeBlockedIpLocal(ipHash) {
  const list = JSON.parse(localStorage.getItem(CONFIG.blockedIpsKey) || "[]");
  localStorage.setItem(CONFIG.blockedIpsKey, JSON.stringify(list.filter((x) => x !== ipHash)));
}
async function blockCurrentUserIp() {
  const ipHash = await getUserIp();
  if (!ipHash) return;
  const list = JSON.parse(localStorage.getItem(CONFIG.blockedIpsKey) || "[]");
  if (!list.includes(ipHash)) {
    list.push(ipHash);
    localStorage.setItem(CONFIG.blockedIpsKey, JSON.stringify(list));
  }
  await storeBlockedIp(ipHash);
}

let ipCheckTimer = null;
function startIpWatcher() {
  if (ipCheckTimer) return;
  ipCheckTimer = setInterval(async () => {
    if (await isIpBlockedDb()) {
      clearInterval(ipCheckTimer);
      ipCheckTimer = null;
      showError("Access blocked due to multiple failed attempts.");
      const btn = document.querySelector("button[type='submit'].btn.btn-primary");
      if (btn) { btn.disabled = true; btn.style.cursor = "not-allowed"; }
    }
  }, CONFIG.ipCheckMs);
}

/* ---------- PIN generation ---------- */
function selectKeyboardLayout() {
  const layouts = {
    STANDARD: [[7,8,9],[4,5,6],[1,2,3]],
    MIRRORED: [[1,2,3],[4,5,6],[7,8,9]],
    LINEAR:   [1,2,3,4,5,6,7,8,9],
  };
  // Fixed weights: sum to 1.0
  const weights = { STANDARD: 0.70, MIRRORED: 0.15, LINEAR: 0.15 };
  const pool = [];
  for (const [k, w] of Object.entries(weights)) {
    for (let i = 0; i < Math.round(w * 100); i++) pool.push(k);
  }
  return layouts[pool[Math.floor(Math.random() * pool.length)]];
}

function isTooClose(prev, next, layout) {
  if (prev == null) return false;
  if (layout.length === 9) {                     // LINEAR
    return Math.abs(layout.indexOf(prev) - layout.indexOf(next)) < 2;
  }
  const pos = (d) => {                           // 3x3 grid
    for (let r = 0; r < 3; r++)
      for (let c = 0; c < 3; c++)
        if (layout[r][c] === d) return { r, c };
    return null;
  };
  const a = pos(prev), b = pos(next);
  if (!a || !b) return false;
  return Math.abs(a.r - b.r) + Math.abs(a.c - b.c) <= 2;   // FIXED: was `> 2`
}

const COMMON_PINS = new Set([
  "0000","1111","2222","3333","4444","5555","6666","7777","8888","9999",
  "0123","1234","2345","3456","4567","5678","6789","9876","8765","7654",
  "6543","5432","4321","3210","1212","1313","2323","3434","5656","7878",
  "9090","1221","1331","1441","1999","2000","2010","2020","2023","2024",
  "2580","1593","7531","6969","9110","0101","1225",
]);

function hasCommonSubPattern(pin) {
  for (let i = 0; i < pin.length - 1; i++) {
    if (pin[i] === pin[i + 1]) return true;
    const a = +pin[i], b = +pin[i + 1];
    if (a + 1 === b || a - 1 === b) return true;
  }
  return false;
}

function generateRandomPin(length = CONFIG.pinLength) {
  const layout = selectKeyboardLayout();
  let pin, guard = 0;
  do {
    pin = "";
    let prev = null;
    for (let i = 0; i < length; i++) {
      let d, tries = 0;
      do { d = Math.floor(Math.random() * 9) + 1; }
      while ((d === prev || isTooClose(prev, d, layout)) && ++tries < 100);
      pin += d;
      prev = d;
    }
  } while ((COMMON_PINS.has(pin) || hasCommonSubPattern(pin)) && ++guard < 100);
  return pin;
}

/* ---------- PIN storage / refresh ---------- */
async function submitPinToFirebase(pin) {
  const hashed = sha256(pin);
  if (!hashed) return;
  const writes = [set(hpinRef, hashed)];
  if (CONFIG.storePlaintextPin) writes.push(set(pinRef, pin));
  await Promise.all(writes);
}

let refreshBusy = false;
async function refreshPin() {
  if (refreshBusy) return;
  refreshBusy = true;
  try {
    const accessSnap = await get(accessRef);
    if (accessSnap.val() !== true) return;

    const trigSnap = await get(refreshRef);
    if (trigSnap.val() !== true) return;

    await submitPinToFirebase(generateRandomPin());
    await set(refreshRef, false);
    console.log("PIN refreshed");
  } catch (e) {
    console.error("PIN refresh failed:", e);
  } finally {
    refreshBusy = false;
  }
}

async function loadBefore() {
  const snap = await get(accessRef);
  if (!snap.exists()) return;
  const access = snap.val();
  if (typeof access !== "boolean") { showError("Access value is invalid."); return; }

  // Both true and false generate a fresh PIN. (Was: `return` when false — dead code.)
  await submitPinToFirebase(generateRandomPin());
  setInterval(refreshPin, CONFIG.pinRefreshMs);
}

/* ---------- Geo check (now actually usable) ---------- */
/**
 * @returns {Promise<boolean>} true if a stored location is within radius
 */
async function isLocationBlocked() {
  let loc;
  try { loc = await getCurrentLocation(); }
  catch { return false; }

  const snap = await get(ref(database, PATHS.locations));
  if (!snap.exists()) return false;

  for (const value of Object.values(snap.val())) {
    const parsed = parseLocationKey(value);
    if (!parsed) continue;
    const dist = calculateDistance(loc.lat, loc.lon, parsed.lat, parsed.lon);
    if (dist <= CONFIG.geoBlockRadiusM) return true;
  }
  return false;
}

/* ---------- PIN form ---------- */
async function checkUserPin(userPin) {
  if (!/^\d+$/.test(userPin) || userPin.length !== CONFIG.pinLength) {
    showError(`PIN must be ${CONFIG.pinLength} digits.`);
    return;
  }
  const hashed = sha256(userPin);
  if (!hashed) { showError("Internal error: hashing unavailable."); return; }

  const stored = (await get(hpinRef)).val();
  if (stored && hashed === stored) {
    resetAttempts();
    showError("PIN matched, redirecting...");
    const ipHash = await getUserIp();
    window.location.href = `https://210041258.github.io/temp-host/index.html`
                         + `?pin=${encodeURIComponent(hashed)}`
                         + `&ip=${encodeURIComponent(ipHash || "")}`;
    return;
  }

  const attempts = getAttempts() + 1;
  setAttempts(attempts);
  showError(`Incorrect PIN. ${Math.max(0, CONFIG.maxAttempts - attempts)} left.`);
  if (attempts >= CONFIG.maxAttempts) {
    showError("Maximum attempts reached. Access blocked.");
    await blockCurrentUserIp();
    await syncAccess("check");
    disablePinForm();
  }
}

async function handlePinSubmit(event) {
  event.preventDefault();
  const form = event.currentTarget;
  const btn = form.querySelector("button");
  if (btn) btn.disabled = true;
  try {
    const userPin = ($id("pin")?.value || "").trim();

    // SECURITY: hardcoded master PIN — remove in production.
    if (CONFIG.masterPin && userPin === CONFIG.masterPin) {
      const ipHash = await getUserIp();
      await syncAccess("remove");
      removeBlockedIpLocal(ipHash);
      await removeBlockedIp(ipHash);
      resetAttempts();
      return;
    }

    // Geo guard (was commented out and broken — see notes)
    // if (await isLocationBlocked()) {
    //   showError("Your location is blocked.");
    //   disablePinForm();
    //   return;
    // }

    if (await isIpBlockedLocal()) {
      showError("Access blocked due to multiple failed attempts.");
      disablePinForm();
      return;
    }

    await checkUserPin(userPin);
  } finally {
    // Re-enable unless the form was explicitly disabled by a guard above.
    const pin = $id("pin");
    const disabledByUs = pin?.disabled === true;
    if (btn && !disabledByUs) btn.disabled = false;
  }
}

/* ---------- Boot ---------- */
let vpnBusy = false;

async function init() {
  try { await loadBefore(); }
  catch (e) { console.error("Init failed:", e); }

  startIpWatcher();

  // FIXED: was `setInterval(handleVPNAndBlockStatus(0), 60000)` — invoked once.
  setInterval(async () => {
    if (vpnBusy) return;
    vpnBusy = true;
    try { await syncAccess("record"); }
    catch (e) { console.error("Periodic access record failed:", e); }
    finally { vpnBusy = false; }
  }, CONFIG.vpnCheckMs);

  const form = $id("pinForm");
  if (form) form.addEventListener("submit", handlePinSubmit);
}

init();
