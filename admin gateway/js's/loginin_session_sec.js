import { initializeApp } from "https://www.gstatic.com/firebasejs/9.19.1/firebase-app.js";
import { getAuth, signInWithEmailAndPassword } from "https://www.gstatic.com/firebasejs/9.19.1/firebase-auth.js";
import { getDatabase, ref, get, set, runTransaction } from "https://www.gstatic.com/firebasejs/9.19.1/firebase-database.js";

/* ================================================================== *
 *  1. SECURITY LIMITS — logistics-driven, single source of truth
 * ================================================================== */
const MS_PER_SECOND = 1000;
const MS_PER_MINUTE = 60 * MS_PER_SECOND;

const SECURITY_LOGISTICS_DEFAULTS = Object.freeze({
    maxLoginFailures:                  5,     // count
    loginWindowMinutes:                15,    // minutes
    loginCooldownMinutes:              15,    // minutes
    blockedIpCheckIntervalSeconds:     15,    // seconds
    blockedIpCheckMaxDurationMinutes:  5,     // minutes
    errorMessageDurationSeconds:       4.5,   // seconds
    redirectDelaySeconds:              10     // seconds
});

/**
 * Builds a frozen SECURITY_LIMITS object from logistics config.
 * All *Ms fields are derived so callers keep the original API.
 *
 * @param {Partial<typeof SECURITY_LOGISTICS_DEFAULTS>} [overrides]
 */
function createSecurityLimits(overrides = {}) {
    const cfg = { ...SECURITY_LOGISTICS_DEFAULTS, ...overrides };

    const toMs  = (v, unit) => Math.round(v * unit);
    const toInt = (v)       => Math.floor(v);

    const limits = Object.freeze({
        maxLoginFailures:            Math.max(1, toInt(cfg.maxLoginFailures)),
        loginWindowMs:               toMs(cfg.loginWindowMinutes,               MS_PER_MINUTE),
        loginCooldownMs:             toMs(cfg.loginCooldownMinutes,             MS_PER_MINUTE),
        blockedIpCheckIntervalMs:    toMs(cfg.blockedIpCheckIntervalSeconds,    MS_PER_SECOND),
        blockedIpCheckMaxDurationMs: toMs(cfg.blockedIpCheckMaxDurationMinutes, MS_PER_MINUTE),
        errorMessageDurationMs:      toMs(cfg.errorMessageDurationSeconds,      MS_PER_SECOND),
        redirectDelayMs:             toMs(cfg.redirectDelaySeconds,             MS_PER_SECOND)
    });

    if (limits.blockedIpCheckIntervalMs < MS_PER_SECOND) {
        throw new RangeError("blockedIpCheckIntervalMs must be >= 1 second.");
    }
    if (limits.blockedIpCheckMaxDurationMs < limits.blockedIpCheckIntervalMs) {
        throw new RangeError("blockedIpCheckMaxDurationMs must be >= blockedIpCheckIntervalMs.");
    }
    if (limits.errorMessageDurationMs < 0 || limits.redirectDelayMs < 0) {
        throw new RangeError("Durations must be non-negative.");
    }
    return limits;
}

const SECURITY_LIMITS = createSecurityLimits();

/**
 * Human-readable snapshot for logging / QA / admin diagnostics.
 * @param {typeof SECURITY_LIMITS} [limits]
 */
function describeSecurityLimits(limits = SECURITY_LIMITS) {
    return {
        maxLoginFailures:          limits.maxLoginFailures,
        loginWindow:               `${limits.loginWindowMs / MS_PER_MINUTE} min`,
        loginCooldown:             `${limits.loginCooldownMs / MS_PER_MINUTE} min`,
        blockedIpCheckInterval:    `${limits.blockedIpCheckIntervalMs / MS_PER_SECOND} s`,
        blockedIpCheckMaxDuration: `${limits.blockedIpCheckMaxDurationMs / MS_PER_MINUTE} min`,
        errorMessageDuration:      `${limits.errorMessageDurationMs / MS_PER_SECOND} s`,
        redirectDelay:             `${limits.redirectDelayMs / MS_PER_SECOND} s`
    };
}

/* ================================================================== *
 *  2. ROUTES & MESSAGES — single source of truth for URLs and copy
 * ================================================================== */
const ROUTES = Object.freeze({
    pinEntry:  "https://210041258.github.io/temp-host/html's/preindex.html",
    dashboard: "https://210041258.github.io/temp-host/html's/dashboard.html"
});

const MESSAGES = Object.freeze({
    missingFormElements:   "Login page is missing required form elements.",
    invalidCredentials:    "Enter a valid email address and password.",
    wrongCredentials:      "Unable to sign in with those credentials.",
    tooManyRequests:       "Sign-in is temporarily limited. Please try again later.",
    accessInUse:           "Access is currently in use. Please try again later.",
    invalidAccessSession:  "Invalid access session. Redirecting to the PIN entry page...",
    accessBlocked:         "Access blocked due to multiple failed attempts.",
    cannotVerifyAccess:    "Unable to verify this access session. Please try again later.",
    cannotVerifyStatus:    "Unable to verify access status. Please try again later.",
    cannotCompleteChecks:  "Unable to complete sign-in checks. Please try again later."
});

/* ================================================================== *
 *  3. DOM ELEMENTS — read first so error paths can still paint
 * ================================================================== */
const loginForm     = document.getElementById("loginForm");
const emailInput    = document.getElementById("email");
const passwordInput = document.getElementById("password");
const errorMessage  = document.getElementById("error-message");

if (!loginForm || !emailInput || !passwordInput || !errorMessage) {
    throw new Error(MESSAGES.missingFormElements);
}

// Accessibility hardening (works even if the HTML forgot these).
errorMessage.setAttribute("role", "alert");
errorMessage.setAttribute("aria-live", "polite");

/* ================================================================== *
 *  4. FIREBASE BOOTSTRAP
 * ================================================================== */
const LOGIN_ATTEMPTS_KEY = "adminGatewayLoginAttempts";
const loginAttemptsInMemory = new Map();

const firebaseConfig = {
    apiKey: "AIzaSyCzT77IureChCmwMkYq45oMVNTJgXYUw",
    authDomain: "iutianbookshop.firebaseapp.com",
    databaseURL: "https://iutianbookshop-default-rtdb.asia-southeast1.firebasedatabase.app",
    projectId: "iutianbookshop",
    storageBucket: "iutianbookshop.appspot.com",
    messagingSenderId: "300755004711",
    appId: "1:300755004711:web:fb9a9033b13b016cc78d02",
    measurementId: "G-64VGT3VT75"
};

let app, auth, database;
try {
    app = initializeApp(firebaseConfig);
    auth = getAuth(app);
    database = getDatabase(app);
} catch (error) {
    console.error("Firebase initialization failed:", error);
    errorMessage.textContent = MESSAGES.cannotCompleteChecks;
    errorMessage.style.display = "block";
    const submitButton = loginForm.querySelector('button[type="submit"]');
    if (submitButton) submitButton.disabled = true;
    throw error;
}

const hashedPinsRef = ref(database, "hpin");

/* ================================================================== *
 *  5. RUNTIME STATE & TIMER LIFECYCLE
 * ================================================================== */
let errorMessageTimer;
let blockedIpRedirectTimer;
let blockedIpInterval;
let isSubmitting = false;
let loginRedirecting = false;

function disposeTimers() {
    clearTimeout(errorMessageTimer);
    clearTimeout(blockedIpRedirectTimer);
    clearInterval(blockedIpInterval);
    errorMessageTimer    = undefined;
    blockedIpRedirectTimer = undefined;
    blockedIpInterval    = undefined;
}

window.addEventListener("pagehide", disposeTimers, { once: true });

/* ================================================================== *
 *  6. ERROR BANNER
 * ================================================================== */
function showError(message, duration = SECURITY_LIMITS.errorMessageDurationMs) {
    errorMessage.textContent = message;
    errorMessage.style.display = "block";
    clearTimeout(errorMessageTimer);
    errorMessageTimer = setTimeout(() => {
        errorMessage.style.display = "none";
    }, duration);
}

function clearError() {
    clearTimeout(errorMessageTimer);
    errorMessage.textContent = "";
    errorMessage.style.display = "none";
}

function setLoginDisabled(disabled) {
    const submitButton = loginForm.querySelector('button[type="submit"]');
    if (submitButton) submitButton.disabled = disabled;
}

/* ================================================================== *
 *  7. CLIENT-SIDE LOGIN ATTEMPT TRACKING
 * ================================================================== */
function getLoginAttemptKey(email) {
    return `${LOGIN_ATTEMPTS_KEY}:${email.toLowerCase()}`;
}

function isValidAttemptState(state) {
    return state && typeof state === "object" && !Array.isArray(state) &&
        Number.isFinite(state.windowStartedAt) && state.windowStartedAt >= 0 &&
        Number.isInteger(state.failures) && state.failures >= 0 &&
        Number.isFinite(state.lockedUntil) && state.lockedUntil >= 0;
}

function readLoginAttemptState(email) {
    const key = getLoginAttemptKey(email);
    try {
        const stored = sessionStorage.getItem(key);
        if (stored) {
            const state = JSON.parse(stored);
            if (isValidAttemptState(state)) {
                loginAttemptsInMemory.set(key, state);
                return state;
            }
            console.warn("Discarding malformed client-side login limit state.");
            sessionStorage.removeItem(key);
        }
    } catch (error) {
        console.error("Could not read client-side login limit state:", error);
    }
    return loginAttemptsInMemory.get(key) || { windowStartedAt: 0, failures: 0, lockedUntil: 0 };
}

function writeLoginAttemptState(email, state) {
    const key = getLoginAttemptKey(email);
    loginAttemptsInMemory.set(key, state);
    try {
        sessionStorage.setItem(key, JSON.stringify(state));
    } catch (error) {
        console.error("Could not persist client-side login limit state:", error);
    }
}

function getLoginLock(email, now = Date.now()) {
    const state = readLoginAttemptState(email);
    if (state.lockedUntil > now) return state.lockedUntil;

    const expiredWindow = state.windowStartedAt && (
        now < state.windowStartedAt ||
        now - state.windowStartedAt >= SECURITY_LIMITS.loginWindowMs
    );

    if (state.lockedUntil || expiredWindow) {
        writeLoginAttemptState(email, { windowStartedAt: 0, failures: 0, lockedUntil: 0 });
    }
    return 0;
}

function recordFailedLogin(email, now = Date.now()) {
    const current = readLoginAttemptState(email);
    const expiredLock = current.lockedUntil > 0 && current.lockedUntil <= now;
    const expiredWindow = !current.windowStartedAt ||
        now < current.windowStartedAt ||
        now - current.windowStartedAt >= SECURITY_LIMITS.loginWindowMs;

    const state = (expiredLock || expiredWindow)
        ? { windowStartedAt: now, failures: 0, lockedUntil: 0 }
        : current;

    state.failures += 1;
    if (state.failures >= SECURITY_LIMITS.maxLoginFailures) {
        state.lockedUntil = now + SECURITY_LIMITS.loginCooldownMs;
    }
    writeLoginAttemptState(email, state);
    return state;
}

function clearLoginAttemptState(email) {
    const key = getLoginAttemptKey(email);
    loginAttemptsInMemory.delete(key);
    try {
        sessionStorage.removeItem(key);
    } catch (error) {
        console.error("Could not clear client-side login limit state:", error);
    }
}

function formatRemainingTime(until) {
    const ms = Math.max(0, until - Date.now());
    if (ms < MS_PER_MINUTE) {
        const seconds = Math.max(1, Math.ceil(ms / MS_PER_SECOND));
        return `Too many attempts. Try again in ${seconds} second${seconds === 1 ? "" : "s"}.`;
    }
    const minutes = Math.ceil(ms / MS_PER_MINUTE);
    return `Too many attempts. Try again in ${minutes} minute${minutes === 1 ? "" : "s"}.`;
}

/* ================================================================== *
 *  8. ACCESS-SESSION VALIDATION
 * ================================================================== */
function getQueryParam(name) {
    return new URLSearchParams(window.location.search).get(name) || "";
}

const getHashedPinFromUrl = () => getQueryParam("pin");
const getUserIp          = () => getQueryParam("ip");

/**
 * Constant-time string equality — defense-in-depth for hashed values.
 * @param {unknown} a
 * @param {unknown} b
 */
function constantTimeEquals(a, b) {
    if (typeof a !== "string" || typeof b !== "string") return false;
    const maxLen = Math.max(a.length, b.length);
    let diff = a.length ^ b.length;
    for (let i = 0; i < maxLen; i++) {
        const ca = i < a.length ? a.charCodeAt(i) : 0;
        const cb = i < b.length ? b.charCodeAt(i) : 0;
        diff |= ca ^ cb;
    }
    return diff === 0;
}

async function getStoredHashedPin() {
    const snapshot = await get(hashedPinsRef);
    return snapshot.exists() ? snapshot.val() : null;
}

async function validatePinAndRedirect() {
    try {
        const urlHashedPin    = getHashedPinFromUrl();
        const storedHashedPin = await getStoredHashedPin();

        if (urlHashedPin && typeof storedHashedPin === "string" &&
            constantTimeEquals(urlHashedPin, storedHashedPin)) {
            startCheckingBlockedIp();
            return;
        }

        showError(MESSAGES.invalidAccessSession, SECURITY_LIMITS.redirectDelayMs);
        setTimeout(() => { window.location.href = ROUTES.pinEntry; }, SECURITY_LIMITS.redirectDelayMs);
    } catch (error) {
        console.error("Could not verify the access session:", error);
        showError(MESSAGES.cannotVerifyAccess);
        setLoginDisabled(true);
    }
}

/* ================================================================== *
 *  9. BLOCKED-IP POLLING
 * ================================================================== */
function sanitizeIpForFirebase(ip) {
    if (!/^[0-9a-fA-F:.]{1,45}$/.test(ip)) {
        throw new Error("The access-session IP parameter has an invalid format.");
    }
    return ip.replace(/[./]/g, "_");
}

async function isIpBlocked() {
    const userIp = getUserIp();
    if (!userIp) return false;
    const blockedIpRef = ref(database, `blocked/details/admin/gateway/ips/${sanitizeIpForFirebase(userIp)}`);
    const snapshot = await get(blockedIpRef);
    return snapshot.exists();
}

function stopCheckingBlockedIp() {
    clearInterval(blockedIpInterval);
    blockedIpInterval = undefined;
}

function startCheckingBlockedIp() {
    if (blockedIpInterval || !getUserIp()) return;
    const startedAt = Date.now();

    const checkBlockedIp = async () => {
        if (Date.now() - startedAt >= SECURITY_LIMITS.blockedIpCheckMaxDurationMs) {
            stopCheckingBlockedIp();
            return;
        }
        try {
            if (!(await isIpBlocked())) return;
            stopCheckingBlockedIp();
            setLoginDisabled(true);
            showError(MESSAGES.accessBlocked);
            blockedIpRedirectTimer = setTimeout(() => {
                showError(MESSAGES.invalidAccessSession, SECURITY_LIMITS.redirectDelayMs);
                window.location.href = ROUTES.pinEntry;
            }, SECURITY_LIMITS.redirectDelayMs);
        } catch (error) {
            console.error("Could not check the blocked-IP status:", error);
            stopCheckingBlockedIp();
            setLoginDisabled(true);
            showError(MESSAGES.cannotVerifyStatus);
        }
    };

    blockedIpInterval = setInterval(checkBlockedIp, SECURITY_LIMITS.blockedIpCheckIntervalMs);
    void checkBlockedIp();
}

/* ================================================================== *
 *  10. ATOMIC ACCESS CONSUMPTION
 * ================================================================== *
 *  `access` node semantics:
 *    null   → untracked (no gatekeeping)
 *    true   → available
 *    false  → in use
 *
 *  Transaction reserves atomically: true → false.
 *  If auth fails afterwards, we refund false → true.
 */
async function tryConsumeAccess() {
    const accessRef = ref(database, "access");

    const result = await runTransaction(accessRef, (current) => {
        if (current === null) return null;   // untracked — no-op
        if (current === true) return false;  // reserve for us
        return;                              // abort — in use
    });

    if (!result.committed) return { status: "in_use" };
    if (result.snapshot.val() === false) return { status: "consumed", accessRef };
    return { status: "untracked" };
}

async function refundAccess(accessRef) {
    try {
        await set(accessRef, true);
    } catch (error) {
        console.error("Could not refund access:", error);
    }
}

/* ================================================================== *
 *  11. LOGIN ERROR HANDLING
 * ================================================================== */
function handleLoginError(error, email) {
    console.error("Login failed:", error);
    const state = recordFailedLogin(email);

    if (state.lockedUntil > Date.now()) {
        showError(formatRemainingTime(state.lockedUntil));
        return;
    }
    if (error?.code === "auth/too-many-requests") {
        showError(MESSAGES.tooManyRequests);
        return;
    }
    showError(MESSAGES.wrongCredentials);
}

/* ================================================================== *
 *  12. SUBMIT HANDLER
 * ================================================================== */
loginForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (isSubmitting) return;

    clearError();

    const email = emailInput.value.trim();
    const password = passwordInput.value;

    if (!email || !password || email.length > 254 || password.length > 1024 ||
        emailInput.validity.typeMismatch) {
        showError(MESSAGES.invalidCredentials);
        return;
    }

    const lockUntil = getLoginLock(email);
    if (lockUntil) {
        showError(formatRemainingTime(lockUntil));
        return;
    }

    isSubmitting = true;
    setLoginDisabled(true);

    try {
        // --- Step 1: reserve access (atomic) -------------------------
        let accessReservation = null;
        try {
            const res = await tryConsumeAccess();
            if (res.status === "in_use") {
                showError(MESSAGES.accessInUse);
                return;
            }
            if (res.status === "consumed") accessReservation = res.accessRef;
        } catch (error) {
            console.error("Could not complete access check:", error);
            showError(MESSAGES.cannotCompleteChecks);
            return;
        }

        // --- Step 2: authenticate ------------------------------------
        try {
            await signInWithEmailAndPassword(auth, email, password);
        } catch (error) {
            if (accessReservation) await refundAccess(accessReservation);

            if (error?.code?.startsWith("auth/")) {
                handleLoginError(error, email);
            } else {
                console.error("Could not complete login checks:", error);
                showError(MESSAGES.cannotCompleteChecks);
            }
            return;
        }

        // --- Step 3: success -----------------------------------------
        clearLoginAttemptState(email);
        loginRedirecting = true;
        stopCheckingBlockedIp();

        const card = document.querySelector(".card");
        if (card) card.style.animation = "fadeOut 0.9s ease forwards";

        setTimeout(() => { window.location.href = ROUTES.dashboard; }, 300);
    } finally {
        isSubmitting = false;
        if (!loginRedirecting && !blockedIpRedirectTimer) {
            setLoginDisabled(false);
        }
    }
});

/* ================================================================== *
 *  13. BOOT
 * ================================================================== */
document.addEventListener("DOMContentLoaded", () => {
    void validatePinAndRedirect();
});
