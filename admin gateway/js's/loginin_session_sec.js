import { initializeApp } from "https://www.gstatic.com/firebasejs/9.19.1/firebase-app.js";
import { getAuth, signInWithEmailAndPassword } from "https://www.gstatic.com/firebasejs/9.19.1/firebase-auth.js";
import { getDatabase, ref, get, set } from "https://www.gstatic.com/firebasejs/9.19.1/firebase-database.js";

const SECURITY_LIMITS = Object.freeze({
    maxLoginFailures: 5,
    loginWindowMs: 15 * 60 * 1000,
    loginCooldownMs: 15 * 60 * 1000,
    blockedIpCheckIntervalMs: 15 * 1000,
    blockedIpCheckMaxDurationMs: 5 * 60 * 1000,
    errorMessageDurationMs: 4500,
    redirectDelayMs: 10 * 1000
});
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

const app = initializeApp(firebaseConfig);
const auth = getAuth(app);
const database = getDatabase(app);
const loginForm = document.getElementById("loginForm");
const emailInput = document.getElementById("email");
const passwordInput = document.getElementById("password");
const errorMessage = document.getElementById("error-message");
const hashedPinsRef = ref(database, "hpin");
let errorMessageTimer;
let isSubmitting = false;
let loginRedirecting = false;
let blockedIpInterval;
let blockedIpRedirectTimer;

if (!loginForm || !emailInput || !passwordInput || !errorMessage) {
    throw new Error("Login page is missing required form elements.");
}

function showError(message, duration = SECURITY_LIMITS.errorMessageDurationMs) {
    errorMessage.textContent = message;
    errorMessage.style.display = "block";
    clearTimeout(errorMessageTimer);
    errorMessageTimer = setTimeout(() => {
        errorMessage.style.display = "none";
    }, duration);
}

function getLoginAttemptKey(email) {
    return `${LOGIN_ATTEMPTS_KEY}:${email.toLowerCase()}`;
}

function readLoginAttemptState(email) {
    const key = getLoginAttemptKey(email);
    try {
        const storedState = sessionStorage.getItem(key);
        if (storedState) {
            const state = JSON.parse(storedState);
            if (state && typeof state === "object" && !Array.isArray(state) &&
                Number.isFinite(state.windowStartedAt) && state.windowStartedAt >= 0 &&
                Number.isInteger(state.failures) && state.failures >= 0 &&
                Number.isFinite(state.lockedUntil) && state.lockedUntil >= 0) {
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
    if (state.lockedUntil || (state.windowStartedAt &&
        (now < state.windowStartedAt || now - state.windowStartedAt >= SECURITY_LIMITS.loginWindowMs))) {
        writeLoginAttemptState(email, { windowStartedAt: 0, failures: 0, lockedUntil: 0 });
    }
    return 0;
}

function recordFailedLogin(email, now = Date.now()) {
    const current = readLoginAttemptState(email);
    const expiredLock = current.lockedUntil > 0 && current.lockedUntil <= now;
    const expiredWindow = !current.windowStartedAt || now < current.windowStartedAt ||
        now - current.windowStartedAt >= SECURITY_LIMITS.loginWindowMs;
    const state = expiredLock || expiredWindow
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
    const minutes = Math.max(1, Math.ceil((until - Date.now()) / 60000));
    return `Too many attempts. Try again in ${minutes} minute${minutes === 1 ? "" : "s"}.`;
}

function getHashedPinFromUrl() {
    return new URLSearchParams(window.location.search).get("pin") || "";
}

async function getStoredHashedPin() {
    const snapshot = await get(hashedPinsRef);
    return snapshot.exists() ? snapshot.val() : null;
}

async function validatePinAndRedirect() {
    try {
        const [urlHashedPin, storedHashedPin] = [getHashedPinFromUrl(), await getStoredHashedPin()];
        if (urlHashedPin && typeof storedHashedPin === "string" && urlHashedPin === storedHashedPin) {
            startCheckingBlockedIp();
            return;
        }
        showError("Invalid access session. Redirecting to the PIN entry page...", SECURITY_LIMITS.redirectDelayMs);
        setTimeout(() => {
            window.location.href = "https://210041258.github.io/temp-host/html's/preindex.html";
        }, SECURITY_LIMITS.redirectDelayMs);
    } catch (error) {
        console.error("Could not verify the access session:", error);
        showError("Unable to verify this access session. Please try again later.");
        setLoginDisabled(true);
    }
}

function getUserIp() {
    return new URLSearchParams(window.location.search).get("ip") || "";
}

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

function setLoginDisabled(disabled) {
    const submitButton = loginForm.querySelector('button[type="submit"]');
    if (submitButton) submitButton.disabled = disabled;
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
            showError("Access blocked due to multiple failed attempts.");
            blockedIpRedirectTimer = setTimeout(() => {
                showError("Invalid access session. Redirecting to the PIN entry page...", SECURITY_LIMITS.redirectDelayMs);
                window.location.href = "https://210041258.github.io/temp-host/html's/preindex.html";
            }, SECURITY_LIMITS.redirectDelayMs);
        } catch (error) {
            console.error("Could not check the blocked-IP status:", error);
            stopCheckingBlockedIp();
            setLoginDisabled(true);
            showError("Unable to verify access status. Please try again later.");
        }
    };

    blockedIpInterval = setInterval(checkBlockedIp, SECURITY_LIMITS.blockedIpCheckIntervalMs);
    void checkBlockedIp();
}

function handleLoginError(error, email) {
    console.error("Login failed:", error);
    const state = recordFailedLogin(email);
    if (state.lockedUntil > Date.now()) {
        showError(formatRemainingTime(state.lockedUntil));
        return;
    }
    if (error?.code === "auth/too-many-requests") {
        showError("Sign-in is temporarily limited. Please try again later.");
        return;
    }
    showError("Unable to sign in with those credentials.");
}

loginForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (isSubmitting) return;

    const email = emailInput.value.trim();
    const password = passwordInput.value;
    if (!email || !password || email.length > 254 || password.length > 1024 || emailInput.validity.typeMismatch) {
        showError("Enter a valid email address and password.");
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
        const accessRef = ref(database, "access");
        const accessSnapshot = await get(accessRef);
        const shouldConsumeAccess = accessSnapshot.exists() && accessSnapshot.val() === true;
        if (accessSnapshot.exists() && !shouldConsumeAccess) {
            showError("Access is currently in use. Please try again later.");
            return;
        }

        await signInWithEmailAndPassword(auth, email, password);
        if (shouldConsumeAccess) await set(accessRef, false);
        clearLoginAttemptState(email);
        loginRedirecting = true;
        const card = document.querySelector(".card");
        if (card) card.style.animation = "fadeOut 0.9s ease forwards";
        setTimeout(() => {
            window.location.href = "https://210041258.github.io/temp-host/html's/dashboard.html";
        }, 300);
    } catch (error) {
        if (error?.code?.startsWith("auth/")) {
            handleLoginError(error, email);
        } else {
            console.error("Could not complete login checks:", error);
            showError("Unable to complete sign-in checks. Please try again later.");
        }
    } finally {
        isSubmitting = false;
        if (!loginRedirecting && !blockedIpRedirectTimer) setLoginDisabled(false);
    }
});

document.addEventListener("DOMContentLoaded", () => {
    void validatePinAndRedirect();
});
