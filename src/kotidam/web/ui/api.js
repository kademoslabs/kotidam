// Talking to the local server. The session token lives only in this browser tab.
const KEY = "kotidam.session";
// The server ends a session that has not been used for this long. The page follows suit,
// so that project data does not stay on a screen nobody is using.
let idleMinutes = 30;
let lastUsed = Date.now();

export function hasSession() {
  return Boolean(sessionStorage.getItem(KEY));
}

export function forgetSession() {
  sessionStorage.removeItem(KEY);
}

export class ApiError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

async function send(method, path, body, raw) {
  const headers = {};
  const token = sessionStorage.getItem(KEY);
  if (token) headers.Authorization = `Bearer ${token}`;
  const options = { method, headers, cache: "no-store", credentials: "omit", redirect: "error" };
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    options.body = typeof body === "string" ? body : JSON.stringify(body);
  }
  const response = await fetch(path, options);
  if (response.ok) lastUsed = Date.now();
  if (response.status === 401 && path !== "/api/session") {
    forgetSession();
    window.dispatchEvent(new Event("kotidam:signed-out"));
  }
  if (!response.ok) {
    let message = `Request failed (${response.status})`;
    try {
      const data = await response.json();
      message = data.error || data.detail || message;
    } catch { /* keep the generic message */ }
    throw new ApiError(response.status, String(message));
  }
  if (response.status === 204) return null;
  return raw ? response.text() : response.json();
}

export const api = {
  get: (path) => send("GET", path),
  text: (path) => send("GET", path, undefined, true),
  post: (path, body) => send("POST", path, body === undefined ? {} : body),
  put: (path, body) => send("PUT", path, body),
  patch: (path, body) => send("PATCH", path, body),
  del: (path) => send("DELETE", path),
};

// Exchange the one-time code from the link for a session, then erase it from the address bar.
export async function signInFromLink() {
  const match = /^#code=([A-Za-z0-9_-]{20,100})$/.exec(location.hash);
  if (!match) return;
  history.replaceState(null, "", location.pathname);
  const data = await send("POST", "/api/session", { code: match[1] });
  sessionStorage.setItem(KEY, data.token);
  if (Number.isInteger(data.idle_minutes) && data.idle_minutes > 0) idleMinutes = data.idle_minutes;
}

// Called now and then by the page: clear everything once the session must have timed out.
export function signOutIfIdle(now = Date.now()) {
  if (!hasSession() || now - lastUsed < idleMinutes * 60000) return false;
  forgetSession();
  window.dispatchEvent(new Event("kotidam:signed-out"));
  return true;
}

export async function signOut() {
  try { await send("DELETE", "/api/session"); } catch { /* already signed out */ }
  forgetSession();
}
