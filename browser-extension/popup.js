// Sends the active tab's URL, user agent, cookies and web storage to the Fire TV
// receiver (POST /web/open, port 7000). The TV restores the session in its WebView
// and plays with its own Widevine CDM, so no login is needed there.

const $ = (id) => document.getElementById(id);
const status = (msg, cls = "") => { $("status").textContent = msg; $("status").className = cls; };

chrome.storage.local.get(["tv", "code"], ({ tv, code }) => {
  if (tv) $("tv").value = tv;
  if (code) $("code").value = code;
});

/** "www.example.co.uk" → "example.co.uk", "app.example.com" → "example.com". */
function siteDomain(host) {
  const parts = host.split(".");
  const n = /^(com|net|org|gov|edu|gen|co|ac|bel|k12)\.[a-z]{2}$/.test(parts.slice(-2).join(".")) ? 3 : 2;
  return parts.slice(-n).join(".");
}

$("send").addEventListener("click", async () => {
  const tv = $("tv").value.trim();
  const code = $("code").value.trim();
  if (!tv || !/^\d{6}$/.test(code)) return status("Enter the TV address and the 6-digit code.", "err");
  chrome.storage.local.set({ tv, code });

  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    const url = new URL(tab.url);
    if (!/^https?:$/.test(url.protocol)) return status("Only http(s) pages can be sent.", "err");

    const cookies = (await chrome.cookies.getAll({ domain: siteDomain(url.hostname) }))
      .map(({ name, value, domain, path, secure, httpOnly, sameSite, expirationDate }) =>
        ({ name, value, domain, path, secure, httpOnly, sameSite, expirationDate }));

    const [{ result: page }] = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      func: () => ({
        origin: location.origin,
        userAgent: navigator.userAgent,
        localStorage: { ...localStorage },
        sessionStorage: { ...sessionStorage },
      }),
    });

    status("Sending…");
    const res = await fetch(`http://${tv}:7000/web/open`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Pair-Code": code },
      body: JSON.stringify({ url: tab.url, cookies, ...page }),
    });
    if (res.ok) status(`Opened on TV (${cookies.length} cookies).`, "ok");
    else status(res.status === 403 ? "Wrong code — check the TV screen." : `TV answered ${res.status}.`, "err");
  } catch (e) {
    status(`Failed: ${e.message}`, "err");
  }
});
