// Refresh connection status every 15 s without reloading the page.
(function () {
  const box = document.getElementById("status");
  const title = document.getElementById("status-title");
  const sub = document.getElementById("status-sub");
  const list = document.getElementById("sessions");
  const item = (k, v, mono) => {
    const d = document.createElement("div");
    const dt = document.createElement("dt"); dt.textContent = k;
    const dd = document.createElement("dd"); dd.textContent = v;
    if (mono) dd.className = "mono";
    d.append(dt, dd); return d;
  };
  async function refresh() {
    try {
      const r = await fetch("/api/status", { credentials: "same-origin" });
      if (r.status === 401 || r.redirected) { location.reload(); return; }
      if (!r.ok) throw new Error();
      const { sessions } = await r.json();
      const up = sessions.length > 0;
      box.className = "status " + (up ? "up" : "down");
      title.textContent = up ? "Connected" : "Not connected";
      sub.textContent = up ? "Tunnel address " + sessions[0].virtual
                           : "Open your VPN app and connect to get started.";
      list.replaceChildren(...sessions.map(s => {
        const dl = document.createElement("dl"); dl.className = "session";
        dl.append(item("Connecting from", s.address, true), item("Since", s.since),
                  item("Downloaded", s.rx), item("Uploaded", s.tx));
        return dl;
      }));
    } catch (e) { sub.textContent = "Connection status is unavailable right now."; }
  }
  setInterval(refresh, 15000);
})();
