// TV mode for WebPlayerActivity: the page's main <video> fills the screen and
// everything else is hidden. Injected after each page load; idempotent.
// window.__ftv.key(name) handles remote keys: toggle, play, seek±.
(() => {
  if (!window.__ftv) {
    window.__ftv = { on: true };
    const st = document.createElement("style");
    st.textContent =
      "html.__ftv-on,html.__ftv-on body{background:#000!important;overflow:hidden!important}" +
      "html.__ftv-on body *{visibility:hidden!important}" +
      "html.__ftv-on video.__ftv-video{visibility:visible!important;position:fixed!important;left:0!important;top:0!important;" +
      "width:100vw!important;height:100vh!important;max-width:none!important;max-height:none!important;margin:0!important;" +
      "transform:none!important;object-fit:contain!important;background:#000!important;z-index:2147483647!important}";
    document.documentElement.appendChild(st);
    const pick = () => {
      let best = null, area = 0;
      for (const v of document.querySelectorAll("video")) {
        const a = (v.videoWidth || 1) * (v.videoHeight || 1) * (v.paused && !v.currentTime ? 0.5 : 1);
        if (a > area) { area = a; best = v; }
      }
      return best;
    };
    window.__ftv.video = pick;
    window.__ftv.apply = () => {
      const v = pick();
      const on = window.__ftv.on && !!v;
      document.documentElement.classList.toggle("__ftv-on", on);
      for (const x of document.querySelectorAll("video.__ftv-video")) if (x !== v) x.classList.remove("__ftv-video");
      if (v) v.classList.toggle("__ftv-video", on);
      return on;
    };
    setInterval(window.__ftv.apply, 1000);
    window.__ftv.key = (k) => {
      const v = pick();
      if (k === "toggle") { window.__ftv.on = !window.__ftv.on; return window.__ftv.apply(); }
      if (!v) return false;
      if (k === "play") { v.paused ? v.play() : v.pause(); return true; }
      if (k === "back10" || k === "fwd10") {
        const s = v.seekable, d = k === "fwd10" ? 10 : -10;
        let t = v.currentTime + d;
        if (s && s.length) t = Math.min(Math.max(t, s.start(0)), s.end(s.length - 1));
        v.currentTime = t; return true;
      }
      return false;
    };
  }
  return window.__ftv.apply();
})()
