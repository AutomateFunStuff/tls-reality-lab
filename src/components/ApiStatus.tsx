import { useEffect, useState } from "react";


export default function ApiStatus() {
  const [status, setStatus] = useState("Checking API");
  useEffect(() => {
    let request: AbortController | undefined;
    async function refresh() {
      if (document.hidden || request) return;
      const current = new AbortController();
      request = current;
      const timer = window.setTimeout(() => current.abort(), 4000);
      try {
        const { checkTls, origin } = await import("../services/liveTls");
        if (request !== current) return;
        await checkTls(origin, "preview", current.signal);
        if (request === current) setStatus("API online");
      } catch {
        if (request === current) setStatus("API unavailable");
      } finally {
        window.clearTimeout(timer);
        request = undefined;
      }
    }
    void refresh();
    const interval = window.setInterval(refresh, 30000);
    document.addEventListener("visibilitychange", refresh);
    return () => {
      request?.abort();
      request = undefined;
      window.clearInterval(interval);
      document.removeEventListener("visibilitychange", refresh);
    };
  }, []);
  return <span className="lab-health" role="status" data-state={status}
    title="Checks the local preview route only. Live mode and remote connectivity are separate.">
    {status}
  </span>;
}
