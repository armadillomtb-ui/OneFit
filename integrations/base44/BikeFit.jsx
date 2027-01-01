// Base44 page "Bike Fit". Needs the backend function "onefitToken" and an entity
// "BikeFit" with: fit_id (string), recorded_at (string), riding_style (string),
// score (number), capture_quality (string), metrics (object),
// recommendations (array). Let users read only the records they created.
import { useEffect, useRef } from "react";
import { base44 } from "@/api/base44Client";

const ONEFit = "https://YOUR-ONEFit-ADDRESS"; // no trailing slash

export default function BikeFitPage() {
  const frame = useRef(null);
  const saving = useRef(Promise.resolve());

  useEffect(() => {
    async function save(fit) {
      const [existing] = await base44.entities.BikeFit.filter({ fit_id: fit.fit_id });
      if (existing) await base44.entities.BikeFit.update(existing.id, fit);
      else await base44.entities.BikeFit.create(fit);
    }
    async function onMessage(e) {
      if (e.origin !== ONEFit || e.source !== frame.current?.contentWindow) return;
      if (e.data?.type === "onefit:ready") {
        const { data } = await base44.functions.invoke("onefitToken", {});
        e.source.postMessage({ type: "onefit:token", token: data.token }, ONEFit);
      }
      if (e.data?.type === "onefit:fit") {
        // One at a time, so the same fit is never created twice.
        saving.current = saving.current.then(() => save(e.data.fit)).catch(console.error);
      }
    }
    window.addEventListener("message", onMessage);
    return () => window.removeEventListener("message", onMessage);
  }, []);

  return (
    <iframe ref={frame} src={ONEFit} title="ONEFit bike fit" allow="camera; fullscreen"
      style={{ width: "100%", height: "100vh", border: 0 }} />
  );
}
