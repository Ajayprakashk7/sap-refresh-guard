import { createHash } from "node:crypto";

/** Stable, deterministic anonymisation: the same value always maps to the same
 *  token within (and across) runs, so reports stay comparable without leaking
 *  real SIDs, hosts, users or mail domains. One-way SHA-256 prefix; no salt
 *  file to lose, and tokens cannot be reversed to the original value. */
export class Anonymiser {
  private map = new Map<string, string>();

  token(kind: string, value: string): string {
    const key = `${kind}:${value.toLowerCase()}`;
    let t = this.map.get(key);
    if (!t) {
      t = `${kind}-${createHash("sha256").update(key).digest("hex").slice(0, 6).toUpperCase()}`;
      this.map.set(key, t);
    }
    return t;
  }

  /** Replace every known sensitive value occurring in `text` (case-insensitive, longest first). */
  scrub(text: string, sensitive: { kind: string; value: string }[]): string {
    let out = text;
    const sorted = [...sensitive].filter((s) => s.value.length >= 2).sort((a, b) => b.value.length - a.value.length);
    for (const s of sorted) {
      const escaped = s.value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      out = out.replace(new RegExp(escaped, "gi"), this.token(s.kind, s.value));
    }
    // Any remaining e-mail local parts / domains.
    out = out.replace(/[\w.+-]+@([\w-]+\.[\w.-]+)/g, (_m, domain: string) => `user@${this.token("DOMAIN", domain).toLowerCase()}.invalid`);
    return out;
  }
}
