#!/usr/bin/env node
const RISKY_TLDS = new Set(["zip", "mov", "xyz", "top", "gq", "tk", "ml", "cf", "click"]);

async function traceRedirects(startUrl, maxHops = 8) {
  const chain = [];
  let current = startUrl;
  for (let i = 0; i < maxHops; i++) {
    const res = await fetch(current, { method: "HEAD", redirect: "manual" }).catch(() => null);
    if (!res) break;
    chain.push({ url: current, status: res.status });
    const loc = res.headers.get("location");
    if (res.status >= 300 && res.status < 400 && loc) {
      current = new URL(loc, current).href;
    } else break;
  }
  return chain;
}

function analyzeUrl(raw) {
  const u = new URL(raw);
  const warnings = [];
  let risk = 0;
  if (u.hostname.includes("xn--")) { warnings.push("Punycode (xn--) sahte karakter riski"); risk += 40; }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(u.hostname)) { warnings.push("Alan adı yerine doğrudan IP kullanılıyor"); risk += 35; }
  if (u.username || u.password) { warnings.push("URL içinde @ kimlik bilgisi hilesi"); risk += 40; }
  const tld = u.hostname.split(".").pop().toLowerCase();
  if (RISKY_TLDS.has(tld)) { warnings.push(`Yüksek riskli TLD (.${tld})`); risk += 20; }
  if (u.protocol !== "https:") { warnings.push("HTTPS şifrelemesi yok"); risk += 20; }
  return { host: u.hostname, risk: Math.min(100, risk), warnings };
}

async function main() {
  console.log("\x1b[95m  OPİFEX LINK GUARD — Link Güvenlik & Yönlendirme Analizi\x1b[0m\n");
  const target = process.argv[2];
  if (!target || target === "--help") {
    console.log("  Kullanım: node opifex_link_guard.js https://ornek.com");
    return;
  }
  const url = target.startsWith("http") ? target : "https://" + target;
  const info = analyzeUrl(url);
  console.log(`  [*] Hedef Host: ${info.host}`);
  if (!process.argv.includes("--offline")) {
    const chain = await traceRedirects(url);
    chain.forEach((h, idx) => console.log(`  [${idx + 1}] HTTP ${h.status} -> ${h.url}`));
  }
  if (info.warnings.length) {
    info.warnings.forEach((w) => console.log(`\x1b[91m  [!] ${w}\x1b[0m`));
  } else {
    console.log("\x1b[92m  [✓] Şüpheli URL deseni tespit edilmedi.\x1b[0m");
  }
  console.log(`\n\x1b[95m  [★] Risk Skoru: ${info.risk}/100\x1b[0m\n`);
}
main().catch((e) => { console.error(e.message); process.exit(1); });
