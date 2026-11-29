const enc = new TextEncoder(), dec = new TextDecoder();
const b64 = a => btoa(String.fromCharCode(...new Uint8Array(a)));
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const norm = s => String(s).toUpperCase().replace(/[\s\-_]/g, "");
async function sha(s){ return [...new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode("xmas:" + s)))].map(b => b.toString(16).padStart(2, "0")).join(""); }
async function aesKey(code, salt){ const k = await crypto.subtle.importKey("raw", enc.encode(code), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name:"PBKDF2", salt, iterations:100000, hash:"SHA-256" }, k, { name:"AES-GCM", length:256 }, false, ["encrypt", "decrypt"]); }
async function encrypt(code, obj){ const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name:"AES-GCM", iv }, await aesKey(code, salt), enc.encode(JSON.stringify(obj))); return { salt:b64(salt), iv:b64(iv), ct:b64(ct) }; }
async function decrypt(code, r){ const pt = await crypto.subtle.decrypt({ name:"AES-GCM", iv:unb64(r.iv) }, await aesKey(code, unb64(r.salt)), unb64(r.ct)); return JSON.parse(dec.decode(pt)); }
function el(tag, cls, text){ const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
const $ = id => document.getElementById(id);
