// Encrypt the vendor-statement snapshots with the REAL dashboard password.
// PASSWORD GATE — PENDING, NOT APPLIED YET.
// Usage (only by the person/approved flow that holds the real dashboard password):
//   DASHBOARD_PASSWORD='<real password>' node scripts/encrypt-snapshot.mjs
// The password is read ONLY from the DASHBOARD_PASSWORD environment variable.
// It is never written to a file, never printed, never committed.
// Output: snap.encrypted.json + hist.encrypted.json next to the plaintext files.
// To apply the gate: verify the encrypted files decrypt with the same password,
// then replace snap.json with snap.encrypted.json and hist.json with
// hist.encrypted.json. index.html detects the encrypted box format
// {s: salt b64, n: 310000, i: iv b64, c: ciphertext b64} automatically and
// shows the password gate. Do NOT publish the plaintext files after that.
import { readFileSync, writeFileSync } from "node:fs";
import { randomBytes, pbkdf2Sync, createCipheriv } from "node:crypto";
import { gzipSync } from "node:zlib";

const PASSWORD = process.env.DASHBOARD_PASSWORD;
if (!PASSWORD) {
  console.error("DASHBOARD_PASSWORD is not set — refusing to encrypt with a placeholder or invented password.");
  process.exit(1);
}

function encryptFile(input, output) {
  const payload = JSON.parse(readFileSync(input, "utf8"));
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const key = pbkdf2Sync(PASSWORD, salt, 310000, 32, "sha256");
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const gz = gzipSync(Buffer.from(JSON.stringify(payload), "utf8"));
  // WebCrypto AES-GCM expects the 16-byte auth tag appended to the ciphertext.
  const enc = Buffer.concat([cipher.update(gz), cipher.final(), cipher.getAuthTag()]);
  const box = { s: salt.toString("base64"), n: 310000, i: iv.toString("base64"), c: enc.toString("base64") };
  writeFileSync(output, JSON.stringify(box));
  console.log(`${input} -> ${output} (PBKDF2 310000 / AES-GCM-256 / gzip, ${enc.length} bytes ciphertext)`);
}

encryptFile("snap.json", "snap.encrypted.json");
encryptFile("hist.json", "hist.encrypted.json");
console.log("Done. Verify decryption with the same password, then swap the encrypted files in place of snap.json / hist.json to enable the gate.");
