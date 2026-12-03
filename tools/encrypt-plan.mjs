import { createCipheriv, pbkdf2Sync, randomBytes } from 'node:crypto';
import { readFileSync, writeFileSync, statSync } from 'node:fs';
import { resolve } from 'node:path';

const root = resolve(import.meta.dirname, '..');
const sourcePath = resolve(root, process.argv[2] ?? 'private/plan.html');
const passwordPath = resolve(root, process.argv[3] ?? 'private/password.txt');
const outputPath = resolve(root, 'plan.enc.json');
const passwordMode = statSync(passwordPath).mode & 0o777;
if (passwordMode & 0o077) throw new Error('Password file must only be readable by its owner (chmod 600).');

const password = readFileSync(passwordPath, 'utf8').replace(/\r?\n$/, '');
if (password.length < 20) throw new Error('Password must have at least 20 characters.');
const plaintext = readFileSync(sourcePath);
if (!plaintext.length) throw new Error('Plan source is empty.');

const iterations = 600_000;
const salt = randomBytes(32);
const iv = randomBytes(12);
const key = pbkdf2Sync(password, salt, iterations, 32, 'sha256');
const cipher = createCipheriv('aes-256-gcm', key, iv);
const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
const payload = {
  version: 1,
  kdf: 'PBKDF2-SHA256',
  iterations,
  cipher: 'AES-256-GCM',
  salt: salt.toString('base64'),
  iv: iv.toString('base64'),
  data: encrypted.toString('base64'),
};
writeFileSync(outputPath, `${JSON.stringify(payload)}\n`, { mode: 0o644 });
console.log(`Encrypted ${plaintext.length} bytes to ${outputPath}.`);
