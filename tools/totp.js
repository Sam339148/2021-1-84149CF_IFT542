/** Prints the current TOTP code for the seeded admin account (lab helper). */
import { config } from '../src/config.js';
import { generateTotp, otpauthUri } from '../src/security/totp.js';

const secret = config.seed.adminTotpSecret;
const code = generateTotp(secret);
const secondsLeft = 30 - (Math.floor(Date.now() / 1000) % 30);

console.log(`Admin account : ${config.seed.adminEmail}`);
console.log(`Current code  : ${code}   (valid for ${secondsLeft}s)`);
console.log(`Authenticator : ${otpauthUri(secret, config.seed.adminEmail)}`);
