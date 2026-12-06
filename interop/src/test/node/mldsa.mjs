// ML-DSA-65 with node:crypto (Node.js 24.6 or later).
//
//   node mldsa.mjs keygen <dir>  writes public.der (SPKI) and private.der (PKCS #8)
//   node mldsa.mjs sign   <dir>  reads private.der and message; writes signature
//   node mldsa.mjs verify <dir>  reads public.der, message and signature; exits with 1 unless verified
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const [command, dir] = process.argv.slice(2);
const file = (name) => path.join(dir, name);

switch (command) {
    case 'keygen': {
        const {publicKey, privateKey} = crypto.generateKeyPairSync('ml-dsa-65');
        fs.writeFileSync(file('public.der'), publicKey.export({format: 'der', type: 'spki'}));
        fs.writeFileSync(file('private.der'), privateKey.export({format: 'der', type: 'pkcs8'}));
        break;
    }
    case 'sign': {
        const privateKey = crypto.createPrivateKey({
            key: fs.readFileSync(file('private.der')),
            format: 'der',
            type: 'pkcs8'
        });
        fs.writeFileSync(file('signature'), crypto.sign(null, fs.readFileSync(file('message')), privateKey));
        break;
    }
    case 'verify': {
        const publicKey = crypto.createPublicKey({
            key: fs.readFileSync(file('public.der')),
            format: 'der',
            type: 'spki'
        });
        const verified = crypto.verify(null, fs.readFileSync(file('message')), publicKey, fs.readFileSync(file('signature')));
        console.log(verified ? 'verified' : 'not verified');
        process.exit(verified ? 0 : 1);
    }
    default:
        console.error(`unknown command: ${command}`);
        process.exit(2);
}
