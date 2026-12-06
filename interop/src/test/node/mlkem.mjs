// ML-KEM-768 with node:crypto (Node.js 24.7 or later).
//
//   node mlkem.mjs keygen <dir>  writes public.der (SPKI) and private.der (PKCS #8)
//   node mlkem.mjs encap  <dir>  reads public.der; writes ciphertext and secret
//   node mlkem.mjs decap  <dir>  reads private.der and ciphertext; writes secret
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const [command, dir] = process.argv.slice(2);
const file = (name) => path.join(dir, name);

switch (command) {
    case 'keygen': {
        const {publicKey, privateKey} = crypto.generateKeyPairSync('ml-kem-768');
        fs.writeFileSync(file('public.der'), publicKey.export({format: 'der', type: 'spki'}));
        fs.writeFileSync(file('private.der'), privateKey.export({format: 'der', type: 'pkcs8'}));
        break;
    }
    case 'encap': {
        const publicKey = crypto.createPublicKey({
            key: fs.readFileSync(file('public.der')),
            format: 'der',
            type: 'spki'
        });
        const {sharedKey, ciphertext} = crypto.encapsulate(publicKey);
        fs.writeFileSync(file('ciphertext'), ciphertext);
        fs.writeFileSync(file('secret'), sharedKey);
        break;
    }
    case 'decap': {
        const privateKey = crypto.createPrivateKey({
            key: fs.readFileSync(file('private.der')),
            format: 'der',
            type: 'pkcs8'
        });
        fs.writeFileSync(file('secret'), crypto.decapsulate(privateKey, fs.readFileSync(file('ciphertext'))));
        break;
    }
    default:
        console.error(`unknown command: ${command}`);
        process.exit(2);
}
