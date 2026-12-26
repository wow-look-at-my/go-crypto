// make.mjs writes packets as OpenSSH compresses them: a length, the packed bytes, a length, the SHA-256 of the plain bytes.
// Run it as: node make.mjs packets 48 2000
import { createDeflate, constants } from 'node:zlib';
import { writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';

let seed = 1;
const random = (n) => (seed = (seed * 48271) % 2147483647) % n;
const noise = (n) => Buffer.from(Array.from({ length: n }, () => random(256)));
const pack = createDeflate({ level: 6 });
const packed = [];
pack.on('data', (b) => packed.push(b));
const words = ['key ', 'host ', 'sign ', 'ssh-ed25519'];
const out = [];
const part = (b) => {
	const size = Buffer.alloc(4);
	size.writeUInt32BE(b.length);
	out.push(size, b);
};
const packets = Number(process.argv[3]);
const large = Number(process.argv[4]);
for (let n = 0; n < packets; n++) {
	let plain;
	if (n % 4 === 0) plain = noise(1 + random(300));
	else if (n % 4 === 1) plain = Buffer.from(Array.from({ length: 1 + random(200) }, () => words[random(4)]).join(''));
	else if (n % 4 === 2) plain = noise(1);
	else plain = n % 8 === 3 ? noise(1 + random(large)) : Buffer.alloc(1 + random(90000), 'x');
	pack.write(plain);
	await new Promise((done) => pack.flush(constants.Z_PARTIAL_FLUSH, done));
	await new Promise(setImmediate);
	part(Buffer.concat(packed.splice(0)));
	part(createHash('sha256').update(plain).digest());
}
writeFileSync(process.argv[2], Buffer.concat(out));
