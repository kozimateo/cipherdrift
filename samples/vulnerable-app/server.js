const crypto = require('crypto');
const jwt = require('jsonwebtoken');
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
const sessionId = () => Math.random().toString(36).slice(2) + 'token';
const sign = (p) => jwt.sign(p, 'shared', { algorithm: 'HS256' });
const digest = (b) => crypto.createHash('sha1').update(b).digest('hex');
const ecdh = crypto.createECDH('prime256v1');
const store = (b, k) => crypto.createCipheriv('aes-128-cbc', k, Buffer.alloc(16)).update(b);
const good = (b, k, n) => crypto.createCipheriv('aes-256-gcm', k, n).update(b);
