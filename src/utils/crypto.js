const speakeasy = require('speakeasy');
const QRCode = require('qrcode');

function generateSecret(email) {
    return speakeasy.generateSecret({
        name: `HerbiSight (${email})`,
        length: 20
    });
}

function verifyToken(secret, token) {
    return speakeasy.totp.verify({
        secret: secret,
        encoding: 'base32',
        token: token,
        window: 1
    });
}

async function generateQRCode(otpauthUrl) {
    return QRCode.toDataURL(otpauthUrl);
}

module.exports = { generateSecret, verifyToken, generateQRCode };
