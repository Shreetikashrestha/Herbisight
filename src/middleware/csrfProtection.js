/**
 * CSRF Double-Submit Cookie Protection
 *
 * How it works:
 *  1. Client calls GET /api/csrf-token  → server generates a random token,
 *     sets it as a non-httpOnly cookie AND returns it in the JSON body.
 *  2. For every mutating request (POST/PUT/PATCH/DELETE) the client reads
 *     the cookie value and sends it back in the X-CSRF-Token request header.
 *  3. This middleware compares header vs cookie; a mismatch (or missing values)
 *     → 403 Forbidden.
 *
 * Why this is safe: A cross-origin attacker can submit a form or XHR but
 * cannot READ the CSRF cookie (SameSite + same-origin cookie policy), so
 * it cannot supply the correct header value.
 *
 * Exemptions: GET/HEAD/OPTIONS (safe methods) and the two auth bootstrap
 * endpoints (/api/submit-form, /api/login) because the browser has no token
 * yet — the token is fetched by the JS before submitting those forms.
 */

const crypto = require('crypto');
const logger = require('../config/logger');

// Safe HTTP methods that do not mutate state
const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

// Endpoints exempt from CSRF verification (public bootstrap endpoints
// where the token is sent along with the form payload instead).
const EXEMPT_PATHS = new Set([
    '/api/submit-form',
    '/api/login',
    '/api/forgot-password',
    '/api/reset-password',
    '/api/resend-verification',
    '/api/verify-mfa',
]);

const CSRF_COOKIE_NAME = 'csrf_token';
const CSRF_HEADER_NAME = 'x-csrf-token';
const TOKEN_BYTES = 32;

/**
 * Express route handler — issues a fresh CSRF token.
 * Mount as:  app.get('/api/csrf-token', issueCsrfToken)
 */
function issueCsrfToken(req, res) {
    const token = crypto.randomBytes(TOKEN_BYTES).toString('hex');

    res.cookie(CSRF_COOKIE_NAME, token, {
        httpOnly: false,           // Must be readable by JS so the client can copy it to a header
        secure: process.env.NODE_ENV === 'production',
        sameSite: 'strict',
        maxAge: 15 * 60 * 1000    // 15 minutes — matches the session window
    });

    res.json({ csrfToken: token });
}

/**
 * Express middleware — validates the CSRF double-submit on mutating requests.
 * Mount BEFORE your API routers so every protected route is covered.
 */
function verifyCsrfToken(req, res, next) {
    // Safe methods and exempt paths skip validation
    if (SAFE_METHODS.has(req.method)) return next();

    // req.path is stripped of the mount prefix (e.g. "/api"), so rebuild
    // the full path to correctly match the exempt endpoints.
    const fullPath = (req.baseUrl || '') + req.path;
    if (EXEMPT_PATHS.has(fullPath)) return next();

    const cookieToken  = req.cookies?.[CSRF_COOKIE_NAME] || '';
    const headerToken  = req.headers?.[CSRF_HEADER_NAME]  || '';

    if (!cookieToken || !headerToken) {
        logger.warn('CSRF token missing', {
            path: req.path,
            method: req.method,
            ip: req.ip,
            hasCookie: !!cookieToken,
            hasHeader: !!headerToken
        });
        return res.status(403).json({ message: 'CSRF token missing. Please refresh the page and try again.' });
    }

    // Constant-time comparison prevents timing attacks
    const cookieBuf = Buffer.from(cookieToken);
    const headerBuf = Buffer.from(headerToken);

    const lengthMatch = cookieBuf.length === headerBuf.length;
    const valueMatch  = lengthMatch && crypto.timingSafeEqual(cookieBuf, headerBuf);

    if (!valueMatch) {
        logger.warn('CSRF token mismatch', {
            path: req.path,
            method: req.method,
            ip: req.ip
        });
        return res.status(403).json({ message: 'Invalid CSRF token. Please refresh the page and try again.' });
    }

    next();
}

module.exports = { issueCsrfToken, verifyCsrfToken, CSRF_COOKIE_NAME };
