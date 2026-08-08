const express = require('express');
const helmet = require('helmet');
const session = require('express-session');
const MySQLStore = require('express-mysql-session')(session);
const cors = require('cors');
const hpp = require('hpp');
const xss = require('xss-clean');
const compression = require('compression');
const morgan = require('morgan');
const cookieParser = require('cookie-parser');
const path = require('path');
const fs = require('fs');

require('dotenv').config();

// =====================================================
// FAIL-CLOSED STARTUP CHECKS
// The server refuses to start if critical secrets are
// missing — prevents accidental deployment with defaults.
// =====================================================
(function failClosedChecks() {
    const required = ['JWT_SECRET', 'SESSION_SECRET'];
    const missing = required.filter(k => !process.env[k]);
    if (missing.length > 0) {
        throw new Error(
            `[STARTUP] Missing required environment variable(s): ${missing.join(', ')}. ` +
            'Set them in .env before starting the server.'
        );
    }

    // In production, additionally require strong secrets (not the dev defaults)
    if (process.env.NODE_ENV === 'production') {
        const weakDefaults = [
            'change-this-to-a-strong-random-secret-jwt',
            'change-this-to-a-strong-random-secret',
            'dev-session-secret-change-in-prod-abc123xyz',
            'dev-jwt-secret-change-in-prod-789uvw'
        ];
        const usingWeak = required.filter(k => weakDefaults.includes(process.env[k]));
        if (usingWeak.length > 0) {
            throw new Error(
                `[STARTUP] Weak/default secrets detected in production for: ${usingWeak.join(', ')}. ` +
                'Generate strong random secrets before deploying.'
            );
        }

        // Require ENCRYPTION_KEY in production (for sensitive data at rest)
        if (!process.env.ENCRYPTION_KEY) {
            throw new Error(
                '[STARTUP] ENCRYPTION_KEY environment variable is required in production. ' +
                'Generate a 32-byte hex key: node -e "console.log(require(\'crypto\').randomBytes(32).toString(\'hex\'))"'
            );
        }

        // Validate it is a valid 32-byte hex string
        const keyBuf = Buffer.from(process.env.ENCRYPTION_KEY, 'hex');
        if (keyBuf.length !== 32) {
            throw new Error(
                '[STARTUP] ENCRYPTION_KEY must be a 64-character hex string (32 bytes). ' +
                'Generate with: node -e "console.log(require(\'crypto\').randomBytes(32).toString(\'hex\'))"'
            );
        }
    }
})();

const pool = require('./src/config/database');
const logger = require('./src/config/logger');
const security = require('./src/config/security');
const { attachUser } = require('./src/middleware/auth');
const errorHandler = require('./src/middleware/errorHandler');
const { issueCsrfToken, verifyCsrfToken } = require('./src/middleware/csrfProtection');

const authRoutes = require('./src/routes/auth');
const profileRoutes = require('./src/routes/profile');
const plantRoutes = require('./src/routes/plant');
const adminRoutes = require('./src/routes/admin');

const app = express();
const port = process.env.PORT || 3000;

app.set('trust proxy', 1);

// Passport (Google OAuth) — initialized only when credentials are configured.
// Requires are deferred here so the module loads cleanly even without them.
if (process.env.GOOGLE_CLIENT_ID && process.env.GOOGLE_CLIENT_SECRET) {
    app.use(require('passport').initialize());
}

const uploadsDir = path.join(__dirname, 'uploads');
if (!fs.existsSync(uploadsDir)) {
    fs.mkdirSync(uploadsDir, { recursive: true });
}

const logsDir = path.join(__dirname, 'logs');
if (!fs.existsSync(logsDir)) {
    fs.mkdirSync(logsDir, { recursive: true });
}

// =====================================================
// SECURITY HEADERS — Helmet + PATCHED CSP
// BEFORE: scriptSrc had "'unsafe-inline'" which allows
//         arbitrary inline script execution (XSS vector).
// AFTER:  "'unsafe-inline'" removed from scriptSrc.
//         External scripts whitelisted by exact domain.
//         styleSrcAttr kept for existing inline styles.
// =====================================================
app.use(helmet({
    contentSecurityPolicy: {
        directives: {
            defaultSrc:   ["'self'"],
            styleSrc:     ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com", "https://cdnjs.cloudflare.com", "https://hcaptcha.com", "https://*.hcaptcha.com"],
            styleSrcAttr: ["'unsafe-inline'"],   // Needed for existing inline style= attributes
            fontSrc:      ["'self'", "https://fonts.gstatic.com", "https://cdnjs.cloudflare.com"],
            imgSrc:       ["'self'", "data:", "blob:", "https://*.googleusercontent.com", "https://hcaptcha.com", "https://*.hcaptcha.com"],
            // ✅ PATCHED: removed "'unsafe-inline'" — only same-origin + explicit CDNs allowed
            scriptSrc:    [
                "'self'",
                "https://cdn.jsdelivr.net",
                "https://js.hcaptcha.com",        // hCaptcha widget
                "https://newassets.hcaptcha.com", // hCaptcha assets
                "https://hcaptcha.com",
                "https://*.hcaptcha.com"
            ],
            frameSrc:     ["https://newassets.hcaptcha.com", "https://hcaptcha.com", "https://*.hcaptcha.com"],  // hCaptcha iframe
            connectSrc:   ["'self'", "https://accounts.google.com", "https://hcaptcha.com", "https://*.hcaptcha.com"],
            objectSrc:    ["'none'"],
            upgradeInsecureRequests: null
        }
    },
    crossOriginEmbedderPolicy: false,
    crossOriginResourcePolicy: { policy: "cross-origin" }
}));

app.use(hpp());
app.use(xss());
app.use(compression());
app.use(cors({
    origin: process.env.CORS_ORIGIN || 'http://localhost:3000',
    credentials: true
}));

// Body parsing
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: true, limit: '1mb' }));

// Session store
const sessionStore = new MySQLStore({
    clearExpired: true,
    checkExpirationInterval: 900000,
    expiration: 86400000,
    createDatabaseTable: true,
    schema: {
        tableName: 'sessions',
        columnNames: {
            session_id: 'session_id',
            expires: 'expires',
            data: 'data'
        }
    }
}, pool);

// Self-healing wrapper: a corrupt session row (bad JSON) used to throw on
// every request, permanently bricking the affected user. If the stored data
// cannot be parsed, drop the row and start a fresh session instead.
// Keeps the optional-callback interface used by express-session.
const originalGet = sessionStore.get.bind(sessionStore);
sessionStore.get = function (sessionId, callback) {
    return originalGet(sessionId).then(
        data => {
            if (callback) callback(null, data);
            return data;
        },
        error => {
            logger.warn('Corrupt session row detected, dropping', { sessionId, error: error.message });
            return sessionStore.destroy(sessionId).then(() => {
                if (callback) callback(null, null);
                return null;
            });
        }
    );
};

app.use(session({
    ...security.session,
    store: sessionStore
}));

// Cookie parser (must come before CSRF middleware)
app.use(cookieParser());

// Logging
const accessLogStream = fs.createWriteStream(path.join(__dirname, 'logs', 'access.log'), { flags: 'a' });
app.use(morgan('combined', {
    stream: accessLogStream,
    skip: (req) => req.path.includes('health')
}));
app.use(morgan('dev'));

// User attachment
app.use(attachUser);

// =====================================================
// CSRF PROTECTION
// Endpoint to issue a fresh CSRF token to the browser.
// CSRF verification middleware runs before all API routes.
// =====================================================
app.get('/api/csrf-token', issueCsrfToken);
app.use('/api', verifyCsrfToken);

// Static files
app.use(express.static(path.join(__dirname, 'Public'), {
    setHeaders: (res) => {
        res.setHeader('X-Content-Type-Options', 'nosniff');
    }
}));
app.use('/uploads', express.static(path.join(__dirname, 'uploads')));

// API routes
app.use('/api', authRoutes);
app.use('/api', profileRoutes);
app.use('/api', plantRoutes);
app.use('/api/admin', adminRoutes);

// Health check
app.get('/api/health', (req, res) => {
    res.json({ status: 'ok', timestamp: new Date().toISOString() });
});

// SPA fallback
app.get('*', (req, res) => {
    if (!req.path.startsWith('/api/')) {
        res.sendFile(path.join(__dirname, 'Public', 'main.html'));
    } else {
        res.status(404).json({ message: 'Route not found.' });
    }
});

// Error handler
app.use(errorHandler);

// Graceful shutdown
process.on('uncaughtException', (err) => {
    logger.error('Uncaught exception', { error: err.message, stack: err.stack });
    pool.end().then(() => process.exit(1));
});

process.on('unhandledRejection', (reason) => {
    logger.error('Unhandled rejection', { error: reason.message || reason });
    pool.end().then(() => process.exit(1));
});

process.on('SIGTERM', () => {
    logger.info('SIGTERM received. Shutting down gracefully.');
    pool.end().then(() => process.exit(0));
});

process.on('SIGINT', () => {
    logger.info('SIGINT received. Shutting down gracefully.');
    pool.end().then(() => process.exit(0));
});

app.listen(port, () => {
    logger.info(`HerbiSight server running on port ${port}`);
    console.log(`HerbiSight server running at http://localhost:${port}`);
});

module.exports = app;
