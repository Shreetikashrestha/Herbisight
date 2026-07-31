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

const pool = require('./src/config/database');
const logger = require('./src/config/logger');
const security = require('./src/config/security');
const { attachUser } = require('./src/middleware/auth');
const errorHandler = require('./src/middleware/errorHandler');

const authRoutes = require('./src/routes/auth');
const profileRoutes = require('./src/routes/profile');
const plantRoutes = require('./src/routes/plant');
const adminRoutes = require('./src/routes/admin');

const app = express();
const port = process.env.PORT || 3000;

app.set('trust proxy', 1);

const uploadsDir = path.join(__dirname, 'uploads');
if (!fs.existsSync(uploadsDir)) {
    fs.mkdirSync(uploadsDir, { recursive: true });
}

const logsDir = path.join(__dirname, 'logs');
if (!fs.existsSync(logsDir)) {
    fs.mkdirSync(logsDir, { recursive: true });
}

// Security headers
app.use(helmet({
    contentSecurityPolicy: {
        directives: {
            defaultSrc: ["'self'"],
            styleSrc: ["'self'", "https://fonts.googleapis.com", "https://cdnjs.cloudflare.com"],
            styleSrcAttr: ["'unsafe-inline'"],
            fontSrc: ["'self'", "https://fonts.gstatic.com", "https://cdnjs.cloudflare.com"],
            imgSrc: ["'self'", "data:", "blob:", "https://*.googleusercontent.com"],
            scriptSrc: ["'self'", "'unsafe-inline'", "https://cdn.jsdelivr.net"],
            connectSrc: ["'self'", "https://accounts.google.com"],
            frameSrc: ["'none'"],
            objectSrc: ["'none'"],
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

app.use(session({
    ...security.session,
    store: sessionStore
}));

// Cookie parser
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
