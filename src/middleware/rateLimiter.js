const rateLimit = require('express-rate-limit');
const logger = require('../config/logger');

const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 5,
    message: { message: 'Too many login attempts. Please try again after 15 minutes.' },
    standardHeaders: true,
    legacyHeaders: false,
    handler: (req, res) => {
        logger.warn('Login rate limit exceeded', { ip: req.ip, path: req.path });
        res.status(429).json({ message: 'Too many login attempts. Please try again after 15 minutes.' });
    }
});

const apiLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 100,
    message: { message: 'Too many requests. Please try again later.' },
    standardHeaders: true,
    legacyHeaders: false
});

const passwordResetLimiter = rateLimit({
    windowMs: 60 * 60 * 1000,
    max: 3,
    message: { message: 'Too many password reset attempts. Please try again after 1 hour.' },
    standardHeaders: true,
    legacyHeaders: false,
    handler: (req, res) => {
        logger.warn('Password reset rate limit exceeded', { ip: req.ip });
        res.status(429).json({ message: 'Too many password reset attempts. Please try again after 1 hour.' });
    }
});

const uploadLimiter = rateLimit({
    windowMs: 60 * 1000,
    max: 10,
    message: { message: 'Too many uploads. Please wait before trying again.' },
    standardHeaders: true,
    legacyHeaders: false
});

module.exports = { loginLimiter, apiLimiter, passwordResetLimiter, uploadLimiter };
