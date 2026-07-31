const pool = require('../config/database');
const logger = require('../config/logger');

function isAuthenticated(req, res, next) {
    if (req.session && req.session.userId) {
        return next();
    }
    if (req.xhr || req.originalUrl.startsWith('/api/')) {
        return res.status(401).json({ message: 'Authentication required' });
    }
    res.redirect('/signin.html');
}

function requireRole(...roles) {
    return async (req, res, next) => {
        try {
            const [rows] = await pool.query(
                'SELECT r.name as role_name FROM users u JOIN roles r ON u.role_id = r.id WHERE u.id = ?',
                [req.session.userId]
            );
            if (rows.length === 0 || !roles.includes(rows[0].role_name)) {
                logger.warn(`Access denied: user ${req.session.userId} attempted unauthorized access`, {
                    userId: req.session.userId,
                    requiredRoles: roles,
                    ip: req.ip
                });
                if (req.xhr || req.originalUrl.startsWith('/api/')) {
                    return res.status(403).json({ message: 'Insufficient permissions' });
                }
                return res.status(403).send('Forbidden');
            }
            req.userRole = rows[0].role_name;
            next();
        } catch (error) {
            logger.error('Role check error', { error: error.message, userId: req.session.userId });
            res.status(500).json({ message: 'Server error' });
        }
    };
}

const STEP_UP_MAX_AGE_MS = 5 * 60 * 1000;

function requireRecentAuth(req, res, next) {
    if (!req.session || !req.session.userId) {
        return res.status(401).json({ message: 'Authentication required' });
    }
    const lastAuth = req.session.lastAuthTimestamp;
    if (!lastAuth || (Date.now() - lastAuth) > STEP_UP_MAX_AGE_MS) {
        logger.warn('Step-up auth required', { userId: req.session.userId, lastAuth });
        return res.status(403).json({ message: 'Recent authentication required. Please re-enter your password.' });
    }
    next();
}

async function attachUser(req, res, next) {
    if (req.session && req.session.userId) {
        try {
            const [rows] = await pool.query(
                'SELECT u.id, u.email, u.full_name, u.mfa_enabled, r.name as role_name FROM users u JOIN roles r ON u.role_id = r.id WHERE u.id = ?',
                [req.session.userId]
            );
            if (rows.length > 0) {
                req.user = rows[0];
            } else {
                req.session.destroy();
            }
        } catch (error) {
            logger.error('Attach user error', { error: error.message });
        }
    }
    next();
}

module.exports = { isAuthenticated, requireRole, requireRecentAuth, attachUser };
