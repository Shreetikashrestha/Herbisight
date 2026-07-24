const pool = require('../config/database');
const logger = require('../config/logger');

async function logActivity(userId, action, details = {}, req = null) {
    try {
        const ipAddress = req ? (req.headers['x-forwarded-for'] || req.ip) : null;
        const userAgent = req ? req.headers['user-agent'] : null;

        await pool.query(
            'INSERT INTO activity_logs (user_id, action, details, ip_address, user_agent) VALUES (?, ?, ?, ?, ?)',
            [
                userId,
                action,
                JSON.stringify(details),
                ipAddress,
                userAgent ? userAgent.substring(0, 500) : null
            ]
        );

        logger.info('Activity logged', { userId, action, ip: ipAddress });
    } catch (error) {
        logger.error('Failed to log activity', { error: error.message, userId, action });
    }
}

function activityMiddleware(action) {
    return (req, res, next) => {
        const originalJson = res.json.bind(res);
        res.json = function (body) {
            if (req.session && req.session.userId) {
                logActivity(req.session.userId, action, {
                    method: req.method,
                    path: req.path,
                    statusCode: res.statusCode,
                    success: res.statusCode < 400
                }, req);
            }
            return originalJson(body);
        };
        next();
    };
}

module.exports = { logActivity, activityMiddleware };
