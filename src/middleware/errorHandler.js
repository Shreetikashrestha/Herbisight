const logger = require('../config/logger');

function errorHandler(err, req, res, next) {
    logger.error('Unhandled error', {
        error: err.message,
        stack: err.stack,
        path: req.path,
        method: req.method,
        ip: req.ip
    });

    if (err.type === 'entity.too.large') {
        return res.status(413).json({ message: 'Request body too large' });
    }

    if (err.code === 'EBADCSRFTOKEN') {
        return res.status(403).json({ message: 'Invalid or missing CSRF token' });
    }

    res.status(500).json({ message: 'An internal server error occurred' });
}

module.exports = errorHandler;
