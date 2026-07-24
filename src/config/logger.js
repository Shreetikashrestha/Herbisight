const winston = require('winston');
const path = require('path');

const LOG_DIR = path.join(__dirname, '../../logs');

const sanitize = winston.format((info) => {
    const sensitive = ['password', 'token', 'otp', 'secret', 'authorization', 'cookie'];
    sensitive.forEach(key => {
        if (info[key]) info[key] = '[REDACTED]';
    });
    if (info.message && typeof info.message === 'string') {
        sensitive.forEach(key => {
            const regex = new RegExp(`${key}[=:"\\s]+[^\\s,;]+`, 'gi');
            info.message = info.message.replace(regex, `${key}=[REDACTED]`);
        });
    }
    return info;
});

const logger = winston.createLogger({
    level: process.env.LOG_LEVEL || 'info',
    format: winston.format.combine(
        sanitize(),
        winston.format.timestamp({ format: 'YYYY-MM-DD HH:mm:ss' }),
        winston.format.errors({ stack: true }),
        winston.format.json()
    ),
    defaultMeta: { service: 'herbisight' },
    transports: [
        new winston.transports.File({
            filename: path.join(LOG_DIR, 'error.log'),
            level: 'error',
            maxsize: 5242880,
            maxFiles: 5
        }),
        new winston.transports.File({
            filename: path.join(LOG_DIR, 'combined.log'),
            maxsize: 5242880,
            maxFiles: 5
        }),
        new winston.transports.File({
            filename: path.join(LOG_DIR, 'security.log'),
            level: 'warn',
            maxsize: 5242880,
            maxFiles: 10
        })
    ]
});

if (process.env.NODE_ENV !== 'production') {
    logger.add(new winston.transports.Console({
        format: winston.format.combine(
            winston.format.colorize(),
            winston.format.simple()
        )
    }));
}

module.exports = logger;
