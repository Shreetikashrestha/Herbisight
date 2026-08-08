module.exports = {
    bcrypt: {
        saltRounds: 12
    },
    jwt: {
        secret: process.env.JWT_SECRET || 'change-this-to-a-strong-random-secret-jwt',
        accessTokenExpiry: '15d',
        refreshTokenExpiry: '30d',
        issuer: 'herbisight',
        algorithm: 'HS256'
    },
    oauth: {
        google: {
            clientId: process.env.GOOGLE_CLIENT_ID || '',
            clientSecret: process.env.GOOGLE_CLIENT_SECRET || '',
            callbackURL: process.env.GOOGLE_CALLBACK_URL || 'http://localhost:3000/api/auth/google/callback'
        }
    },
    session: {
        secret: process.env.SESSION_SECRET || 'change-this-to-a-strong-random-secret',
        name: 'herbisight.sid',
        cookie: {
            httpOnly: true,
            secure: process.env.NODE_ENV === 'production',
            sameSite: 'strict',
            maxAge: 15 * 24 * 60 * 60 * 1000
        },
        resave: false,
        saveUninitialized: false
    },
    rateLimit: {
        windowMs: 15 * 60 * 1000,
        max: 100,
        login: {
            windowMs: 15 * 60 * 1000,
            max: 20
        },
        api: {
            windowMs: 15 * 60 * 1000,
            max: 60
        }
    },
    accountLockout: {
        maxAttempts: 5,
        lockDuration: 30 * 60 * 1000
    },
    password: {
        minLength: 12,
        maxLength: 128,
        requireUppercase: true,
        requireLowercase: true,
        requireNumbers: true,
        requireSpecial: true,
        preventReuse: 5,
        maxAge: 90 * 24 * 60 * 60 * 1000
    },
    upload: {
        maxSize: 5 * 1024 * 1024,
        allowedTypes: ['image/jpeg', 'image/png', 'image/webp']
    }
};
