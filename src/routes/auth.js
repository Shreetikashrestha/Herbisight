const express = require('express');
const router = express.Router();
const bcrypt = require('bcrypt');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
let passport = null; // assigned when Google OAuth is configured
const pool = require('../config/database');
const logger = require('../config/logger');
const security = require('../config/security');
const { signupRules, loginRules, resetPasswordRules } = require('../utils/validators');
const { loginLimiter, passwordResetLimiter } = require('../middleware/rateLimiter');
const { logActivity } = require('../middleware/activityLogger');
const { generateSecret, verifyToken, generateQRCode } = require('../utils/crypto');
const { sendOtpEmail, sendWelcomeEmail, sendVerificationEmail } = require('../utils/email');
const { isAuthenticated } = require('../middleware/auth');

// ========== hCaptcha Verification Helper ==========

async function verifyCaptcha(token) {
    // If no secret is configured, skip CAPTCHA verification (dev mode)
    const secret = process.env.HCAPTCHA_SECRET;
    if (!secret || secret === 'dev-skip') {
        logger.warn('hCaptcha skipped - HCAPTCHA_SECRET not configured');
        return true;
    }
    if (!token) return false;
    try {
        const https = require('https');
        const qs = require('querystring');
        const body = qs.stringify({ secret, response: token });
        return await new Promise((resolve) => {
            const req = https.request({
                hostname: 'hcaptcha.com',
                path: '/siteverify',
                method: 'POST',
                headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'Content-Length': Buffer.byteLength(body) }
            }, (res) => {
                let data = '';
                res.on('data', chunk => data += chunk);
                res.on('end', () => {
                    try { resolve(JSON.parse(data).success === true); }
                    catch { resolve(false); }
                });
            });
            req.on('error', () => resolve(false));
            req.write(body);
            req.end();
        });
    } catch (err) {
        logger.error('CAPTCHA verification error', { error: err.message });
        return false;
    }
}

// ========== JWT Helpers ==========

function generateAccessToken(user) {
    return jwt.sign(
        { userId: user.id, email: user.email, role: user.role_name },
        security.jwt.secret,
        {
            expiresIn: security.jwt.accessTokenExpiry,
            issuer: security.jwt.issuer,
            algorithm: security.jwt.algorithm
        }
    );
}

function generateRefreshToken(user) {
    return jwt.sign(
        { userId: user.id, tokenVersion: user.token_version || 0 },
        security.jwt.secret,
        {
            expiresIn: security.jwt.refreshTokenExpiry,
            issuer: security.jwt.issuer
        }
    );
}

function setTokenCookies(res, accessToken, refreshToken) {
    res.cookie('access_token', accessToken, {
        httpOnly: true,
        secure: process.env.NODE_ENV === 'production',
        sameSite: 'strict',
        maxAge: 15 * 24 * 60 * 60 * 1000
    });
    res.cookie('refresh_token', refreshToken, {
        httpOnly: true,
        secure: process.env.NODE_ENV === 'production',
        sameSite: 'strict',
        maxAge: 30 * 24 * 60 * 60 * 1000,
        path: '/api/auth/refresh'
    });
}

async function createSessionAndRespond(req, res, user) {
    const accessToken = generateAccessToken(user);
    const refreshToken = generateRefreshToken(user);

    setTokenCookies(res, accessToken, refreshToken);

    req.session.regenerate((err) => {
        if (err) {
            logger.error('Session regeneration error', { error: err.message });
            return res.status(500).json({ message: 'Login failed' });
        }
        req.session.userId = user.id;
        req.session.role = user.role_id;
        req.session.lastAuthTimestamp = Date.now();
        req.session.save((err) => {
            if (err) {
                logger.error('Session save error', { error: err.message });
                return res.status(500).json({ message: 'Login failed' });
            }
            logActivity(user.id, 'LOGIN_SUCCESS', { method: 'credentials' }, req);
            res.status(200).json({
                message: 'Login successful!',
                accessToken,
                user: {
                    id: user.id,
                    email: user.email,
                    fullName: user.full_name,
                    role: user.role_name
                }
            });
        });
    });
}

// ========== Google OAuth Strategy ==========

if (security.oauth.google.clientId && security.oauth.google.clientSecret) {
    // passport 0.7 hangs on require() in Node.js v24 (host only); the app
    // container runs Node 20 where it is safe to require it here.
    passport = require('passport');
    const GoogleStrategy = require('passport-google-oauth20').Strategy;
    passport.use(new GoogleStrategy({
        clientID: security.oauth.google.clientId,
        clientSecret: security.oauth.google.clientSecret,
        callbackURL: security.oauth.google.callbackURL,
        scope: ['profile', 'email']
    }, async (accessToken, refreshToken, profile, done) => {
        try {
            if (!profile.emails || profile.emails.length === 0) {
                return done(null, false);
            }
            const email = profile.emails[0].value;
            const [existing] = await pool.query('SELECT * FROM users WHERE email = ?', [email]);

            if (existing.length > 0) {
                await pool.query('UPDATE users SET last_login = NOW() WHERE id = ?', [existing[0].id]);
                return done(null, existing[0]);
            }

            const [result] = await pool.query(
                `INSERT INTO users (full_name, email, phone_number, password, role_id, oauth_provider)
                 VALUES (?, ?, ?, ?, (SELECT id FROM roles WHERE name = 'user'), 'google')`,
                [profile.displayName, email, 'oauth_' + crypto.randomBytes(8).toString('hex'), crypto.randomBytes(32).toString('hex')]
            );

            const [newUser] = await pool.query('SELECT u.*, r.name as role_name FROM users u JOIN roles r ON u.role_id = r.id WHERE u.id = ?', [result.insertId]);
            return done(null, newUser[0]);
        } catch (error) {
            logger.error('Google OAuth error', { error: error.message });
            return done(error, null);
        }
    }));

    passport.serializeUser((user, done) => done(null, user.id));
    passport.deserializeUser(async (id, done) => {
        try {
            const [rows] = await pool.query('SELECT * FROM users WHERE id = ?', [id]);
            done(null, rows[0]);
        } catch (error) {
            done(error, null);
        }
    });
}

// ========== Registration ==========

router.post('/submit-form', signupRules, async (req, res) => {
    const { fullName, phoneNumber, email, password, captchaToken } = req.body;

    // Verify CAPTCHA
    const captchaOk = await verifyCaptcha(captchaToken);
    if (!captchaOk) {
        return res.status(400).json({ message: 'CAPTCHA verification failed. Please try again.' });
    }

    try {
        const [existing] = await pool.query(
            'SELECT id FROM users WHERE email = ? OR phone_number = ?',
            [email, phoneNumber]
        );
        if (existing.length > 0) {
            return res.status(409).json({ message: 'Email or phone number already exists.' });
        }

        const hashedPassword = await bcrypt.hash(password, security.bcrypt.saltRounds);
        const [result] = await pool.query(
            'INSERT INTO users (full_name, phone_number, email, password, role_id, email_verified) VALUES (?, ?, ?, ?, (SELECT id FROM roles WHERE name = "user"), FALSE)',
            [fullName, phoneNumber, email, hashedPassword]
        );

        // Generate email verification token
        const verifyToken = crypto.randomBytes(32).toString('hex');
        await pool.query(
            'INSERT INTO email_verification_tokens (user_id, token, expires_at) VALUES (?, ?, DATE_ADD(NOW(), INTERVAL 24 HOUR))',
            [result.insertId, verifyToken]
        );

        logger.info('New user registered', { userId: result.insertId });
        sendVerificationEmail(email, fullName, verifyToken).catch(err => {
            logger.error('Verification email failed', { error: err.message });
        });
        res.status(201).json({ message: 'Signup successful! Please check your email to verify your account before signing in.' });
    } catch (error) {
        logger.error('Signup error', { error: error.message });
        res.status(500).json({ message: 'Signup failed, please try again later.' });
    }
});

// ========== Email Verification ==========

router.get('/verify-email', async (req, res) => {
    const { token } = req.query;

    if (!token) {
        return res.status(400).json({ message: 'Verification token is required.' });
    }

    try {
        const [rows] = await pool.query(
            'SELECT user_id FROM email_verification_tokens WHERE token = ? AND expires_at > NOW()',
            [token]
        );

        if (rows.length === 0) {
            return res.status(400).json({ message: 'Invalid or expired verification link.' });
        }

        const userId = rows[0].user_id;
        await pool.query('UPDATE users SET email_verified = TRUE WHERE id = ?', [userId]);
        await pool.query('DELETE FROM email_verification_tokens WHERE user_id = ?', [userId]);

        logActivity(userId, 'EMAIL_VERIFIED', {}, req);
        res.status(200).json({ message: 'Email verified successfully! You can now sign in.' });
    } catch (error) {
        logger.error('Email verification error', { error: error.message });
        res.status(500).json({ message: 'Server error during verification.' });
    }
});

router.post('/resend-verification', async (req, res) => {
    const { email } = req.body;
    if (!email) return res.status(400).json({ message: 'Email is required.' });

    const defaultMsg = 'If an unverified account exists, a new verification email has been sent.';

    try {
        const [rows] = await pool.query(
            'SELECT id, full_name, email_verified FROM users WHERE email = ?',
            [email]
        );

        if (rows.length === 0 || rows[0].email_verified) {
            return res.status(200).json({ message: defaultMsg });
        }

        const userId = rows[0].id;
        const newToken = crypto.randomBytes(32).toString('hex');
        await pool.query(
            'DELETE FROM email_verification_tokens WHERE user_id = ?',
            [userId]
        );
        await pool.query(
            'INSERT INTO email_verification_tokens (user_id, token, expires_at) VALUES (?, ?, DATE_ADD(NOW(), INTERVAL 24 HOUR))',
            [userId, newToken]
        );

        sendVerificationEmail(email, rows[0].full_name, newToken).catch(err => {
            logger.error('Resend verification email failed', { error: err.message });
        });

        res.status(200).json({ message: defaultMsg });
    } catch (error) {
        logger.error('Resend verification error', { error: error.message });
        res.status(500).json({ message: 'Server error.' });
    }
});

// ========== Login ==========

router.post('/login', loginLimiter, loginRules, async (req, res) => {
    const { email, password, captchaToken } = req.body;

    // Verify CAPTCHA
    const captchaOk = await verifyCaptcha(captchaToken);
    if (!captchaOk) {
        return res.status(400).json({ message: 'CAPTCHA verification failed. Please try again.' });
    }

    try {
        const [rows] = await pool.query(
            'SELECT u.*, r.name as role_name FROM users u JOIN roles r ON u.role_id = r.id WHERE u.email = ?',
            [email]
        );
        if (rows.length === 0) {
            return res.status(401).json({ message: 'Invalid email or password.' });
        }

        const user = rows[0];

        if (user.oauth_provider) {
            return res.status(400).json({
                message: 'This account uses Google login. Please sign in with Google.'
            });
        }

        // Block unverified accounts
        if (!user.email_verified) {
            return res.status(403).json({
                message: 'Please verify your email address before signing in. Check your inbox or resend the verification email.',
                emailUnverified: true
            });
        }

        if (user.locked_until && new Date(user.locked_until) > new Date()) {
            logger.warn('Login attempt on locked account', { userId: user.id, ip: req.ip });
            return res.status(423).json({
                message: 'Account is temporarily locked due to too many failed attempts. Please try again later.'
            });
        }

        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) {
            const [attempts] = await pool.query(
                'SELECT COUNT(*) as count FROM failed_login_attempts WHERE user_id = ? AND created_at > DATE_SUB(NOW(), INTERVAL 15 MINUTE)',
                [user.id]
            );

            await pool.query(
                'INSERT INTO failed_login_attempts (user_id, ip_address) VALUES (?, ?)',
                [user.id, req.ip]
            );

            const failCount = attempts[0].count + 1;
            if (failCount >= security.accountLockout.maxAttempts) {
                const lockUntil = new Date(Date.now() + security.accountLockout.lockDuration);
                await pool.query('UPDATE users SET locked_until = ? WHERE id = ?', [lockUntil, user.id]);
                logger.warn('Account locked', { userId: user.id, ip: req.ip, attempts: failCount });
                return res.status(423).json({
                    message: `Account locked after ${failCount} failed attempts. Try again in 30 minutes.`
                });
            }

            logger.warn('Failed login', { userId: user.id, ip: req.ip, attempts: failCount });
            return res.status(401).json({
                message: 'Invalid email or password.'
            });
        }

        await pool.query('DELETE FROM failed_login_attempts WHERE user_id = ?', [user.id]);
        await pool.query('UPDATE users SET locked_until = NULL, last_login = NOW() WHERE id = ?', [user.id]);

        if (user.mfa_enabled) {
            const tempToken = crypto.randomBytes(32).toString('hex');
            await pool.query(
                'INSERT INTO temp_mfa_tokens (token, user_id, expires_at) VALUES (?, ?, DATE_ADD(NOW(), INTERVAL 5 MINUTE))',
                [tempToken, user.id]
            );
            return res.status(200).json({
                message: 'MFA verification required',
                mfaRequired: true,
                tempToken: tempToken
            });
        }

        await createSessionAndRespond(req, res, user);
    } catch (error) {
        logger.error('Login error', { error: error.message });
        res.status(500).json({ message: 'Server error during login.' });
    }
});

// ========== MFA Verification ==========

router.post('/verify-mfa', loginLimiter, async (req, res) => {
    const { tempToken, mfaCode } = req.body;

    if (!tempToken || !mfaCode) {
        return res.status(400).json({ message: 'Temp token and MFA code are required.' });
    }

    try {
        const [rows] = await pool.query(
            'SELECT t.user_id, u.email FROM temp_mfa_tokens t JOIN users u ON t.user_id = u.id WHERE t.token = ? AND t.expires_at > NOW()',
            [tempToken]
        );

        if (rows.length === 0) {
            return res.status(401).json({ message: 'Invalid or expired MFA session.' });
        }

        const user = rows[0];
        const [secretRows] = await pool.query(
            'SELECT u.mfa_secret, u.*, r.name as role_name FROM users u JOIN roles r ON u.role_id = r.id WHERE u.id = ?',
            [user.user_id]
        );

        if (!verifyToken(secretRows[0].mfa_secret, mfaCode)) {
            logger.warn('Invalid MFA attempt', { userId: user.user_id, ip: req.ip });
            logActivity(user.user_id, 'MFA_FAILED', {}, req);
            return res.status(401).json({ message: 'Invalid MFA code.' });
        }

        await pool.query('DELETE FROM temp_mfa_tokens WHERE token = ?', [tempToken]);

        req.session.regenerate((err) => {
            if (err) return res.status(500).json({ message: 'Login failed' });
            req.session.userId = user.user_id;
            req.session.lastAuthTimestamp = Date.now();
            req.session.save((err) => {
                if (err) return res.status(500).json({ message: 'Login failed' });

                const accessToken = generateAccessToken(secretRows[0]);
                const refreshToken = generateRefreshToken(secretRows[0]);
                setTokenCookies(res, accessToken, refreshToken);

                logActivity(user.user_id, 'MFA_VERIFIED', {}, req);
                res.status(200).json({
                    message: 'Login successful!',
                    accessToken,
                    user: {
                        id: secretRows[0].id,
                        email: secretRows[0].email,
                        fullName: secretRows[0].full_name,
                        role: secretRows[0].role_name
                    }
                });
            });
        });
    } catch (error) {
        logger.error('MFA verification error', { error: error.message });
        res.status(500).json({ message: 'Server error during MFA verification.' });
    }
});

// ========== Google OAuth Routes ==========

if (security.oauth.google.clientId && security.oauth.google.clientSecret) {
    router.get('/auth/google', passport.authenticate('google', {
        scope: ['profile', 'email'],
        prompt: 'select_account'
    }));

    router.get('/auth/google/callback',
        passport.authenticate('google', { failureRedirect: '/signin.html?error=oauth_failed' }),
        async (req, res) => {
        try {
            const [rows] = await pool.query(
                'SELECT u.*, r.name as role_name FROM users u JOIN roles r ON u.role_id = r.id WHERE u.id = ?',
                [req.user.id]
            );
            const user = rows[0];

            const accessToken = generateAccessToken(user);
            const refreshToken = generateRefreshToken(user);
            setTokenCookies(res, accessToken, refreshToken);

            req.session.regenerate((err) => {
                if (err) return res.redirect('/signin.html?error=session_failed');
                req.session.userId = user.id;
                req.session.role = user.role_id;
                req.session.lastAuthTimestamp = Date.now();
                req.session.save(() => {
                    logActivity(user.id, 'LOGIN_SUCCESS', { method: 'google_oauth' }, req);
                    res.redirect('/main.html');
                });
            });
        } catch (error) {
            logger.error('Google OAuth callback error', { error: error.message });
            res.redirect('/signin.html?error=server_error');
        }
    }
);
}

// ========== JWT Token Refresh ==========

router.post('/reauth', isAuthenticated, async (req, res) => {
    const { password } = req.body;
    try {
        const [rows] = await pool.query('SELECT password, oauth_provider FROM users WHERE id = ?', [req.session.userId]);
        if (rows.length === 0) {
            return res.status(401).json({ message: 'Invalid credentials.' });
        }
        const user = rows[0];
        // Google/OAuth accounts have no usable local password — the user was
        // already authenticated by the provider, so just refresh the window.
        if (!user.oauth_provider) {
            if (!password) {
                return res.status(400).json({ message: 'Password is required for re-authentication.' });
            }
            const isMatch = await bcrypt.compare(password, user.password);
            if (!isMatch) {
                return res.status(401).json({ message: 'Incorrect password.' });
            }
        }
        req.session.lastAuthTimestamp = Date.now();
        req.session.save((err) => {
            if (err) return res.status(500).json({ message: 'Session error.' });
            logActivity(req.session.userId, 'REAUTH_SUCCESS', {}, req);
            res.json({ message: 'Re-authentication successful.' });
        });
    } catch (error) {
        logger.error('Reauth error', { error: error.message });
        res.status(500).json({ message: 'Server error.' });
    }
});

router.post('/auth/refresh', async (req, res) => {
    const refreshToken = req.cookies.refresh_token;

    if (!refreshToken) {
        return res.status(401).json({ message: 'Refresh token required.' });
    }

    try {
        const decoded = jwt.verify(refreshToken, security.jwt.secret, {
            issuer: security.jwt.issuer
        });

        const [rows] = await pool.query(
            'SELECT u.*, r.name as role_name FROM users u JOIN roles r ON u.role_id = r.id WHERE u.id = ?',
            [decoded.userId]
        );

        if (rows.length === 0) {
            return res.status(401).json({ message: 'User not found.' });
        }

        const user = rows[0];
        const newAccessToken = generateAccessToken(user);
        const newRefreshToken = generateRefreshToken(user);

        setTokenCookies(res, newAccessToken, newRefreshToken);

        res.json({ accessToken: newAccessToken });
    } catch (error) {
        logger.warn('Token refresh failed', { error: error.message });
        res.clearCookie('access_token');
        res.clearCookie('refresh_token', { path: '/api/auth/refresh' });
        res.status(401).json({ message: 'Invalid or expired refresh token.' });
    }
});

// ========== Forgot / Reset Password ==========

router.post('/forgot-password', passwordResetLimiter, async (req, res) => {
    const { email } = req.body;

    if (!email) {
        return res.status(400).json({ message: 'Email is required.' });
    }

    const defaultMsg = 'If an account exists, an OTP has been sent to your email.';

    try {
        const [rows] = await pool.query('SELECT id FROM users WHERE email = ?', [email]);

        if (rows.length === 0) {
            await bcrypt.hash('dummy', 10);
            return res.status(200).json({ message: defaultMsg });
        }

        const otp = Math.floor(100000 + Math.random() * 900000).toString();
        const hashedOtp = await bcrypt.hash(otp, 10);

        await pool.query(
            'INSERT INTO password_resets (user_id, otp_hash, expires_at) VALUES (?, ?, DATE_ADD(NOW(), INTERVAL 10 MINUTE)) ON DUPLICATE KEY UPDATE otp_hash = VALUES(otp_hash), expires_at = VALUES(expires_at), created_at = NOW()',
            [rows[0].id, hashedOtp]
        );

        sendOtpEmail(email, otp).catch(err => {
            logger.error('OTP email failed', { error: err.message });
        });

        logActivity(rows[0].id, 'PASSWORD_RESET_REQUESTED', {}, req);

        res.status(200).json({ message: defaultMsg });
    } catch (error) {
        logger.error('Forgot password error', { error: error.message });
        res.status(500).json({ message: 'Server error.' });
    }
});

router.post('/reset-password', passwordResetLimiter, resetPasswordRules, async (req, res) => {
    const { email, otp, newPassword } = req.body;

    try {
        const [rows] = await pool.query(
            'SELECT pr.user_id, pr.otp_hash, pr.expires_at FROM password_resets pr JOIN users u ON pr.user_id = u.id WHERE u.email = ? AND pr.expires_at > NOW() ORDER BY pr.created_at DESC LIMIT 1',
            [email]
        );

        if (rows.length === 0) {
            return res.status(400).json({ message: 'Invalid or expired OTP.' });
        }

        const isOtpValid = await bcrypt.compare(otp, rows[0].otp_hash);
        if (!isOtpValid) {
            return res.status(400).json({ message: 'Invalid OTP.' });
        }

        const hashedPassword = await bcrypt.hash(newPassword, security.bcrypt.saltRounds);
        await pool.query('UPDATE users SET password = ? WHERE id = ?', [hashedPassword, rows[0].user_id]);
        await pool.query('DELETE FROM password_resets WHERE user_id = ?', [rows[0].user_id]);

        logActivity(rows[0].user_id, 'PASSWORD_RESET_COMPLETED', {}, req);
        res.status(200).json({ message: 'Password successfully changed!' });
    } catch (error) {
        logger.error('Reset password error', { error: error.message });
        res.status(500).json({ message: 'Server error during password reset.' });
    }
});

// ========== Logout ==========

router.post('/logout', (req, res) => {
    const userId = req.session ? req.session.userId : null;
    req.session.destroy((err) => {
        if (err) logger.error('Logout error', { error: err.message });
        if (userId) logActivity(userId, 'LOGOUT', {}, req);
        res.clearCookie(security.session.name);
        res.clearCookie('access_token');
        res.clearCookie('refresh_token', { path: '/api/auth/refresh' });
        res.status(200).json({ message: 'Logged out successfully' });
    });
});

module.exports = router;
