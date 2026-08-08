const express = require('express');
const router = express.Router();
const bcrypt = require('bcrypt');
const pool = require('../config/database');
const logger = require('../config/logger');
const security = require('../config/security');
const { isAuthenticated, requireRecentAuth } = require('../middleware/auth');
const { profileUpdateRules } = require('../utils/validators');
const { logActivity } = require('../middleware/activityLogger');
const { generateSecret, verifyToken, generateQRCode } = require('../utils/crypto');

router.get('/profile', isAuthenticated, async (req, res) => {
    try {
        const userId = req.session.userId;
        const [rows] = await pool.query(
            'SELECT u.id, u.full_name, u.email, u.phone_number, u.mfa_enabled, u.created_at, u.last_login, p.bio, p.location, p.avatar_url, p.plant_interests FROM users u LEFT JOIN user_profiles p ON u.id = p.user_id WHERE u.id = ?',
            [userId]
        );

        if (rows.length === 0) {
            return res.status(404).json({ message: 'User not found.' });
        }

        const user = rows[0];
        res.json({
            id: user.id,
            fullName: user.full_name,
            email: user.email,
            phoneNumber: user.phone_number,
            mfaEnabled: !!user.mfa_enabled,
            bio: user.bio,
            location: user.location,
            avatarUrl: user.avatar_url,
            plantInterests: user.plant_interests,
            memberSince: user.created_at,
            lastLogin: user.last_login
        });
    } catch (error) {
        logger.error('Profile fetch error', { error: error.message, userId: req.session.userId });
        res.status(500).json({ message: 'Server error.' });
    }
});

router.put('/profile', isAuthenticated, requireRecentAuth, profileUpdateRules, async (req, res) => {
    const allowedFields = ['fullName', 'phoneNumber', 'bio', 'location', 'plantInterests'];
    const updates = {};

    for (const field of allowedFields) {
        if (req.body[field] !== undefined) {
            updates[field] = req.body[field];
        }
    }

    if (Object.keys(updates).length === 0) {
        return res.status(400).json({ message: 'No valid fields to update.' });
    }

    try {
        if (updates.fullName || updates.phoneNumber) {
            if (updates.phoneNumber) {
                const [existing] = await pool.query(
                    'SELECT id FROM users WHERE phone_number = ? AND id != ?',
                    [updates.phoneNumber, req.session.userId]
                );
                if (existing.length > 0) {
                    return res.status(409).json({ message: 'Phone number already in use.' });
                }
            }

            const userUpdates = {};
            if (updates.fullName) userUpdates.full_name = updates.fullName;
            if (updates.phoneNumber) userUpdates.phone_number = updates.phoneNumber;

            const setClauses = Object.keys(userUpdates).map(k => `${k} = ?`).join(', ');
            await pool.query(
                `UPDATE users SET ${setClauses} WHERE id = ?`,
                [...Object.values(userUpdates), req.session.userId]
            );
        }

        const profileFields = ['bio', 'location', 'plantInterests'];
        const profileUpdates = {};
        for (const field of profileFields) {
            if (updates[field] !== undefined) {
                const dbField = field === 'plantInterests' ? 'plant_interests' : field;
                profileUpdates[dbField] = updates[field];
            }
        }

        if (Object.keys(profileUpdates).length > 0) {
            const setClauses = Object.keys(profileUpdates).map(k => `${k} = ?`).join(', ');
            await pool.query(
                `INSERT INTO user_profiles (user_id, ${Object.keys(profileUpdates).join(', ')}) VALUES (?, ${Object.keys(profileUpdates).map(() => '?').join(', ')}) ON DUPLICATE KEY UPDATE ${setClauses}`,
                [req.session.userId, ...Object.values(profileUpdates), ...Object.values(profileUpdates)]
            );
        }

        logActivity(req.session.userId, 'PROFILE_UPDATED', { fields: Object.keys(updates) }, req);
        res.json({ message: 'Profile updated successfully.' });
    } catch (error) {
        logger.error('Profile update error', { error: error.message, userId: req.session.userId });
        res.status(500).json({ message: 'Server error during profile update.' });
    }
});

router.post('/change-password', isAuthenticated, requireRecentAuth, async (req, res) => {
    const { currentPassword, newPassword } = req.body;

    if (!currentPassword || !newPassword) {
        return res.status(400).json({ message: 'Current and new passwords are required.' });
    }

    const passwordRegex = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>\/?]).{12,}$/;
    if (!passwordRegex.test(newPassword)) {
        return res.status(400).json({
            message: 'New password must be 12+ chars with uppercase, lowercase, number, and special character.'
        });
    }

    try {
        const [rows] = await pool.query('SELECT password FROM users WHERE id = ?', [req.session.userId]);
        const isMatch = await bcrypt.compare(currentPassword, rows[0].password);

        if (!isMatch) {
            return res.status(401).json({ message: 'Current password is incorrect.' });
        }

        const [recentPasswords] = await pool.query(
            'SELECT password_hash FROM password_history WHERE user_id = ? ORDER BY created_at DESC LIMIT ?',
            [req.session.userId, security.password.preventReuse]
        );

        for (const row of recentPasswords) {
            if (await bcrypt.compare(newPassword, row.password_hash)) {
                return res.status(400).json({
                    message: `Cannot reuse the last ${security.password.preventReuse} passwords.`
                });
            }
        }

        const hashedPassword = await bcrypt.hash(newPassword, security.bcrypt.saltRounds);
        await pool.query('UPDATE users SET password = ? WHERE id = ?', [hashedPassword, req.session.userId]);
        await pool.query(
            'INSERT INTO password_history (user_id, password_hash) VALUES (?, ?)',
            [req.session.userId, hashedPassword]
        );

        logActivity(req.session.userId, 'PASSWORD_CHANGED', {}, req);
        res.json({ message: 'Password changed successfully.' });
    } catch (error) {
        logger.error('Change password error', { error: error.message, userId: req.session.userId });
        res.status(500).json({ message: 'Server error.' });
    }
});

router.post('/mfa/setup', isAuthenticated, requireRecentAuth, async (req, res) => {
    try {
        const [rows] = await pool.query('SELECT email, mfa_secret, mfa_enabled FROM users WHERE id = ?', [req.session.userId]);
        const user = rows[0];

        if (user.mfa_enabled) {
            return res.status(400).json({ message: 'MFA is already enabled.' });
        }

        let secret;
        if (user.mfa_secret) {
            secret = { base32: user.mfa_secret, otpauth_url: `otpauth://totp/HerbiSight:${user.email}?secret=${user.mfa_secret}&issuer=HerbiSight` };
        } else {
            secret = generateSecret(user.email);
            await pool.query('UPDATE users SET mfa_secret = ? WHERE id = ?', [secret.base32, req.session.userId]);
        }

        const qrCodeUrl = await generateQRCode(secret.otpauth_url);

        res.json({
            secret: secret.base32,
            qrCode: qrCodeUrl
        });
    } catch (error) {
        logger.error('MFA setup error', { error: error.message, userId: req.session.userId });
        res.status(500).json({ message: 'Server error during MFA setup.' });
    }
});

router.post('/mfa/verify-setup', isAuthenticated, requireRecentAuth, async (req, res) => {
    const { token } = req.body;

    if (!token) {
        return res.status(400).json({ message: 'MFA token is required.' });
    }

    try {
        const [rows] = await pool.query('SELECT mfa_secret FROM users WHERE id = ?', [req.session.userId]);

        if (!rows[0].mfa_secret) {
            return res.status(400).json({ message: 'MFA setup not initiated.' });
        }

        if (!verifyToken(rows[0].mfa_secret, token)) {
            return res.status(400).json({ message: 'Invalid MFA code.' });
        }

        await pool.query('UPDATE users SET mfa_enabled = 1 WHERE id = ?', [req.session.userId]);
        logActivity(req.session.userId, 'MFA_ENABLED', {}, req);

        res.json({ message: 'MFA enabled successfully.' });
    } catch (error) {
        logger.error('MFA verify-setup error', { error: error.message, userId: req.session.userId });
        res.status(500).json({ message: 'Server error.' });
    }
});

router.post('/mfa/disable', isAuthenticated, requireRecentAuth, async (req, res) => {
    const { password, token } = req.body;

    if (!password || !token) {
        return res.status(400).json({ message: 'Password and MFA code are required to disable MFA.' });
    }

    try {
        const [rows] = await pool.query('SELECT password, mfa_secret FROM users WHERE id = ?', [req.session.userId]);
        const isMatch = await bcrypt.compare(password, rows[0].password);

        if (!isMatch) {
            return res.status(401).json({ message: 'Incorrect password.' });
        }

        if (!verifyToken(rows[0].mfa_secret, token)) {
            return res.status(401).json({ message: 'Invalid MFA code.' });
        }

        await pool.query('UPDATE users SET mfa_enabled = 0, mfa_secret = NULL WHERE id = ?', [req.session.userId]);
        logActivity(req.session.userId, 'MFA_DISABLED', {}, req);

        res.json({ message: 'MFA disabled successfully.' });
    } catch (error) {
        logger.error('MFA disable error', { error: error.message, userId: req.session.userId });
        res.status(500).json({ message: 'Server error.' });
    }
});

router.get('/export-data', isAuthenticated, async (req, res) => {
    try {
        const [userRows] = await pool.query(
            'SELECT full_name, email, phone_number, created_at FROM users WHERE id = ?',
            [req.session.userId]
        );
        const [profileRows] = await pool.query(
            'SELECT * FROM user_profiles WHERE user_id = ?',
            [req.session.userId]
        );
        const [historyRows] = await pool.query(
            'SELECT plant_name, confidence_score, identified_at FROM plant_identifications WHERE user_id = ? ORDER BY identified_at DESC',
            [req.session.userId]
        );

        const exportData = {
            profile: userRows[0],
            profileDetails: profileRows[0] || null,
            identificationHistory: historyRows,
            exportedAt: new Date().toISOString()
        };

        logActivity(req.session.userId, 'DATA_EXPORTED', {}, req);

        res.setHeader('Content-Type', 'application/json');
        res.setHeader('Content-Disposition', `attachment; filename="herbisight-data-${Date.now()}.json"`);
        res.json(exportData);
    } catch (error) {
        logger.error('Data export error', { error: error.message, userId: req.session.userId });
        res.status(500).json({ message: 'Server error during data export.' });
    }
});

module.exports = router;
