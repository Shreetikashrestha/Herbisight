const express = require('express');
const router = express.Router();
const pool = require('../config/database');
const logger = require('../config/logger');
const { isAuthenticated, requireRole } = require('../middleware/auth');
const { logActivity } = require('../middleware/activityLogger');

router.get('/dashboard', isAuthenticated, requireRole('admin'), async (req, res) => {
    try {
        const [userCount] = await pool.query('SELECT COUNT(*) as count FROM users');
        const [identificationCount] = await pool.query('SELECT COUNT(*) as count FROM plant_identifications');
        const [recentActivity] = await pool.query(
            'SELECT al.action, al.created_at, u.full_name FROM activity_logs al LEFT JOIN users u ON al.user_id = u.id ORDER BY al.created_at DESC LIMIT 20'
        );
        const [recentUsers] = await pool.query(
            'SELECT id, full_name, email, created_at, last_login FROM users ORDER BY created_at DESC LIMIT 10'
        );
        const [failedLogins] = await pool.query(
            'SELECT COUNT(*) as count FROM failed_login_attempts WHERE created_at > DATE_SUB(NOW(), INTERVAL 24 HOUR)'
        );

        res.json({
            stats: {
                totalUsers: userCount[0].count,
                totalIdentifications: identificationCount[0].count,
                failedLogins24h: failedLogins[0].count
            },
            recentActivity,
            recentUsers
        });
    } catch (error) {
        logger.error('Admin dashboard error', { error: error.message });
        res.status(500).json({ message: 'Server error.' });
    }
});

router.get('/users', isAuthenticated, requireRole('admin'), async (req, res) => {
    try {
        const page = parseInt(req.query.page) || 1;
        const limit = Math.min(parseInt(req.query.limit) || 50, 100);
        const offset = (page - 1) * limit;

        const [rows] = await pool.query(
            'SELECT u.id, u.full_name, u.email, u.phone_number, u.created_at, u.last_login, r.name as role, u.mfa_enabled FROM users u JOIN roles r ON u.role_id = r.id ORDER BY u.created_at DESC LIMIT ? OFFSET ?',
            [limit, offset]
        );
        const [countResult] = await pool.query('SELECT COUNT(*) as total FROM users');

        res.json({
            users: rows,
            pagination: {
                page,
                limit,
                total: countResult[0].total,
                pages: Math.ceil(countResult[0].total / limit)
            }
        });
    } catch (error) {
        logger.error('Admin users list error', { error: error.message });
        res.status(500).json({ message: 'Server error.' });
    }
});

router.put('/users/:id/role', isAuthenticated, requireRole('admin'), async (req, res) => {
    const { role } = req.body;
    const userId = req.params.id;

    if (!['user', 'admin'].includes(role)) {
        return res.status(400).json({ message: 'Invalid role.' });
    }

    if (parseInt(userId) === req.session.userId) {
        return res.status(400).json({ message: 'Cannot change your own role.' });
    }

    try {
        const [roleRow] = await pool.query('SELECT id FROM roles WHERE name = ?', [role]);
        if (roleRow.length === 0) {
            return res.status(400).json({ message: 'Invalid role.' });
        }

        await pool.query('UPDATE users SET role_id = ? WHERE id = ?', [roleRow[0].id, userId]);
        logActivity(req.session.userId, 'ROLE_CHANGED', { targetUserId: userId, newRole: role }, req);

        res.json({ message: `User role updated to ${role}.` });
    } catch (error) {
        logger.error('Admin role update error', { error: error.message });
        res.status(500).json({ message: 'Server error.' });
    }
});

router.delete('/users/:id', isAuthenticated, requireRole('admin'), async (req, res) => {
    const userId = req.params.id;

    if (parseInt(userId) === req.session.userId) {
        return res.status(400).json({ message: 'Cannot delete your own account from admin panel.' });
    }

    try {
        await pool.query('DELETE FROM users WHERE id = ?', [userId]);
        logActivity(req.session.userId, 'USER_DELETED', { targetUserId: userId }, req);
        res.json({ message: 'User deleted successfully.' });
    } catch (error) {
        logger.error('Admin user delete error', { error: error.message });
        res.status(500).json({ message: 'Server error.' });
    }
});

router.get('/logs', isAuthenticated, requireRole('admin'), async (req, res) => {
    try {
        const page = parseInt(req.query.page) || 1;
        const limit = Math.min(parseInt(req.query.limit) || 50, 100);
        const offset = (page - 1) * limit;

        const [rows] = await pool.query(
            'SELECT al.id, al.action, al.details, al.ip_address, al.created_at, u.full_name FROM activity_logs al LEFT JOIN users u ON al.user_id = u.id ORDER BY al.created_at DESC LIMIT ? OFFSET ?',
            [limit, offset]
        );

        const [countResult] = await pool.query('SELECT COUNT(*) as total FROM activity_logs');

        res.json({
            logs: rows,
            pagination: {
                page,
                limit,
                total: countResult[0].total,
                pages: Math.ceil(countResult[0].total / limit)
            }
        });
    } catch (error) {
        logger.error('Admin logs error', { error: error.message });
        res.status(500).json({ message: 'Server error.' });
    }
});

router.get('/security-events', isAuthenticated, requireRole('admin'), async (req, res) => {
    try {
        const [rows] = await pool.query(
            `SELECT al.action, COUNT(*) as count, DATE(al.created_at) as date
             FROM activity_logs al
             WHERE al.action IN ('LOGIN_FAILED', 'ACCOUNT_LOCKED', 'MFA_FAILED', 'UNAUTHORIZED_ACCESS')
             AND al.created_at > DATE_SUB(NOW(), INTERVAL 7 DAY)
             GROUP BY al.action, DATE(al.created_at)
             ORDER BY date DESC`
        );
        res.json(rows);
    } catch (error) {
        logger.error('Security events error', { error: error.message });
        res.status(500).json({ message: 'Server error.' });
    }
});

module.exports = router;
