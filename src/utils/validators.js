const { body, query, param, validationResult } = require('express-validator');

const handleValidation = (req, res, next) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
        return res.status(400).json({
            message: 'Validation failed',
            errors: errors.array().map(e => ({ field: e.path, message: e.msg }))
        });
    }
    next();
};

const signupRules = [
    body('fullName')
        .trim()
        .isLength({ min: 2, max: 100 }).withMessage('Name must be 2-100 characters')
        .matches(/^[a-zA-Z\s'-]+$/).withMessage('Name contains invalid characters'),
    body('email')
        .trim()
        .isEmail().withMessage('Invalid email format')
        .normalizeEmail(),
    body('phoneNumber')
        .trim()
        .matches(/^\+?[\d\s-]{7,15}$/).withMessage('Invalid phone number'),
    body('password')
        .isLength({ min: 12, max: 128 }).withMessage('Password must be 12-128 characters')
        .matches(/^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>\/?])/)
        .withMessage('Password must include uppercase, lowercase, number, and special character'),
    handleValidation
];

const loginRules = [
    body('email')
        .trim()
        .isEmail().withMessage('Invalid email format')
        .normalizeEmail(),
    body('password')
        .notEmpty().withMessage('Password is required'),
    handleValidation
];

const resetPasswordRules = [
    body('email').trim().isEmail().withMessage('Invalid email').normalizeEmail(),
    body('otp').trim().isLength({ min: 6, max: 6 }).withMessage('OTP must be 6 digits'),
    body('newPassword')
        .isLength({ min: 12, max: 128 }).withMessage('Password must be 12-128 characters')
        .matches(/^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>\/?])/)
        .withMessage('Password must include uppercase, lowercase, number, and special character'),
    handleValidation
];

const profileUpdateRules = [
    body('fullName').optional().trim().isLength({ min: 2, max: 100 }),
    body('phoneNumber').optional().trim().matches(/^\+?[\d\s-]{7,15}$/),
    body('bio').optional().trim().isLength({ max: 500 }),
    body('location').optional().trim().isLength({ max: 200 }),
    handleValidation
];

const plantIdRules = [
    param('id').isInt({ min: 1 }).withMessage('Invalid plant ID'),
    handleValidation
];

module.exports = {
    signupRules,
    loginRules,
    resetPasswordRules,
    profileUpdateRules,
    plantIdRules,
    handleValidation
};
