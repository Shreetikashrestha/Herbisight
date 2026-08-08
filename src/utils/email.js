const nodemailer = require('nodemailer');
const logger = require('../config/logger');

let transporter = null;

function getTransporter() {
    if (transporter) return transporter;

    const host = process.env.SMTP_HOST;
    const port = parseInt(process.env.SMTP_PORT || '587');
    const user = process.env.SMTP_USER;
    const pass = process.env.SMTP_PASS;

    if (!host || !user || !pass) {
        logger.warn('SMTP not configured - emails will not be sent');
        return null;
    }

    transporter = nodemailer.createTransport({
        host,
        port,
        secure: port === 465,
        auth: { user, pass },
        tls: { rejectUnauthorized: true }
    });

    return transporter;
}

async function sendOtpEmail(toEmail, otp) {
    const transport = getTransporter();
    if (!transport) {
        logger.warn('OTP email skipped - SMTP not configured', { email: toEmail.substring(0, 3) + '***' });
        return false;
    }

    const mailOptions = {
        from: process.env.SMTP_FROM || process.env.SMTP_USER,
        to: toEmail,
        subject: 'HerbiSight - Password Reset OTP',
        html: `
            <div style="font-family: Arial, sans-serif; max-width: 500px; margin: 0 auto; padding: 20px;">
                <h2 style="color: #2d6a4f;">Password Reset Request</h2>
                <p>You requested a password reset for your HerbiSight account.</p>
                <p>Your one-time password (OTP) is:</p>
                <div style="background: #f0f0f0; padding: 15px; text-align: center; border-radius: 8px; margin: 20px 0;">
                    <span style="font-size: 28px; font-weight: bold; letter-spacing: 5px; color: #2d6a4f;">${otp}</span>
                </div>
                <p style="color: #666; font-size: 14px;">This code expires in <strong>10 minutes</strong>.</p>
                <p style="color: #666; font-size: 14px;">If you did not request this reset, please ignore this email.</p>
                <hr style="border: none; border-top: 1px solid #eee; margin: 20px 0;">
                <p style="color: #999; font-size: 12px;">HerbiSight - Medicinal Plant Identification System</p>
            </div>
        `,
        text: `Your HerbiSight password reset OTP is: ${otp}\nThis code expires in 10 minutes.\nIf you did not request this, ignore this email.`
    };

    try {
        await transport.sendMail(mailOptions);
        logger.info('OTP email sent', { email: toEmail.substring(0, 3) + '***' });
        return true;
    } catch (error) {
        logger.error('Failed to send OTP email', { error: error.message, email: toEmail.substring(0, 3) + '***' });
        return false;
    }
}

async function sendWelcomeEmail(toEmail, fullName) {
    const transport = getTransporter();
    if (!transport) return false;

    try {
        await transport.sendMail({
            from: process.env.SMTP_FROM || process.env.SMTP_USER,
            to: toEmail,
            subject: 'Welcome to HerbiSight!',
            html: `
                <div style="font-family: Arial, sans-serif; max-width: 500px; margin: 0 auto; padding: 20px;">
                    <h2 style="color: #2d6a4f;">Welcome to HerbiSight, ${fullName}!</h2>
                    <p>Thank you for joining our medicinal plant identification community.</p>
                    <p>You can now upload photos of medicinal plants to identify them and learn about their uses, dosage, and precautions.</p>
                    <a href="http://localhost:3000/main.html" style="display: inline-block; background: #2d6a4f; color: white; padding: 12px 24px; text-decoration: none; border-radius: 6px; margin: 15px 0;">Start Exploring</a>
                    <hr style="border: none; border-top: 1px solid #eee; margin: 20px 0;">
                    <p style="color: #999; font-size: 12px;">HerbiSight - Medicinal Plant Identification System</p>
                </div>
            `
        });
        return true;
    } catch (error) {
        logger.error('Failed to send welcome email', { error: error.message });
        return false;
    }
}

async function sendVerificationEmail(toEmail, fullName, token) {
    const transport = getTransporter();
    const baseUrl = process.env.BASE_URL || 'http://localhost:3000';
    const verifyLink = `${baseUrl}/verify-email.html?token=${token}`;

    if (!transport) {
        logger.warn('Verification email skipped - SMTP not configured', { email: toEmail.substring(0, 3) + '***' });
        return false;
    }

    try {
        await transport.sendMail({
            from: process.env.SMTP_FROM || process.env.SMTP_USER,
            to: toEmail,
            subject: 'HerbiSight - Verify Your Email Address',
            html: `
                <div style="font-family: Arial, sans-serif; max-width: 500px; margin: 0 auto; padding: 20px;">
                    <h2 style="color: #2d6a4f;">Verify Your Email, ${fullName}!</h2>
                    <p>Thank you for registering with HerbiSight. Please verify your email address to activate your account.</p>
                    <div style="text-align: center; margin: 30px 0;">
                        <a href="${verifyLink}" style="display: inline-block; background: #2d6a4f; color: white; padding: 14px 28px; text-decoration: none; border-radius: 6px; font-size: 16px; font-weight: bold;">
                            ✅ Verify My Email
                        </a>
                    </div>
                    <p style="color: #666; font-size: 14px;">This link expires in <strong>24 hours</strong>.</p>
                    <p style="color: #666; font-size: 14px;">If you did not create an account, please ignore this email.</p>
                    <hr style="border: none; border-top: 1px solid #eee; margin: 20px 0;">
                    <p style="color: #999; font-size: 12px;">HerbiSight - Medicinal Plant Identification System</p>
                </div>
            `,
            text: `Hi ${fullName},\n\nPlease verify your email by visiting: ${verifyLink}\n\nThis link expires in 24 hours.\n\nHerbiSight`
        });
        logger.info('Verification email sent', { email: toEmail.substring(0, 3) + '***' });
        return true;
    } catch (error) {
        logger.error('Failed to send verification email', { error: error.message, email: toEmail.substring(0, 3) + '***' });
        return false;
    }
}

module.exports = { sendOtpEmail, sendWelcomeEmail, sendVerificationEmail };
