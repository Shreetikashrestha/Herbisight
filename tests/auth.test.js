const request = require('supertest');
const express = require('express');
const session = require('express-session');

// Mock the database module
jest.mock('../src/config/database', () => {
    const mockPool = {
        query: jest.fn(),
        end: jest.fn(),
    };
    mockPool.query.mockImplementation((sql, params) => {
        if (sql.includes('SELECT') && sql.includes('roles')) {
            return Promise.resolve([[{ id: 1, name: 'user' }]]);
        }
        if (sql.includes('INSERT INTO users')) {
            return Promise.resolve([{ insertId: 1 }]);
        }
        if (sql.includes('SELECT') && sql.includes('users WHERE email')) {
            return Promise.resolve([[]]);
        }
        if (sql.includes('SELECT') && sql.includes('FROM users WHERE id')) {
            return Promise.resolve([[{
                id: 1, email: 'test@test.com', full_name: 'Test User',
                phone_number: '1234567890', mfa_enabled: 0,
                role_name: 'user', password: '$2b$12$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ012345678901234'
            }]]);
        }
        return Promise.resolve([[]]);
    });
    return mockPool;
});

jest.mock('../src/config/logger', () => ({
    info: jest.fn(),
    warn: jest.fn(),
    error: jest.fn(),
    debug: jest.fn(),
}));

const app = express();
app.use(express.json());
app.use(session({ secret: 'test', resave: false, saveUninitialized: false, cookie: { secure: false } }));
const authRoutes = require('../src/routes/auth');
app.use('/api', authRoutes);

describe('Authentication Routes', () => {
    describe('POST /api/submit-form', () => {
        it('should reject empty fields', async () => {
            const res = await request(app)
                .post('/api/submit-form')
                .send({});
            expect(res.status).toBe(400);
        });

        it('should reject invalid email format', async () => {
            const res = await request(app)
                .post('/api/submit-form')
                .send({
                    fullName: 'Test User',
                    phoneNumber: '1234567890',
                    email: 'not-an-email',
                    password: 'Test@1234'
                });
            expect(res.status).toBe(400);
        });

        it('should reject weak password', async () => {
            const res = await request(app)
                .post('/api/submit-form')
                .send({
                    fullName: 'Test User',
                    phoneNumber: '1234567890',
                    email: 'test@test.com',
                    password: 'weak'
                });
            expect(res.status).toBe(400);
        });

        it('should accept valid registration data', async () => {
            const res = await request(app)
                .post('/api/submit-form')
                .send({
                    fullName: 'Test User',
                    phoneNumber: '1234567890',
                    email: 'test@test.com',
                    password: 'Test@1234'
                });
            expect(res.status).toBe(201);
            expect(res.body.message).toBe('Signup successful!');
        });
    });

    describe('POST /api/forgot-password', () => {
        it('should accept valid email for password reset', async () => {
            const res = await request(app)
                .post('/api/forgot-password')
                .send({ email: 'test@test.com' });
            expect(res.status).toBe(200);
        });

        it('should reject missing email', async () => {
            const res = await request(app)
                .post('/api/forgot-password')
                .send({});
            expect(res.status).toBe(400);
        });
    });

    describe('POST /api/reset-password', () => {
        it('should reject invalid OTP format', async () => {
            const res = await request(app)
                .post('/api/reset-password')
                .send({
                    email: 'test@test.com',
                    otp: '123',
                    newPassword: 'NewPass@1234'
                });
            expect(res.status).toBe(400);
        });
    });

    describe('POST /api/csrf-token', () => {
        it('should return a token', async () => {
            const res = await request(app)
                .get('/api/csrf-token');
            expect(res.status).toBe(200);
            expect(res.body).toHaveProperty('csrfToken');
        });
    });
});

describe('Security Checks', () => {
    it('should not expose sensitive headers', async () => {
        const res = await request(app)
            .post('/api/login')
            .send({ email: 'test@test.com', password: 'wrong' });
        // Should not have X-Powered-By header
        expect(res.headers['x-powered-by']).toBeUndefined();
    });
});
