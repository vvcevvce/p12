//routes/authRoutes.js

const express = require('express');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcrypt');
const router = express.Router();

const authMiddleware = require('../middleware/authMiddleware');

const SECRET_KEY = process.env.JWT_SECRET || 'mySecretKeyVVCE';

let users = [];

router.post('/register', async (req, res) => {
    try {
        const { username, password } = req.body;

        if (!username || !password) {
            return res.status(400).json({
                message: 'Username and password are required'
            });
        }

        const existingUser = users.find(u => u.username === username);

        if (existingUser) {
            return res.status(409).json({
                message: 'User already exists'
            });
        }

        const hashedPassword = await bcrypt.hash(password, 10);

        users.push({
            username,
            password: hashedPassword
        });

        res.json({
            message: 'User registered successfully'
        });

    } catch (error) {
        res.status(500).json({
            message: 'Registration failed'
        });
    }
});

router.post('/login', async (req, res) => {
    try {
        const { username, password } = req.body;

        const user = users.find(u => u.username === username);

        if (!user) {
            return res.status(401).json({
                message: 'Invalid username or password'
            });
        }

        const validPassword = await bcrypt.compare(
            password,
            user.password
        );

        if (!validPassword) {
            return res.status(401).json({
                message: 'Invalid username or password'
            });
        }

        const token = jwt.sign(
            { username: user.username },
            SECRET_KEY,
            { expiresIn: '1h' }
        );

        res.json({
            message: 'Login successful',
            token: token
        });

    } catch (error) {
        res.status(500).json({
            message: 'Login failed'
        });
    }
});

router.get('/profile', authMiddleware, (req, res) => {
    res.json({
        message: 'Access granted',
        user: req.user
    });
});

module.exports = router;
