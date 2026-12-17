//middleware/authMiddleware.js

const jwt = require('jsonwebtoken');

const SECRET_KEY = process.env.JWT_SECRET || 'mySecretKeyVVCE';

function authMiddleware(req, res, next) {
    const authHeader = req.headers['authorization'];

    const token = authHeader && authHeader.split(' ')[1];

    if (!token) {
        return res.status(401).json({
            message: 'Access denied. Token missing.'
        });
    }

    try {
        const decoded = jwt.verify(token, SECRET_KEY);

        req.user = decoded;

        next();

    } catch (error) {
        res.status(403).json({
            message: 'Invalid or expired token'
        });
    }
}

module.exports = authMiddleware;
