const express = require('express');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const bodyParser = require('body-parser');

const app = express();
app.use(bodyParser.json());

// Secret key for JWT
const JWT_SECRET = 'mysecretkey';

// Mock user database (in-memory)
let users = [];

/**
 * 🔹 Register a new user
 * Password will be hashed before storing
 */
app.post('/register', async (req, res) => {
  const { username, password } = req.body;

  // Check if user exists
  const existingUser = users.find(user => user.username === username);
  if (existingUser) return res.status(400).json({ message: 'User already exists!' });

  // Hash password
  const hashedPassword = await bcrypt.hash(password, 10);
  users.push({ username, password: hashedPassword });

  res.json({ message: 'User registered successfully!' });
});

/**
 * 🔹 Login user and issue JWT token
 */
app.post('/login', async (req, res) => {
  const { username, password } = req.body;
  
  const user = users.find(u => u.username === username);
  if (!user) return res.status(400).json({ message: 'Invalid username or password!' });

  const isPasswordValid = await bcrypt.compare(password, user.password);
  if (!isPasswordValid) return res.status(400).json({ message: 'Invalid username or password!' });

  // Create token
  const token = jwt.sign({ username: user.username }, JWT_SECRET, { expiresIn: '1h' });
  res.json({ message: 'Login successful', token });
});

/**
 * 🔹 Middleware to verify JWT
 */
function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1]; // Format: Bearer <token>

  if (!token) return res.status(401).json({ message: 'Access denied. No token provided.' });

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) return res.status(403).json({ message: 'Invalid token.' });
    req.user = user;
    next();
  });
}

/**
 * 🔹 Protected route
 */
app.get('/protected', authenticateToken, (req, res) => {
  res.json({ message: `Welcome ${req.user.username}, you accessed a protected route!` });
});

/**
 * Start the server
 */
app.listen(3000, () => {
  console.log('🚀 Server running on http://localhost:3000');
});
