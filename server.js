
const express = require('express');
const { MongoClient, ObjectId } = require('mongodb');
const bcrypt = require('bcryptjs');
const speakeasy = require('speakeasy');
const QRCode = require('qrcode');
const fs = require('fs');
const path = require('path');

const MONGO_URI = 'mongodb://192.168.50.128:27017';
const DB_NAME = 'nettrack';
const PORT = 3000;
const LOG_FILE = path.join(__dirname, 'nettrack.log');

const app = express();
app.use(express.json());

let db;

// Custom application logger (never logs plaintext passwords)
function logEvent(action, username, details = '') {
  const entry = `[${new Date().toISOString()}] ACTION=${action} USER=${username || 'anonymous'} ${details}\n`;
  fs.appendFileSync(LOG_FILE, entry);
  console.log(entry.trim());
}

// Connect to MongoDB on VM 3
MongoClient.connect(MONGO_URI)
  .then((client) => {
    db = client.db(DB_NAME);
    console.log('Connected to MongoDB on VM 3');
  })
  .catch((err) => {
    console.error('MongoDB connection error:', err);
    process.exit(1);
  });

// --- AUTH ROUTES ---

// POST /api/register - Hash password, generate MFA secret + QR code, log hash
app.post('/api/register', async (req, res) => {
  try {
    const { username, password } = req.body;
    if (!username || !password) {
      return res.status(400).json({ error: 'Username and password are required' });
    }

    const existing = await db.collection('users').findOne({ username });
    if (existing) {
      logEvent('REGISTER_FAILED', username, 'REASON=UserAlreadyExists');
      return res.status(409).json({ error: 'Username already exists' });
    }

    const hashedPassword = await bcrypt.hash(password, 10);
    const secret = speakeasy.generateSecret({ name: `NetTrack (${username})` });
    const qrCodeUrl = await QRCode.toDataURL(secret.otpauth_url);

    await db.collection('users').insertOne({
      username,
      password: hashedPassword,
      mfaSecret: secret.base32,
      createdAt: new Date()
    });

    logEvent('REGISTER_SUCCESS', username, `HASH=${hashedPassword}`);
    res.status(201).json({
      message: 'User registered. Scan the QR code with your authenticator app.',
      qrCodeUrl
    });
  } catch (err) {
    logEvent('REGISTER_ERROR', req.body?.username, `ERR=${err.message}`);
    res.status(500).json({ error: 'Registration failed' });
  }
});

// POST /api/login - Verify password hash + 6-digit MFA code
app.post('/api/login', async (req, res) => {
  try {
    const { username, password, mfaCode } = req.body;
    if (!username || !password) {
      return res.status(400).json({ error: 'Username and password are required' });
    }

    const user = await db.collection('users').findOne({ username });
    if (!user) {
      logEvent('LOGIN_FAILED', username, 'REASON=UserNotFound');
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) {
      logEvent('LOGIN_FAILED', username, 'REASON=WrongPassword');
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const verified = speakeasy.totp.verify({
      secret: user.mfaSecret,
      encoding: 'base32',
      token: mfaCode,
      window: 1
    });

    if (!verified) {
      logEvent('LOGIN_FAILED', username, 'REASON=InvalidMFA');
      return res.status(401).json({ error: 'Invalid MFA code' });
    }

    logEvent('LOGIN_SUCCESS', username, `HASH=${user.password}`);
    res.json({ message: 'Login successful', username: user.username });
  } catch (err) {
    logEvent('LOGIN_ERROR', req.body?.username, `ERR=${err.message}`);
    res.status(500).json({ error: 'Login failed' });
  }
});

// --- ASSET INVENTORY ROUTES ---

// GET /api/assets - List all assets
app.get('/api/assets', async (req, res) => {
  try {
    const assets = await db.collection('assets').find({}).toArray();
    res.json(assets);
  } catch (err) {
    res.status(500).json({ error: 'Failed to load assets' });
  }
});

// POST /api/assets - Add a new asset
app.post('/api/assets', async (req, res) => {
  try {
    const { name, type, serial, status, owner } = req.body;
    const result = await db.collection('assets').insertOne({
      name,
      type,
      serial,
      status: status || 'Active',
      owner: owner || 'Unassigned',
      createdAt: new Date()
    });

    logEvent('ADD_ASSET', owner, `ASSET_ID=${result.insertedId} NAME=${name}`);
    res.status(201).json({ message: 'Asset added', id: result.insertedId });
  } catch (err) {
    res.status(500).json({ error: 'Failed to add asset' });
  }
});

// DELETE /api/assets/:id - Remove an asset
app.delete('/api/assets/:id', async (req, res) => {
  try {
    const { id } = req.params;
    await db.collection('assets').deleteOne({ _id: new ObjectId(id) });
    logEvent('DELETE_ASSET', 'system', `ASSET_ID=${id}`);
    res.json({ message: 'Asset deleted' });
  } catch (err) {
    res.status(500).json({ error: 'Failed to delete asset' });
  }
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`Back-End listening on port ${PORT}`);
});
