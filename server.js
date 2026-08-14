require('dotenv').config();
const express    = require('express');
const cors       = require('cors');
const pool       = require('./db');
const userRoutes = require('./routes/user');

const app  = express();
const PORT = process.env.PORT || 3001;

app.use(cors({ origin: '*' }));
app.use(express.json());

app.use('/api/user', userRoutes);

app.get('/health', (req, res) =>
  res.json({ status: 'ok', time: new Date().toISOString() })
);

// ─── Auto-init database tables on startup ─────────────────
async function initDb() {
  try {
    await pool.query(`
      CREATE TABLE IF NOT EXISTS users (
        id             SERIAL PRIMARY KEY,
        name           VARCHAR(100) NOT NULL,
        email          VARCHAR(150) UNIQUE NOT NULL,
        password       VARCHAR(255) NOT NULL,
        email_verified BOOLEAN DEFAULT FALSE,
        created_at     TIMESTAMP DEFAULT NOW(),
        updated_at     TIMESTAMP DEFAULT NOW()
      );

      CREATE TABLE IF NOT EXISTS login_history (
        id         SERIAL PRIMARY KEY,
        user_id    INTEGER REFERENCES users(id) ON DELETE CASCADE,
        action     VARCHAR(50) NOT NULL,
        ip_address VARCHAR(45),
        created_at TIMESTAMP DEFAULT NOW()
      );

      CREATE TABLE IF NOT EXISTS verification_codes (
        id         SERIAL PRIMARY KEY,
        user_id    INTEGER REFERENCES users(id) ON DELETE CASCADE,
        code       VARCHAR(6) NOT NULL,
        type       VARCHAR(20) NOT NULL,
        email      VARCHAR(150) NOT NULL,
        expires_at TIMESTAMP NOT NULL,
        used       BOOLEAN DEFAULT FALSE,
        created_at TIMESTAMP DEFAULT NOW()
      );

      CREATE INDEX IF NOT EXISTS idx_verification_codes_user_type
        ON verification_codes(user_id, type);

      CREATE INDEX IF NOT EXISTS idx_verification_codes_expires
        ON verification_codes(expires_at);
    `);

    // migration: add email_verified if old DB exists
    await pool.query(
      'ALTER TABLE users ADD COLUMN IF NOT EXISTS email_verified BOOLEAN DEFAULT FALSE'
    ).catch(() => {});

    console.log('Database tables ready');
  } catch (err) {
    console.error('DB init error:', err.message);
  }
}

initDb().then(() => {
  app.listen(PORT, () => {
    console.log(`Server running on port ${PORT}`);
  });
});
