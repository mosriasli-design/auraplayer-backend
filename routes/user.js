const express  = require('express');
const bcrypt   = require('bcryptjs');
const jwt      = require('jsonwebtoken');
const pool     = require('../db');
const auth     = require('../middleware/auth');
const { generateCode, saveCode, verifyCode, sendEmail } = require('../services/emailService');

const router = express.Router();

// ─── Register ─────────────────────────────────────────────
router.post('/register', async (req, res) => {
  const { name, email, password } = req.body;
  if (!name || !email || !password)
    return res.status(400).json({ message: 'All fields are required' });
  const pwRegex = /^(?=.*[a-z])(?=.*[A-Z])(?=.*[@$!%*?&#^()_+\-=]).{8,}$/;
  if (!pwRegex.test(password))
    return res.status(400).json({ message: 'Password must be at least 8 characters with uppercase, lowercase and a symbol' });

  try {
    const exists = await pool.query('SELECT id, email_verified FROM users WHERE email = $1', [email]);
    if (exists.rows.length > 0) {
      const existingUser = exists.rows[0];
      // If user exists but not verified, resend the code
      if (!existingUser.email_verified) {
        const code = generateCode();
        await saveCode(existingUser.id, code, 'register', email);
        try { await sendEmail(email, code, 'register'); } catch (e) { console.error('Email send failed:', e.message); }
        return res.status(200).json({
          message: 'Account exists but not verified. A new code has been sent.',
          userId: existingUser.id,
        });
      }
      return res.status(409).json({ message: 'This email is already registered. Please log in.' });
    }

    const hashed = await bcrypt.hash(password, 12);
    const result = await pool.query(
      'INSERT INTO users (name, email, password) VALUES ($1, $2, $3) RETURNING id, name, email, created_at',
      [name, email, hashed]
    );

    const user = result.rows[0];
    const code = generateCode();
    await saveCode(user.id, code, 'register', email);

    try {
      await sendEmail(email, code, 'register');
    } catch (emailErr) {
      console.error('Email send failed:', emailErr.message);
    }

    res.status(201).json({
      message: 'Verification code sent to your email',
      userId: user.id,
      user: { id: user.id, name: user.name, email: user.email },
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

// ─── Verify Email ─────────────────────────────────────────
router.post('/verify-email', async (req, res) => {
  const { userId, code } = req.body;
  if (!userId || !code)
    return res.status(400).json({ message: 'User ID and code are required' });

  try {
    const userResult = await pool.query('SELECT id, email FROM users WHERE id = $1', [userId]);
    if (userResult.rows.length === 0)
      return res.status(404).json({ message: 'User not found' });

    const valid = await verifyCode(userId, code, 'register');
    if (!valid)
      return res.status(400).json({ message: 'Invalid or expired code' });

    await pool.query('UPDATE users SET email_verified = TRUE, updated_at = NOW() WHERE id = $1', [userId]);

    const user = userResult.rows[0];
    const token = jwt.sign(
      { id: user.id, email: user.email },
      process.env.JWT_SECRET,
      { expiresIn: process.env.JWT_EXPIRES_IN || '7d' }
    );

    await pool.query(
      'INSERT INTO login_history (user_id, action, ip_address) VALUES ($1, $2, $3)',
      [user.id, 'register', req.ip]
    );

    res.json({
      message: 'Email verified successfully',
      token,
      user: { id: user.id, email: user.email },
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

// ─── Resend Code ──────────────────────────────────────────
router.post('/resend-code', async (req, res) => {
  const { userId, type } = req.body;
  if (!userId || !type)
    return res.status(400).json({ message: 'User ID and type are required' });

  const allowedTypes = ['register', 'password_reset', 'email_change'];
  if (!allowedTypes.includes(type))
    return res.status(400).json({ message: 'Invalid code type' });

  try {
    const userResult = await pool.query('SELECT id, email FROM users WHERE id = $1', [userId]);
    if (userResult.rows.length === 0)
      return res.status(404).json({ message: 'User not found' });

    const user = userResult.rows[0];

    // Rate limiting: حداکثر 3 درخواست در 10 دقیقه
    const recentCodes = await pool.query(
      `SELECT COUNT(*) FROM verification_codes
       WHERE user_id = $1 AND type = $2 AND created_at > NOW() - INTERVAL '10 minutes'`,
      [user.id, type]
    );
    if (parseInt(recentCodes.rows[0].count) >= 3) {
      return res.status(429).json({ message: 'Too many requests. Please wait 10 minutes before requesting another code.' });
    }

    const code = generateCode();
    await saveCode(user.id, code, type, user.email);

    try {
      await sendEmail(user.email, code, type);
    } catch (emailErr) {
      console.error('Email send failed:', emailErr.message);
    }

    res.json({ message: 'Verification code resent' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

// ─── Login ────────────────────────────────────────────────
router.post('/login', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password)
    return res.status(400).json({ message: 'Email and password are required' });

  try {
    const result = await pool.query('SELECT * FROM users WHERE email = $1', [email]);
    if (result.rows.length === 0)
      return res.status(401).json({ message: 'Invalid email or password' });

    const user = result.rows[0];
    const match = await bcrypt.compare(password, user.password);
    if (!match)
      return res.status(401).json({ message: 'Invalid email or password' });

    if (!user.email_verified) {
      // Resend verification code automatically
      const code = generateCode();
      await saveCode(user.id, code, 'register', user.email);
      try {
        await sendEmail(user.email, code, 'register');
      } catch (emailErr) {
        console.error('Email send failed:', emailErr.message);
      }
      return res.status(403).json({
        message: 'Please verify your email first. A new code has been sent.',
        userId: user.id,
        emailVerified: false,
      });
    }

    await pool.query(
      'INSERT INTO login_history (user_id, action, ip_address) VALUES ($1, $2, $3)',
      [user.id, 'login', req.ip]
    );

    const token = jwt.sign(
      { id: user.id, email: user.email },
      process.env.JWT_SECRET,
      { expiresIn: process.env.JWT_EXPIRES_IN || '7d' }
    );

    res.json({
      token,
      user: { id: user.id, name: user.name, email: user.email, emailVerified: user.email_verified },
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

// ─── Get Current User ─────────────────────────────────────
router.get('/me', auth, async (req, res) => {
  try {
    const result = await pool.query(
      'SELECT id, name, email, email_verified, created_at FROM users WHERE id=$1',
      [req.user.id]
    );
    if (result.rows.length === 0)
      return res.status(404).json({ message: 'User not found' });
    const u = result.rows[0];
    res.json({
      user: { id: u.id, name: u.name, email: u.email, emailVerified: u.email_verified, joined: u.created_at },
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

// ─── Change Password (requires current password + email code) ──
router.post('/change-password', auth, async (req, res) => {
  const { currentPassword, newPassword, code } = req.body;
  if (!currentPassword || !newPassword || !code)
    return res.status(400).json({ message: 'Current password, new password, and verification code are required' });
  if (newPassword.length < 6)
    return res.status(400).json({ message: 'New password must be at least 6 characters' });

  try {
    const userResult = await pool.query('SELECT * FROM users WHERE id=$1', [req.user.id]);
    if (userResult.rows.length === 0)
      return res.status(404).json({ message: 'User not found' });

    const user = userResult.rows[0];
    const match = await bcrypt.compare(currentPassword, user.password);
    if (!match)
      return res.status(401).json({ message: 'Current password is incorrect' });

    const validCode = await verifyCode(user.id, code, 'password_reset');
    if (!validCode)
      return res.status(400).json({ message: 'Invalid or expired verification code' });

    const hashed = await bcrypt.hash(newPassword, 12);
    await pool.query('UPDATE users SET password=$1, updated_at=NOW() WHERE id=$2', [hashed, user.id]);

    await pool.query(
      'INSERT INTO login_history (user_id, action, ip_address) VALUES ($1, $2, $3)',
      [user.id, 'password_change', req.ip]
    );

    res.json({ message: 'Password changed successfully' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

// ─── Request Password Change Code ─────────────────────────
router.post('/request-password-code', auth, async (req, res) => {
  try {
    const userResult = await pool.query('SELECT id, email FROM users WHERE id=$1', [req.user.id]);
    if (userResult.rows.length === 0)
      return res.status(404).json({ message: 'User not found' });

    const user = userResult.rows[0];
    const code = generateCode();
    await saveCode(user.id, code, 'password_reset', user.email);

    try {
      await sendEmail(user.email, code, 'password_reset');
    } catch (emailErr) {
      console.error('Email send failed:', emailErr.message);
    }

    res.json({ message: 'Verification code sent to your email' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

// ─── Forgot Password ──────────────────────────────────────
router.post('/forgot-password', async (req, res) => {
  const { email } = req.body;
  if (!email)
    return res.status(400).json({ message: 'Email is required' });

  try {
    const userResult = await pool.query('SELECT id, email FROM users WHERE email = $1', [email]);
    if (userResult.rows.length === 0) {
      // Don't reveal if email exists
      return res.json({ message: 'If that email is registered, a reset code has been sent.' });
    }

    const user = userResult.rows[0];
    const code = generateCode();
    await saveCode(user.id, code, 'password_reset', user.email);

    try {
      await sendEmail(user.email, code, 'password_reset');
    } catch (emailErr) {
      console.error('Email send failed:', emailErr.message);
    }

    res.json({ message: 'If that email is registered, a reset code has been sent.', userId: user.id });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

// ─── Reset Password ───────────────────────────────────────
router.post('/reset-password', async (req, res) => {
  const { email, code, newPassword } = req.body;
  if (!email || !code || !newPassword)
    return res.status(400).json({ message: 'Email, code, and new password are required' });
  if (newPassword.length < 6)
    return res.status(400).json({ message: 'Password must be at least 6 characters' });

  try {
    const userResult = await pool.query('SELECT id FROM users WHERE email = $1', [email]);
    if (userResult.rows.length === 0)
      return res.status(404).json({ message: 'User not found' });

    const user = userResult.rows[0];
    const valid = await verifyCode(user.id, code, 'password_reset');
    if (!valid)
      return res.status(400).json({ message: 'Invalid or expired code' });

    const hashed = await bcrypt.hash(newPassword, 12);
    await pool.query('UPDATE users SET password=$1, updated_at=NOW() WHERE id=$2', [hashed, user.id]);

    res.json({ message: 'Password reset successfully' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

// ─── Request Email Change ─────────────────────────────────
router.post('/change-email', auth, async (req, res) => {
  const { newEmail, password } = req.body;
  if (!newEmail || !password)
    return res.status(400).json({ message: 'New email and password are required' });

  try {
    const userResult = await pool.query('SELECT * FROM users WHERE id=$1', [req.user.id]);
    if (userResult.rows.length === 0)
      return res.status(404).json({ message: 'User not found' });

    const user = userResult.rows[0];
    const match = await bcrypt.compare(password, user.password);
    if (!match)
      return res.status(401).json({ message: 'Password is incorrect' });

    const exists = await pool.query('SELECT id FROM users WHERE email = $1', [newEmail]);
    if (exists.rows.length > 0)
      return res.status(409).json({ message: 'This email is already in use' });

    const code = generateCode();
    await saveCode(user.id, code, 'email_change', newEmail);

    try {
      await sendEmail(newEmail, code, 'email_change');
    } catch (emailErr) {
      console.error('Email send failed:', emailErr.message);
    }

    res.json({ message: 'Verification code sent to your new email' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

// ─── Confirm Email Change ─────────────────────────────────
router.post('/confirm-email-change', auth, async (req, res) => {
  const { code, newEmail } = req.body;
  if (!code || !newEmail)
    return res.status(400).json({ message: 'Code and new email are required' });

  try {
    const userResult = await pool.query('SELECT id, email FROM users WHERE id=$1', [req.user.id]);
    if (userResult.rows.length === 0)
      return res.status(404).json({ message: 'User not found' });

    const user = userResult.rows[0];

    // Find the pending email_change code for this user
    const codeResult = await pool.query(
      `SELECT id FROM verification_codes
       WHERE user_id = $1 AND code = $2 AND type = 'email_change' AND email = $3 AND used = FALSE AND expires_at > NOW()
       ORDER BY created_at DESC LIMIT 1`,
      [user.id, code, newEmail]
    );

    if (codeResult.rows.length === 0)
      return res.status(400).json({ message: 'Invalid or expired code' });

    await pool.query('UPDATE verification_codes SET used = TRUE WHERE id = $1', [codeResult.rows[0].id]);
    await pool.query('UPDATE users SET email=$1, updated_at=NOW() WHERE id=$2', [newEmail, user.id]);

    res.json({ message: 'Email changed successfully' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

// ─── Delete Account ───────────────────────────────────────
router.delete('/delete', auth, async (req, res) => {
  try {
    await pool.query('DELETE FROM users WHERE id=$1', [req.user.id]);
    res.json({ message: 'Account deleted successfully' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

// ─── Get Profile ──────────────────────────────────────────
router.get('/profile', auth, async (req, res) => {
  try {
    const result = await pool.query(
      'SELECT id, name, email, email_verified, created_at FROM users WHERE id=$1', [req.user.id]
    );
    if (result.rows.length === 0)
      return res.status(404).json({ message: 'User not found' });
    const u = result.rows[0];
    res.json({
      user: { id: u.id, name: u.name, email: u.email, emailVerified: u.email_verified, joined: u.created_at },
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

// ─── Get Login History ────────────────────────────────────
router.get('/history', auth, async (req, res) => {
  try {
    const result = await pool.query(
      'SELECT action, ip_address, created_at FROM login_history WHERE user_id=$1 ORDER BY created_at DESC LIMIT 20',
      [req.user.id]
    );
    res.json({ history: result.rows });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

module.exports = router;
