const pool = require('../db');

const RESEND_API_KEY = process.env.RESEND_API_KEY || '';
const isResendConfigured = RESEND_API_KEY && RESEND_API_KEY !== 'your-resend-api-key';

function generateCode() {
  return Math.floor(100000 + Math.random() * 900000).toString();
}

async function saveCode(userId, code, type, email, expiryMinutes = 15) {
  const expiresAt = new Date(Date.now() + expiryMinutes * 60 * 1000);
  await pool.query(
    'INSERT INTO verification_codes (user_id, code, type, email, expires_at) VALUES ($1, $2, $3, $4, $5)',
    [userId, code, type, email, expiresAt]
  );
}

async function verifyCode(userId, code, type) {
  const result = await pool.query(
    `SELECT id FROM verification_codes
     WHERE user_id = $1 AND code = $2 AND type = $3 AND used = FALSE AND expires_at > NOW()
     ORDER BY created_at DESC LIMIT 1`,
    [userId, code, type]
  );

  if (result.rows.length === 0) return false;

  await pool.query('UPDATE verification_codes SET used = TRUE WHERE id = $1', [result.rows[0].id]);
  return true;
}

function getEmailTemplate(code, type) {
  const titles = {
    register: 'Verify Your Email',
    password_reset: 'Password Reset Code',
    email_change: 'Email Change Verification',
  };

  const messages = {
    register: 'Use the code below to verify your AuraPlayer account:',
    password_reset: 'Use the code below to reset your password:',
    email_change: 'Use the code below to confirm your email change:',
  };

  return `
<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <style>
    body { margin: 0; padding: 0; background: #0f172a; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; }
    .container { max-width: 480px; margin: 40px auto; background: #1e293b; border-radius: 16px; overflow: hidden; border: 1px solid #334155; }
    .header { background: linear-gradient(135deg, #10b981 0%, #059669 100%); padding: 32px; text-align: center; }
    .header h1 { color: white; margin: 0; font-size: 24px; font-weight: 700; }
    .body { padding: 32px; color: #e2e8f0; }
    .code-box { background: #0f172a; border: 2px dashed #10b981; border-radius: 12px; padding: 24px; text-align: center; margin: 24px 0; }
    .code { font-size: 36px; font-weight: 800; letter-spacing: 8px; color: #10b981; font-family: 'Courier New', monospace; }
    .footer { padding: 24px 32px; background: #0f172a; text-align: center; color: #64748b; font-size: 12px; }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <h1>AuraPlayer</h1>
    </div>
    <div class="body">
      <h2 style="margin:0 0 16px 0; color:#f1f5f9;">${titles[type]}</h2>
      <p style="color:#94a3b8; line-height:1.6;">${messages[type]}</p>
      <div class="code-box">
        <div class="code">${code}</div>
      </div>
      <p style="color:#94a3b8; font-size:13px;">This code expires in 15 minutes. If you didn't request this, ignore this email.</p>
    </div>
    <div class="footer">
      <p>AuraPlayer - Your Music, Your Way</p>
    </div>
  </div>
</body>
</html>`;
}

async function sendEmail(to, code, type) {
  if (!isResendConfigured) {
    console.log(`\n========================================`);
    console.log(`[DEV MODE - ایمیل ارسال نشد]`);
    console.log(`RESEND_API_KEY را در .env تنظیم کنید`);
    console.log(`To: ${to}  |  Type: ${type}`);
    console.log(`Code: ${code}  <-- این کد رو برای تست استفاده کنید`);
    console.log(`========================================\n`);
    return;
  }

  const titles = {
    register: 'Verify Your AuraPlayer Email',
    password_reset: 'AuraPlayer Password Reset',
    email_change: 'AuraPlayer Email Change',
  };

  const res = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      'Authorization': `Bearer ${RESEND_API_KEY}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      from: process.env.RESEND_FROM || 'AuraPlayer <noreply@mosri-real.ir>',
      to: [to],
      subject: titles[type] || 'AuraPlayer Verification',
      html: getEmailTemplate(code, type),
    }),
  });

  if (!res.ok) {
    const err = await res.json();
    throw new Error(`Resend error: ${err.message || res.status}`);
  }
}

module.exports = { generateCode, saveCode, verifyCode, sendEmail };
