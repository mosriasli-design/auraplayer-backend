const { Pool } = require('pg');
require('dotenv').config();

// Railway یه DATABASE_URL کامل میده، لوکال از متغیرهای جداگانه استفاده می‌کنه
const pool = process.env.DATABASE_URL
  ? new Pool({
      connectionString: process.env.DATABASE_URL,
      ssl: { rejectUnauthorized: false }, // برای Railway ضروریه
    })
  : new Pool({
      host:     process.env.DB_HOST     || 'localhost',
      port:     process.env.DB_PORT     || 5432,
      database: process.env.DB_NAME     || 'auraplayer',
      user:     process.env.DB_USER     || 'postgres',
      password: process.env.DB_PASSWORD || '1234',
    });

pool.on('connect', () => console.log('PostgreSQL connected'));
pool.on('error',   (err) => console.error('PostgreSQL error:', err.message));

module.exports = pool;
