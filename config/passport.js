const passport = require('passport');
const GoogleStrategy = require('passport-google-oauth20').Strategy;
const db = require('./db');

passport.use(new GoogleStrategy({
    clientID: process.env.GOOGLE_CLIENT_ID,
    clientSecret: process.env.GOOGLE_CLIENT_SECRET,
    callbackURL: process.env.GOOGLE_CALLBACK_URL
  },
  async (accessToken, refreshToken, profile, done) => {
    try {
        const googleId = profile.id;
        const email = profile.emails[0].value;
        const name = profile.displayName;

        // 1. Cari user berdasarkan google_id
        const [rows] = await db.query('SELECT * FROM users WHERE google_id = ?', [googleId]);
        
        if (rows.length > 0) {
            return done(null, rows[0]);
        }

        // 2. Jika tidak ada google_id, cari berdasarkan email (untuk menyatukan akun)
        const [emailRows] = await db.query('SELECT * FROM users WHERE email = ?', [email]);
        
        if (emailRows.length > 0) {
            // Update google_id untuk user yang sudah ada
            await db.query('UPDATE users SET google_id = ? WHERE email = ?', [googleId, email]);
            const [updatedRows] = await db.query('SELECT * FROM users WHERE email = ?', [email]);
            return done(null, updatedRows[0]);
        }

        // 3. Jika benar-benar baru, buat user baru
        const [result] = await db.query(
            'INSERT INTO users (name, email, google_id) VALUES (?, ?, ?)',
            [name, email, googleId]
        );
        
        const [newUserRows] = await db.query('SELECT * FROM users WHERE id = ?', [result.insertId]);
        return done(null, newUserRows[0]);

    } catch (error) {
        return done(error, null);
    }
  }
));

passport.serializeUser((user, done) => {
  done(null, user.id);
});

passport.deserializeUser(async (id, done) => {
  try {
    const [rows] = await db.query('SELECT * FROM users WHERE id = ?', [id]);
    done(null, rows[0]);
  } catch (error) {
    done(error, null);
  }
});

module.exports = passport;
