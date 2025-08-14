// ===================================
// 4. Passport Configuration (config/passport.js)
// ===================================

const passport = require('passport');
const LocalStrategy = require('passport-local').Strategy;
const GoogleStrategy = require('passport-google-oauth20').Strategy;
const FacebookStrategy = require('passport-facebook').Strategy;
const JwtStrategy = require('passport-jwt').Strategy;
const ExtractJwt = require('passport-jwt').ExtractJwt;
const bcrypt = require('bcryptjs');
const pool = require('./database');

// Local Strategy (Email + Password)
passport.use(new LocalStrategy(
  {
    usernameField: 'email',
    passwordField: 'password'
  },
  async (email, password, done) => {
    try {
      const result = await pool.query(
        'SELECT * FROM users WHERE email = $1 AND is_active = true',
        [email.toLowerCase()]
      );
      
      const user = result.rows[0];
      if (!user) {
        return done(null, false, { message: 'Invalid credentials' });
      }
      
      const isMatch = await bcrypt.compare(password, user.password_hash);
      if (!isMatch) {
        return done(null, false, { message: 'Invalid credentials' });
      }
      
      return done(null, user);
    } catch (error) {
      return done(error);
    }
  }
));

// JWT Strategy
passport.use(new JwtStrategy(
  {
    jwtFromRequest: ExtractJwt.fromAuthHeaderAsBearerToken(),
    secretOrKey: process.env.JWT_SECRET
  },
  async (payload, done) => {
    try {
      const result = await pool.query(
        'SELECT id, username, email, full_name, avatar_url, is_active FROM users WHERE id = $1',
        [payload.sub]
      );
      
      const user = result.rows[0];
      if (user && user.is_active) {
        return done(null, user);
      }
      return done(null, false);
    } catch (error) {
      return done(error, false);
    }
  }
));

// Google OAuth Strategy
passport.use(new GoogleStrategy(
  {
    clientID: process.env.GOOGLE_CLIENT_ID,
    clientSecret: process.env.GOOGLE_CLIENT_SECRET,
    callbackURL: `${process.env.SERVER_URL}/api/auth/google/callback`
  },
  async (accessToken, refreshToken, profile, done) => {
    try {
      // Check if user already exists
      let result = await pool.query(
        'SELECT * FROM users WHERE email = $1',
        [profile.emails[0].value]
      );
      
      if (result.rows.length > 0) {
        // User exists, update Google ID if needed
        const user = result.rows[0];
        if (!user.google_id) {
          await pool.query(
            'UPDATE users SET google_id = $1 WHERE id = $2',
            [profile.id, user.id]
          );
        }
        return done(null, user);
      }
      
      // Create new user
      const username = profile.emails[0].value.split('@')[0] + '_' + Date.now();
      result = await pool.query(`
        INSERT INTO users (username, email, full_name, avatar_url, google_id, is_email_verified) 
        VALUES ($1, $2, $3, $4, $5, true) 
        RETURNING *`,
        [
          username,
          profile.emails[0].value,
          profile.displayName,
          profile.photos[0]?.value,
          profile.id
        ]
      );
      
      const newUser = result.rows[0];
      
      // Create default settings
      await pool.query(
        'INSERT INTO user_settings (user_id) VALUES ($1)',
        [newUser.id]
      );
      
      return done(null, newUser);
    } catch (error) {
      return done(error, null);
    }
  }
));

// Facebook OAuth Strategy
passport.use(new FacebookStrategy(
  {
    clientID: process.env.FACEBOOK_APP_ID,
    clientSecret: process.env.FACEBOOK_APP_SECRET,
    callbackURL: `${process.env.SERVER_URL}/api/auth/facebook/callback`,
    profileFields: ['id', 'emails', 'name', 'picture.type(large)']
  },
  async (accessToken, refreshToken, profile, done) => {
    try {
      const email = profile.emails?.[0]?.value;
      if (!email) {
        return done(new Error('No email provided by Facebook'), null);
      }
      
      // Check if user exists
      let result = await pool.query(
        'SELECT * FROM users WHERE email = $1',
        [email]
      );
      
      if (result.rows.length > 0) {
        const user = result.rows[0];
        if (!user.facebook_id) {
          await pool.query(
            'UPDATE users SET facebook_id = $1 WHERE id = $2',
            [profile.id, user.id]
          );
        }
        return done(null, user);
      }
      
      // Create new user
      const username = email.split('@')[0] + '_' + Date.now();
      result = await pool.query(`
        INSERT INTO users (username, email, full_name, avatar_url, facebook_id, is_email_verified) 
        VALUES ($1, $2, $3, $4, $5, true) 
        RETURNING *`,
        [
          username,
          email,
          `${profile.name.givenName} ${profile.name.familyName}`,
          profile.photos[0]?.value,
          profile.id
        ]
      );
      
      const newUser = result.rows[0];
      
      // Create default settings
      await pool.query(
        'INSERT INTO user_settings (user_id) VALUES ($1)',
        [newUser.id]
      );
      
      return done(null, newUser);
    } catch (error) {
      return done(error, null);
    }
  }
));