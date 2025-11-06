
const express = require("express");
const cors = require("cors");
const jwt = require("jsonwebtoken");
const bcrypt = require("bcryptjs");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const userUtils = require("./utils/userUtils");

// PKCE Helper Functions
function base64URLEncode(str) {
  return str.toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=/g, '');
}

function sha256(buffer) {
  return crypto.createHash('sha256').update(buffer).digest();
}

function verifyCodeChallenge(verifier, challenge, method = 'S256') {
  if (method === 'S256') {
    const hash = sha256(verifier);
    const encoded = base64URLEncode(hash);
    return encoded === challenge;
  } else if (method === 'plain') {
    return verifier === challenge;
  }
  return false;
}

const app = express();
app.use(cors());
app.use(express.json({ limit: "500000000mb" }));
app.use(express.urlencoded({ limit: "500000000mb" }));

// JWT Secret - in production, use environment variable
const JWT_SECRET = process.env.JWT_SECRET || "your-super-secret-jwt-key-change-this-in-production";

// OAuth Data Files
const oauthDataDir = path.join(__dirname, 'data');
const clientsFile = path.join(oauthDataDir, 'oauth-clients.json');
const authCodesFile = path.join(oauthDataDir, 'auth-codes.json');
const accessTokensFile = path.join(oauthDataDir, 'access-tokens.json');

// Initialize OAuth data files
const initializeOAuthFile = (filePath, defaultData) => {
  if (!fs.existsSync(filePath)) {
    fs.writeFileSync(filePath, JSON.stringify(defaultData, null, 2));
  }
};

// Initialize OAuth clients (multiple applications)
initializeOAuthFile(clientsFile, [
  {
    client_id: 'main-app',
    client_secret: 'main-app-secret-2024',
    redirect_uris: ['http://localhost:4200/callback'],
    name: 'CustomAuth Main App',
    description: 'Primary CustomAuth application'
  },
  {
    client_id: 'remote-app',
    client_secret: 'remote-app-secret-2024',
    redirect_uris: ['http://localhost:4201/callback'],
    name: 'Remote Demo App',
    description: 'Third-party application using CustomAuth OAuth'
  }
]);

initializeOAuthFile(authCodesFile, []);
initializeOAuthFile(accessTokensFile, []);

// Helper functions for OAuth data
const readOAuthFile = (filePath) => {
  try {
    return JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch (error) {
    console.error(`Error reading ${filePath}:`, error);
    return [];
  }
};

const writeOAuthFile = (filePath, data) => {
  try {
    fs.writeFileSync(filePath, JSON.stringify(data, null, 2));
  } catch (error) {
    console.error(`Error writing ${filePath}:`, error);
  }
};

// Middleware to verify JWT token
function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1]; // Bearer TOKEN

  if (!token) {
    return res.status(401).json({ message: 'Access token required' });
  }

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) {
      return res.status(403).json({ message: 'Invalid or expired token' });
    }
    req.user = user;
    next();
  });
}

app.get("/", function (req, res) {
  res.send("Custom Auth Server - Ready!");
});

var server = app.listen(process.env.PORT || 1000, function () {
  console.log("Server is running on port", process.env.PORT || 1000);
});

const allowedOrigins = [
  /^http:\/\/localhost:4200(\/.*)?$/,
  /^http:\/\/localhost:3000(\/.*)?$/,
  /^http:\/\/localhost:61799(\/.*)?$/,
];

// app.use((req, res, next) => {
//   const origin = req.headers.origin || req.headers.referer || '';
//   // Allow if no origin header (e.g., direct server/server or browser GET)
//   if (!origin || allowedOrigins.some(pattern => pattern.test(origin))) {
//     next();
//   } else {
//     res.status(403).send('Forbidden');
//   }
// });

// Register new user
app.post("/auth/register", async function (req, res) {
  try {
    const { email, password, name } = req.body;

    // Basic validation
    if (!email || !password || !name) {
      return res.status(400).json({ 
        message: 'Email, password, and name are required' 
      });
    }

    // Check password strength (basic)
    if (password.length < 6) {
      return res.status(400).json({ 
        message: 'Password must be at least 6 characters long' 
      });
    }

    // Hash password
    const saltRounds = 10;
    const hashedPassword = await bcrypt.hash(password, saltRounds);

    // Add user
    const newUser = userUtils.addUser({
      email: email.toLowerCase(),
      password: hashedPassword,
      name
    });

    // Generate JWT token
    const token = jwt.sign(
      { 
        id: newUser.id, 
        email: newUser.email,
        name: newUser.name
      },
      JWT_SECRET,
      { expiresIn: '24h' }
    );

    res.status(201).json({
      message: 'User registered successfully',
      user: newUser,
      token
    });

  } catch (error) {
    console.error('Registration error:', error);
    if (error.message === 'User with this email already exists') {
      return res.status(409).json({ message: error.message });
    }
    res.status(500).json({ message: 'Internal server error' });
  }
});

// Login user
app.post("/auth/login", async function (req, res) {
  try {
    const { email, password } = req.body;

    // Basic validation
    if (!email || !password) {
      return res.status(400).json({ 
        message: 'Email and password are required' 
      });
    }

    // Find user
    const user = userUtils.findUserByEmail(email.toLowerCase());
    if (!user) {
      return res.status(401).json({ message: 'Invalid credentials' });
    }

    // Check password
    const passwordMatch = await bcrypt.compare(password, user.password);
    if (!passwordMatch) {
      return res.status(401).json({ message: 'Invalid credentials' });
    }

    // Generate JWT token
    const token = jwt.sign(
      { 
        id: user.id, 
        email: user.email,
        name: user.name
      },
      JWT_SECRET,
      { expiresIn: '24h' }
    );

    res.status(200).json({
      message: 'Login successful',
      user: {
        id: user.id,
        email: user.email,
        name: user.name,
        createdAt: user.createdAt
      },
      token
    });

  } catch (error) {
    console.error('Login error:', error);
    res.status(500).json({ message: 'Internal server error' });
  }
});

// Get current user profile (protected route)
app.get("/auth/profile", authenticateToken, function (req, res) {
  try {
    const user = userUtils.findUserById(req.user.id);
    if (!user) {
      return res.status(404).json({ message: 'User not found' });
    }

    res.status(200).json({
      user: {
        id: user.id,
        email: user.email,
        name: user.name,
        createdAt: user.createdAt,
        updatedAt: user.updatedAt
      }
    });
  } catch (error) {
    console.error('Profile error:', error);
    res.status(500).json({ message: 'Internal server error' });
  }
});

// Update user profile (protected route)
app.put("/auth/profile", authenticateToken, function (req, res) {
  try {
    const { name } = req.body;
    
    if (!name) {
      return res.status(400).json({ message: 'Name is required' });
    }

    const updatedUser = userUtils.updateUser(req.user.id, { name });

    res.status(200).json({
      message: 'Profile updated successfully',
      user: updatedUser
    });
  } catch (error) {
    console.error('Profile update error:', error);
    res.status(500).json({ message: 'Internal server error' });
  }
});

// Refresh token (protected route)
app.post("/auth/refresh", authenticateToken, function (req, res) {
  try {
    // Generate new token
    const token = jwt.sign(
      { 
        id: req.user.id, 
        email: req.user.email,
        name: req.user.name
      },
      JWT_SECRET,
      { expiresIn: '24h' }
    );

    res.status(200).json({
      message: 'Token refreshed successfully',
      token
    });
  } catch (error) {
    console.error('Token refresh error:', error);
    res.status(500).json({ message: 'Internal server error' });
  }
});

// Logout (client-side token removal, but we can blacklist tokens if needed)
app.post("/auth/logout", authenticateToken, function (req, res) {
  // In a more sophisticated setup, you might want to blacklist the token
  res.status(200).json({ message: 'Logout successful' });
});

// Get all users (protected route - admin only, for testing purposes)
app.get("/auth/users", authenticateToken, function (req, res) {
  try {
    const users = userUtils.getUsers().map(user => ({
      id: user.id,
      email: user.email,
      name: user.name,
      createdAt: user.createdAt
    }));

    res.status(200).json({ users });
  } catch (error) {
    console.error('Get users error:', error);
    res.status(500).json({ message: 'Internal server error' });
  }
});

// ===========================================
// OAUTH 2.0 AUTHORIZATION SERVER ENDPOINTS
// ===========================================

// Step 1: OAuth Authorization Endpoint
app.get("/oauth/authorize", function (req, res) {
  const { client_id, redirect_uri, response_type, scope, state, code_challenge, code_challenge_method } = req.query;
  
  // Validate required parameters
  if (!client_id || !redirect_uri || !response_type || !state) {
    return res.status(400).json({ 
      error: 'invalid_request',
      error_description: 'Missing required parameters'
    });
  }
  
  // Validate client
  const clients = readOAuthFile(clientsFile);
  const client = clients.find(c => c.client_id === client_id);
  
  if (!client) {
    return res.status(400).json({ 
      error: 'invalid_client',
      error_description: 'Unknown client_id'
    });
  }
  
  // Validate redirect URI
  if (!client.redirect_uris.includes(redirect_uri)) {
    return res.status(400).json({ 
      error: 'invalid_redirect_uri',
      error_description: 'Redirect URI not registered for this client'
    });
  }
  
  // Only support authorization code flow
  if (response_type !== 'code') {
    return res.status(400).json({ 
      error: 'unsupported_response_type',
      error_description: 'Only authorization_code flow is supported'
    });
  }

  // PKCE validation for public clients
  if (client.type === 'public' && !code_challenge) {
    return res.status(400).json({ 
      error: 'invalid_request',
      error_description: 'PKCE code_challenge is required for public clients'
    });
  }

  // Validate PKCE method if provided
  if (code_challenge && code_challenge_method && !['S256', 'plain'].includes(code_challenge_method)) {
    return res.status(400).json({ 
      error: 'invalid_request',
      error_description: 'Unsupported code_challenge_method. Only S256 and plain are supported'
    });
  }
  
  // Return authorization URL for client to redirect user
  let authUrl = `http://localhost:1000/oauth/login?client_id=${client_id}&redirect_uri=${encodeURIComponent(redirect_uri)}&state=${state}&scope=${scope || 'read'}`;
  
  // Add PKCE parameters to auth URL if present
  if (code_challenge) {
    authUrl += `&code_challenge=${encodeURIComponent(code_challenge)}`;
    if (code_challenge_method) {
      authUrl += `&code_challenge_method=${code_challenge_method}`;
    }
  }
  
  res.json({
    authorization_url: authUrl,
    client_name: client.name,
    client_description: client.description,
    requested_scope: scope || 'read',
    pkce_required: client.type === 'public'
  });
});

// OAuth Login Page (Authorization UI)
app.get("/oauth/login", function (req, res) {
  const { client_id, redirect_uri, state, scope, code_challenge, code_challenge_method } = req.query;
  
  const clients = readOAuthFile(clientsFile);
  const client = clients.find(c => c.client_id === client_id);
  
  if (!client) {
    return res.status(400).send('Invalid client');
  }
  
  res.send(`
    <!DOCTYPE html>
    <html>
    <head>
      <title>CustomAuth - Authorize ${client.name}</title>
      <meta name="viewport" content="width=device-width, initial-scale=1">
      <style>
        body { 
          font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; 
          background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
          margin: 0; padding: 20px; min-height: 100vh; display: flex; align-items: center; justify-content: center;
        }
        .container { 
          background: white; max-width: 400px; width: 100%; padding: 2rem; 
          border-radius: 10px; box-shadow: 0 10px 25px rgba(0,0,0,0.1);
        }
        .client-info { 
          background: #f8f9fa; padding: 1.5rem; border-radius: 8px; 
          margin-bottom: 1.5rem; border-left: 4px solid #007bff;
        }
        .client-info h3 { margin: 0 0 0.5rem 0; color: #333; font-size: 1.2rem; }
        .client-info p { margin: 0; color: #666; line-height: 1.4; }
        .scope-info { background: #e8f5e8; padding: 1rem; border-radius: 6px; margin-bottom: 1rem; }
        .form-group { margin-bottom: 1rem; }
        label { display: block; margin-bottom: 0.5rem; color: #333; font-weight: 500; }
        input { 
          width: 100%; padding: 12px; border: 2px solid #e1e5e9; border-radius: 6px; 
          font-size: 1rem; transition: border-color 0.3s; box-sizing: border-box;
        }
        input:focus { outline: none; border-color: #007bff; box-shadow: 0 0 0 3px rgba(0, 123, 255, 0.1); }
        button { 
          width: 100%; padding: 12px; background: #007bff; color: white; 
          border: none; border-radius: 6px; font-size: 1rem; font-weight: 600;
          cursor: pointer; transition: background-color 0.3s;
        }
        button:hover { background: #0056b3; }
        button:disabled { background: #6c757d; cursor: not-allowed; }
        .error { color: #dc3545; margin-top: 0.5rem; font-size: 0.9rem; }
        .oauth-flow { margin-top: 1.5rem; font-size: 0.85rem; color: #666; }
        .loading { display: none; text-align: center; }
        .spinner { 
          border: 3px solid #f3f3f3; border-top: 3px solid #007bff; border-radius: 50%; 
          width: 30px; height: 30px; animation: spin 1s linear infinite; margin: 10px auto;
        }
        @keyframes spin { 0% { transform: rotate(0deg); } 100% { transform: rotate(360deg); } }
      </style>
    </head>
    <body>
      <div class="container">
        <div class="client-info">
          <h3>🔐 ${client.name}</h3>
          <p>${client.description}</p>
        </div>
        
        <div class="scope-info">
          <strong>📋 Permissions Requested:</strong><br>
          • Read your basic profile information<br>
          • Access your email address
        </div>
        
        <form id="loginForm">
          <div class="form-group">
            <label for="email">📧 Email Address</label>
            <input type="email" id="email" placeholder="Enter your email" required />
          </div>
          <div class="form-group">
            <label for="password">🔒 Password</label>
            <input type="password" id="password" placeholder="Enter your password" required />
          </div>
          <button type="submit">Authorize & Continue</button>
          <div class="error" id="error" style="display: none;"></div>
        </form>
        
        <div class="loading" id="loading">
          <div class="spinner"></div>
          <p>Authorizing application...</p>
        </div>
        
        <div class="oauth-flow">
          <strong>🔄 OAuth 2.0 Flow:</strong><br>
          You're authorizing "${client.name}" to access your CustomAuth account. 
          You'll be redirected back to the application after authorization.
        </div>
      </div>
      
      <script>
        document.getElementById('loginForm').onsubmit = async (e) => {
          e.preventDefault();
          const email = document.getElementById('email').value;
          const password = document.getElementById('password').value;
          const errorDiv = document.getElementById('error');
          const loadingDiv = document.getElementById('loading');
          const form = document.getElementById('loginForm');
          
          // Show loading, hide form
          form.style.display = 'none';
          loadingDiv.style.display = 'block';
          errorDiv.style.display = 'none';
          
          try {
            const response = await fetch('/oauth/authenticate', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({
                email, password,
                client_id: '${client_id}',
                redirect_uri: '${redirect_uri}',
                state: '${state}',
                scope: '${scope || 'read'}'
              })
            });
            
            const data = await response.json();
            
            if (data.redirect_url) {
              window.location.href = data.redirect_url;
            } else {
              throw new Error(data.error_description || data.error || 'Authentication failed');
            }
          } catch (error) {
            loadingDiv.style.display = 'none';
            form.style.display = 'block';
            errorDiv.textContent = error.message;
            errorDiv.style.display = 'block';
          }
        };
      </script>
    </body>
    </html>
  `);
});

// Step 2: Handle OAuth Authentication & Generate Authorization Code
app.post("/oauth/authenticate", async function (req, res) {
  try {
    const { email, password, client_id, redirect_uri, state, scope, code_challenge, code_challenge_method } = req.body;
    
    // Validate client
    const clients = readOAuthFile(clientsFile);
    const client = clients.find(c => c.client_id === client_id);
    
    if (!client) {
      return res.status(400).json({ 
        error: 'invalid_client',
        error_description: 'Unknown client'
      });
    }
    
    // Find user (using existing userUtils)
    const userUtils = require("./utils/userUtils");
    const user = userUtils.findUserByEmail(email.toLowerCase());
    
    if (!user) {
      return res.status(401).json({ 
        error: 'invalid_credentials',
        error_description: 'Invalid email or password'
      });
    }
    
    // Check password
    const passwordMatch = await bcrypt.compare(password, user.password);
    if (!passwordMatch) {
      return res.status(401).json({ 
        error: 'invalid_credentials',
        error_description: 'Invalid email or password'
      });
    }
    
    // Generate authorization code
    const authCode = crypto.randomBytes(32).toString('hex');
    const authCodes = readOAuthFile(authCodesFile);
    
    // Clean up expired codes
    const now = Date.now();
    const validCodes = authCodes.filter(ac => ac.expires_at > now);
    
    const authCodeEntry = {
      code: authCode,
      client_id,
      user_id: user.id,
      redirect_uri,
      scope: scope || 'read',
      expires_at: now + (10 * 60 * 1000), // 10 minutes
      used: false,
      created_at: now
    };

    // Add PKCE parameters if present
    if (code_challenge) {
      authCodeEntry.code_challenge = code_challenge;
      authCodeEntry.code_challenge_method = code_challenge_method || 'S256';
    }

    validCodes.push(authCodeEntry);
    
    writeOAuthFile(authCodesFile, validCodes);
    
    // Redirect with authorization code
    const separator = redirect_uri.includes('?') ? '&' : '?';
    const redirectUrl = `${redirect_uri}${separator}code=${authCode}&state=${state}`;
    
    res.json({ redirect_url: redirectUrl });
    
  } catch (error) {
    console.error('OAuth authentication error:', error);
    res.status(500).json({ 
      error: 'server_error',
      error_description: 'Internal server error'
    });
  }
});

// Step 3: Token Endpoint - Exchange Authorization Code for Access Token
app.post("/oauth/token", function (req, res) {
  try {
    const { grant_type, code, client_id, client_secret, redirect_uri, code_verifier } = req.body;
    
    // Validate grant type
    if (grant_type !== 'authorization_code') {
      return res.status(400).json({ 
        error: 'unsupported_grant_type',
        error_description: 'Only authorization_code grant type is supported'
      });
    }
    
    // Validate client credentials
    const clients = readOAuthFile(clientsFile);
    const client = clients.find(c => c.client_id === client_id);
    
    if (!client) {
      return res.status(401).json({ 
        error: 'invalid_client',
        error_description: 'Invalid client_id'
      });
    }

    // For confidential clients, validate client_secret
    if (client.type === 'confidential') {
      if (!client_secret || client.client_secret !== client_secret) {
        return res.status(401).json({ 
          error: 'invalid_client',
          error_description: 'Invalid client credentials'
        });
      }
    }
    
    // For public clients, PKCE must be used
    if (client.type === 'public' && !authCodeData.code_challenge) {
      return res.status(400).json({ 
        error: 'invalid_grant',
        error_description: 'PKCE is required for public clients'
      });
    }
    
    // Find and validate authorization code
    const authCodes = readOAuthFile(authCodesFile);
    const authCodeIndex = authCodes.findIndex(ac => 
      ac.code === code && 
      ac.client_id === client_id && 
      ac.redirect_uri === redirect_uri &&
      !ac.used &&
      ac.expires_at > Date.now()
    );
    
    if (authCodeIndex === -1) {
      return res.status(400).json({ 
        error: 'invalid_grant',
        error_description: 'Invalid, expired, or already used authorization code'
      });
    }
    
    const authCodeData = authCodes[authCodeIndex];
    
    // PKCE verification if code_challenge was used
    if (authCodeData.code_challenge) {
      if (!code_verifier) {
        return res.status(400).json({ 
          error: 'invalid_request',
          error_description: 'code_verifier is required when PKCE was used'
        });
      }
      
      const isValidPKCE = verifyCodeChallenge(
        code_verifier, 
        authCodeData.code_challenge, 
        authCodeData.code_challenge_method
      );
      
      if (!isValidPKCE) {
        return res.status(400).json({ 
          error: 'invalid_grant',
          error_description: 'PKCE verification failed'
        });
      }
    }
    
    // Mark authorization code as used
    authCodes[authCodeIndex].used = true;
    authCodes[authCodeIndex].used_at = Date.now();
    writeOAuthFile(authCodesFile, authCodes);
    
    // Generate access token with user and client info
    const accessToken = jwt.sign(
      { 
        user_id: authCodeData.user_id,
        client_id: client_id,
        scope: authCodeData.scope,
        type: 'access_token'
      },
      JWT_SECRET,
      { expiresIn: '1h', issuer: 'CustomAuth-Server' }
    );
    
    const refreshToken = crypto.randomBytes(32).toString('hex');
    
    // Store access token info
    const accessTokens = readOAuthFile(accessTokensFile);
    const tokenExpiry = Date.now() + (60 * 60 * 1000); // 1 hour
    
    accessTokens.push({
      access_token: accessToken,
      refresh_token: refreshToken,
      user_id: authCodeData.user_id,
      client_id: client_id,
      scope: authCodeData.scope,
      expires_at: tokenExpiry,
      created_at: Date.now()
    });
    
    writeOAuthFile(accessTokensFile, accessTokens);
    
    res.json({
      access_token: accessToken,
      token_type: 'Bearer',
      expires_in: 3600,
      refresh_token: refreshToken,
      scope: authCodeData.scope
    });
    
  } catch (error) {
    console.error('Token exchange error:', error);
    res.status(500).json({ 
      error: 'server_error',
      error_description: 'Internal server error'
    });
  }
});

// Protected Resource Endpoint - User Profile (OAuth)
app.get("/api/user/profile", function (req, res) {
  try {
    const authHeader = req.headers.authorization;
    
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return res.status(401).json({ 
        error: 'invalid_token',
        error_description: 'Missing or invalid authorization header'
      });
    }
    
    const token = authHeader.substring(7);
    
    // Verify JWT token
    const decoded = jwt.verify(token, JWT_SECRET);
    
    if (decoded.type !== 'access_token') {
      return res.status(401).json({ 
        error: 'invalid_token',
        error_description: 'Invalid token type'
      });
    }
    
    // Get user info
    const userUtils = require("./utils/userUtils");
    const user = userUtils.findUserById(decoded.user_id);
    
    if (!user) {
      return res.status(401).json({ 
        error: 'invalid_token',
        error_description: 'User not found'
      });
    }
    
    // Return user profile (scope-based filtering could be added here)
    res.json({
      id: user.id,
      email: user.email,
      name: user.name,
      created_at: user.createdAt,
      scope: decoded.scope,
      client_id: decoded.client_id
    });
    
  } catch (error) {
    if (error.name === 'JsonWebTokenError' || error.name === 'TokenExpiredError') {
      return res.status(401).json({ 
        error: 'invalid_token',
        error_description: 'Token is invalid or expired'
      });
    }
    
    console.error('Profile endpoint error:', error);
    res.status(500).json({ 
      error: 'server_error',
      error_description: 'Internal server error'
    });
  }
});

// OAuth Client Information Endpoint
app.get("/oauth/clients", function (req, res) {
  const clients = readOAuthFile(clientsFile);
  const publicClients = clients.map(c => ({
    client_id: c.client_id,
    name: c.name,
    description: c.description
  }));
  
  res.json({ clients: publicClients });
});

/////DO NOT CHANGE ABOVE THIS LINE/////
/////====================================================================================================================================/////
/////====================================================================================================================================/////
/////====================================================================================================================================/////
//------------------------------------------------------------------------------------------------------------------------------------------->
