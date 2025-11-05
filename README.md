# Custom OAuth 2.0 System

A complete OAuth 2.0 Authorization Server implementation with multiple client applications demonstrating third-party authentication.

## 🏗️ Project Structure

```
├── server/          # OAuth 2.0 Authorization Server (Node.js + Express)
├── client/          # Main Angular Client App (Port 4200)  
├── remote/client/   # Remote Demo Angular App (Port 4201)
└── README.md        # This file
```

## 🚀 Quick Start

### Prerequisites
- Node.js (v14 or higher)
- npm or yarn
- Angular CLI

### 1. Start OAuth Server
```bash
cd server
npm install
node index.js
# Server runs on http://localhost:1000
```

### 2. Start Main Angular App
```bash
cd client
npm install
ng serve
# App runs on http://localhost:4200
```

### 3. Start Remote Demo App  
```bash
cd remote/client
npm install
ng serve --port 4201
# App runs on http://localhost:4201
```

## 🔐 OAuth 2.0 Flow

1. **Authorization Request**: Client apps redirect users to OAuth server
2. **User Authentication**: Users log in on the authorization server
3. **Authorization Grant**: Server redirects back with authorization code
4. **Access Token**: Client exchanges code for access token
5. **Protected Resources**: Client accesses user data with token

## 📱 Demo Applications

### Main App (localhost:4200)
- Primary OAuth client application
- Client ID: `main-app`
- Demonstrates complete OAuth integration

### Remote Demo App (localhost:4201)  
- Third-party OAuth client application
- Client ID: `remote-app`
- Shows multi-client OAuth ecosystem

## 🛠️ OAuth Server Endpoints

- `GET /oauth/authorize` - Authorization endpoint
- `POST /oauth/token` - Token exchange endpoint  
- `GET /api/user/profile` - Protected user profile endpoint

## 🔧 Configuration

### Client Registration
OAuth clients are configured in `server/data/oauth-clients.json`:

```json
[
  {
    "client_id": "main-app",
    "client_secret": "main-app-secret-2024", 
    "redirect_uris": ["http://localhost:4200/callback"],
    "name": "CustomAuth Main App"
  },
  {
    "client_id": "remote-app",
    "client_secret": "remote-app-secret-2024",
    "redirect_uris": ["http://localhost:4201/callback"], 
    "name": "Remote Demo App"
  }
]
```

## 🧪 Testing the OAuth Flow

1. Visit either Angular app (4200 or 4201)
2. Click "Start OAuth Login"  
3. You'll be redirected to the authorization server
4. Log in with demo credentials
5. Grant permission to the client app
6. You'll be redirected back with access token
7. View your profile data fetched via OAuth

## 📋 Features

- ✅ Complete OAuth 2.0 Authorization Code flow
- ✅ Multiple client application support  
- ✅ JWT-based access tokens
- ✅ User authentication and authorization
- ✅ CORS enabled for cross-origin requests
- ✅ Secure token exchange
- ✅ State parameter for CSRF protection

## 🔒 Security Features

- bcrypt password hashing
- JWT token signatures
- State parameter validation
- Client credentials validation  
- Redirect URI validation
- Token expiration (1 hour)

## 🛠️ Technologies Used

**Backend:**
- Node.js + Express
- JWT for tokens
- bcrypt for password hashing
- File-based JSON storage

**Frontend:**  
- Angular 20+ 
- TypeScript
- RxJS for reactive programming
- Angular HTTP Client

## 📝 Development Notes

This is a complete OAuth 2.0 implementation built from scratch for educational and demonstration purposes. In production, consider using established OAuth providers or libraries with additional security features.