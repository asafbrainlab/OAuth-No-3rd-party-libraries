const fs = require('fs');
const path = require('path');

const USERS_FILE = path.join(__dirname, '../data/users.json');

// Ensure the users.json file exists
function ensureUsersFile() {
  if (!fs.existsSync(USERS_FILE)) {
    fs.writeFileSync(USERS_FILE, JSON.stringify([], null, 2));
  }
}

// Read all users from JSON file
function getUsers() {
  try {
    ensureUsersFile();
    const data = fs.readFileSync(USERS_FILE, 'utf8');
    return JSON.parse(data);
  } catch (error) {
    console.error('Error reading users file:', error);
    return [];
  }
}

// Save users to JSON file
function saveUsers(users) {
  try {
    fs.writeFileSync(USERS_FILE, JSON.stringify(users, null, 2));
    return true;
  } catch (error) {
    console.error('Error saving users file:', error);
    return false;
  }
}

// Find user by email
function findUserByEmail(email) {
  const users = getUsers();
  return users.find(user => user.email === email);
}

// Find user by ID
function findUserById(id) {
  const users = getUsers();
  return users.find(user => user.id === id);
}

// Add new user
function addUser(userData) {
  const users = getUsers();
  
  // Check if user already exists
  if (findUserByEmail(userData.email)) {
    throw new Error('User with this email already exists');
  }
  
  // Generate unique ID
  const id = Date.now().toString() + Math.random().toString(36).substr(2, 9);
  
  const newUser = {
    id,
    email: userData.email,
    password: userData.password, // Should be hashed before calling this function
    name: userData.name,
    createdAt: new Date().toISOString()
  };
  
  users.push(newUser);
  
  if (saveUsers(users)) {
    return { ...newUser, password: undefined }; // Return user without password
  } else {
    throw new Error('Failed to save user');
  }
}

// Update user
function updateUser(id, updates) {
  const users = getUsers();
  const userIndex = users.findIndex(user => user.id === id);
  
  if (userIndex === -1) {
    throw new Error('User not found');
  }
  
  users[userIndex] = { ...users[userIndex], ...updates, updatedAt: new Date().toISOString() };
  
  if (saveUsers(users)) {
    return { ...users[userIndex], password: undefined }; // Return user without password
  } else {
    throw new Error('Failed to update user');
  }
}

// Delete user
function deleteUser(id) {
  const users = getUsers();
  const userIndex = users.findIndex(user => user.id === id);
  
  if (userIndex === -1) {
    throw new Error('User not found');
  }
  
  users.splice(userIndex, 1);
  
  if (saveUsers(users)) {
    return true;
  } else {
    throw new Error('Failed to delete user');
  }
}

module.exports = {
  getUsers,
  saveUsers,
  findUserByEmail,
  findUserById,
  addUser,
  updateUser,
  deleteUser
};