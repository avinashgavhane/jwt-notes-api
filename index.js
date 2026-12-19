require('dotenv').config();
const express = require('express');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const { authenticateToken, JWT_SECRET } = require('./middleware/auth');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json({ limit: '10kb' }));

// In-memory users and notes stores
const users = [];
let notes = [];
let nextNoteId = 1;

/**
 * @route POST /auth/register
 * @description Registers a new user and hashes their password.
 */
app.post('/auth/register', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password || typeof username !== 'string' || typeof password !== 'string') {
    return res.status(400).json({ error: 'Valid username and password are required' });
  }

  const cleanUsername = username.trim();
  if (users.some((u) => u.username === cleanUsername)) {
    return res.status(409).json({ error: 'Username already exists' });
  }

  const hashedPassword = await bcrypt.hash(password, 10);
  const newUser = { id: users.length + 1, username: cleanUsername, password: hashedPassword };
  users.push(newUser);

  res.status(201).json({ message: 'User registered successfully', userId: newUser.id });
});

/**
 * @route POST /auth/login
 * @description Authenticates a user and returns a signed JWT token.
 */
app.post('/auth/login', async (req, res) => {
  const { username, password } = req.body;
  const user = users.find((u) => u.username === username);

  if (!user || !(await bcrypt.compare(password, user.password))) {
    return res.status(401).json({ error: 'Invalid username or password' });
  }

  const token = jwt.sign(
    { userId: user.id, username: user.username },
    JWT_SECRET,
    { expiresIn: process.env.JWT_EXPIRES_IN || '1h' }
  );

  res.status(200).json({ token });
});

/**
 * @route GET /notes
 * @description Protected route: retrieves notes belonging to the authenticated user.
 */
app.get('/notes', authenticateToken, (req, res) => {
  const userNotes = notes.filter((n) => n.userId === req.user.userId);
  res.status(200).json(userNotes);
});

/**
 * @route POST /notes
 * @description Protected route: creates a new note for the authenticated user.
 */
app.post('/notes', authenticateToken, (req, res) => {
  const { title, content } = req.body;
  if (!title || !content) {
    return res.status(400).json({ error: 'Title and content are required' });
  }

  const newNote = {
    id: nextNoteId++,
    userId: req.user.userId,
    title: String(title).trim().slice(0, 255),
    content: String(content).trim().slice(0, 5000)
  };
  notes.push(newNote);
  res.status(201).json(newNote);
});

/**
 * @route PUT /notes/:id
 * @description Protected route: updates an existing note owned by the authenticated user.
 */
app.put('/notes/:id', authenticateToken, (req, res) => {
  const id = parseInt(req.params.id, 10);
  const note = notes.find((n) => n.id === id && n.userId === req.user.userId);
  if (!note) {
    return res.status(404).json({ error: 'Note not found' });
  }

  if (req.body.title) note.title = String(req.body.title).trim().slice(0, 255);
  if (req.body.content) note.content = String(req.body.content).trim().slice(0, 5000);
  res.status(200).json(note);
});

/**
 * @route DELETE /notes/:id
 * @description Protected route: deletes a note owned by the authenticated user.
 */
app.delete('/notes/:id', authenticateToken, (req, res) => {
  const id = parseInt(req.params.id, 10);
  const index = notes.findIndex((n) => n.id === id && n.userId === req.user.userId);
  if (index === -1) {
    return res.status(404).json({ error: 'Note not found' });
  }

  notes.splice(index, 1);
  res.status(200).json({ message: 'Note deleted successfully' });
});

app.listen(PORT, () => {
  console.log(`JWT-protected Notes API running on port ${PORT}`);
});

module.exports = app;
