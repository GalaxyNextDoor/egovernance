const express = require('express');
const cors = require('cors');
const bcrypt = require('bcrypt');
const initDb = require('./db');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(cors());
app.use(express.json({ limit: '50mb' })); // Increased limit for base64 files
app.use(express.static('public')); // Serve frontend files

let pool;

// Initialize DB and start server
initDb.then(dbPool => {
    pool = dbPool;
    app.listen(PORT, () => {
        console.log(`Server is running on port ${PORT}`);
    });
}).catch(err => {
    console.error('Failed to initialize database, server not started.', err);
});

// User Registration
app.post('/api/register', async (req, res) => {
    try {
        const { name, email, password, role, public_key } = req.body;
        
        // Hash password
        const password_hash = await bcrypt.hash(password, 10);
        
        // Insert user
        const [result] = await pool.query(
            'INSERT INTO Users (name, email, password_hash, role, public_key) VALUES (?, ?, ?, ?, ?)',
            [name, email, password_hash, role, public_key]
        );
        
        res.status(201).json({ success: true, user_id: result.insertId, message: 'User registered successfully' });
    } catch (error) {
        console.error('Registration error:', error);
        res.status(500).json({ success: false, error: 'Registration failed. Email might already exist.' });
    }
});

// User Login
app.post('/api/login', async (req, res) => {
    try {
        const { email, password } = req.body;
        
        const [users] = await pool.query('SELECT * FROM Users WHERE email = ?', [email]);
        
        if (users.length === 0) {
            return res.status(401).json({ success: false, error: 'Invalid email or password' });
        }
        
        const user = users[0];
        const match = await bcrypt.compare(password, user.password_hash);
        
        if (!match) {
            return res.status(401).json({ success: false, error: 'Invalid email or password' });
        }
        
        res.json({ 
            success: true, 
            user: {
                user_id: user.user_id,
                name: user.name,
                email: user.email,
                role: user.role
            }
        });
    } catch (error) {
        console.error('Login error:', error);
        res.status(500).json({ success: false, error: 'Login failed' });
    }
});

// Get Users based on role (for populating recipients)
app.get('/api/users', async (req, res) => {
    try {
        const role = req.query.role;
        let query = 'SELECT user_id, name, email, role, public_key FROM Users';
        let params = [];
        
        if (role) {
            query += ' WHERE role = ?';
            params.push(role);
        }
        
        const [users] = await pool.query(query, params);
        res.json({ success: true, users });
    } catch (error) {
        console.error('Error fetching users:', error);
        res.status(500).json({ success: false, error: 'Failed to fetch users' });
    }
});

// Send Message
app.post('/api/send-message', async (req, res) => {
    try {
        const { sender_id, receiver_id, encrypted_message, encrypted_file, encrypted_key, iv, signature } = req.body;
        
        const query = 'INSERT INTO Messages (sender_id, receiver_id, encrypted_message, encrypted_file, encrypted_key, iv, signature) VALUES (?, ?, ?, ?, ?, ?, ?)';
        const [result] = await pool.query(
            query,
            [sender_id, receiver_id, encrypted_message, encrypted_file, encrypted_key, iv, signature]
        );
        
        res.status(201).json({ success: true, message_id: result.insertId, message: 'Message sent securely' });
    } catch (error) {
        console.error('Send message error:', error);
        res.status(500).json({ success: false, error: 'Failed to send message' });
    }
});

// Get Inbox Messages for a receiver
app.get('/api/messages/:receiverId', async (req, res) => {
    try {
        const receiverId = req.params.receiverId;
        
        const query = 'SELECT m.message_id, m.sender_id, u.name as sender_name, u.public_key as sender_public_key, m.timestamp, CASE WHEN m.encrypted_file IS NOT NULL AND m.encrypted_file != \'\' THEN true ELSE false END as has_file FROM Messages m JOIN Users u ON m.sender_id = u.user_id WHERE m.receiver_id = ? ORDER BY m.timestamp DESC';
        const [messages] = await pool.query(query, [receiverId]);
        
        res.json({ success: true, messages });
    } catch (error) {
        console.error('Error fetching messages:', error);
        res.status(500).json({ success: false, error: 'Failed to fetch messages' });
    }
});

// Get Sent Messages for a sender
app.get('/api/sent-messages/:senderId', async (req, res) => {
    try {
        const senderId = req.params.senderId;
        
        const query = 'SELECT m.message_id, m.receiver_id, u.name as receiver_name, m.timestamp, CASE WHEN m.encrypted_file IS NOT NULL AND m.encrypted_file != \'\' THEN true ELSE false END as has_file FROM Messages m JOIN Users u ON m.receiver_id = u.user_id WHERE m.sender_id = ? ORDER BY m.timestamp DESC';
        const [messages] = await pool.query(query, [senderId]);
        
        res.json({ success: true, messages });
    } catch (error) {
        console.error('Error fetching sent messages:', error);
        res.status(500).json({ success: false, error: 'Failed to fetch sent messages' });
    }
});

// Get Single Message Details
app.get('/api/message/:id', async (req, res) => {
    try {
        const messageId = req.params.id;
        
        const query = 'SELECT m.*, u.name as sender_name, u.public_key as sender_public_key FROM Messages m JOIN Users u ON m.sender_id = u.user_id WHERE m.message_id = ?';
        const [messages] = await pool.query(query, [messageId]);
        
        if (messages.length === 0) {
            return res.status(404).json({ success: false, error: 'Message not found' });
        }
        
        res.json({ success: true, message: messages[0] });
    } catch (error) {
        console.error('Error fetching message details:', error);
        res.status(500).json({ success: false, error: 'Failed to fetch message details' });
    }
});

// Log Tampering Verification
app.post('/api/verify', async (req, res) => {
    try {
        const { message_id, verification_status, tampering_detected } = req.body;
        
        await pool.query(
            'INSERT INTO Logs (message_id, verification_status, tampering_detected) VALUES (?, ?, ?)',
            [message_id, verification_status, tampering_detected]
        );
        
        res.json({ success: true, message: 'Verification status logged' });
    } catch (error) {
        console.error('Error logging verification:', error);
        res.status(500).json({ success: false, error: 'Failed to log verification status' });
    }
});

// Get Verification Logs
app.get('/api/logs', async (req, res) => {
    try {
        const query = 'SELECT l.*, m.sender_id, m.receiver_id, s.name as sender_name, r.name as receiver_name FROM Logs l JOIN Messages m ON l.message_id = m.message_id JOIN Users s ON m.sender_id = s.user_id JOIN Users r ON m.receiver_id = r.user_id ORDER BY l.timestamp DESC';
        const [logs] = await pool.query(query);
        
        res.json({ success: true, logs });
    } catch (error) {
        console.error('Error fetching logs:', error);
        res.status(500).json({ success: false, error: 'Failed to fetch audit logs' });
    }
});
