require('dotenv').config();
const sqlite3 = require('sqlite3');
const { open } = require('sqlite');
const path = require('path');

async function initDb() {
    try {
        const db = await open({
            filename: path.join(__dirname, 'database.sqlite'),
            driver: sqlite3.Database
        });

        // Now create tables in the database with SQLite dialect
        const createUsersTable = `
            CREATE TABLE IF NOT EXISTS Users (
                user_id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL,
                public_key TEXT NOT NULL,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            );
        `;

        const createMessagesTable = `
            CREATE TABLE IF NOT EXISTS Messages (
                message_id INTEGER PRIMARY KEY AUTOINCREMENT,
                sender_id INTEGER NOT NULL,
                receiver_id INTEGER NOT NULL,
                encrypted_message TEXT NOT NULL,
                encrypted_file TEXT,
                encrypted_key TEXT NOT NULL,
                iv TEXT NOT NULL,
                signature TEXT NOT NULL,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (sender_id) REFERENCES Users(user_id),
                FOREIGN KEY (receiver_id) REFERENCES Users(user_id)
            );
        `;

        const createLogsTable = `
            CREATE TABLE IF NOT EXISTS Logs (
                log_id INTEGER PRIMARY KEY AUTOINCREMENT,
                message_id INTEGER NOT NULL,
                verification_status TEXT NOT NULL,
                tampering_detected INTEGER NOT NULL DEFAULT 0,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (message_id) REFERENCES Messages(message_id)
            );
        `;

        await db.exec(createUsersTable);
        await db.exec(createMessagesTable);
        await db.exec(createLogsTable);

        // Dummy pool object that wraps sqlite to simulate mysql2 pool promise interface
        const pool = {
            query: async (queryStr, params = []) => {
                // Determine if it is a SELECT or an INSERT/UPDATE query
                if (queryStr.trim().toUpperCase().startsWith('SELECT')) {
                    const rows = await db.all(queryStr, params);
                    return [rows]; // mysql2 returns [rows, fields]
                } else {
                    const result = await db.run(queryStr, params);
                    // sqlite result has lastID for inserts. mysql2 uses insertId
                    return [{ insertId: result.lastID }];
                }
            }
        };

        console.log('Database and tables initialized successfully (SQLite).');
        return pool;
    } catch (error) {
        console.error('Error initializing database:', error);
        throw error;
    }
}

// Export a promise that resolves to the pool
module.exports = initDb();
