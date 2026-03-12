import bcrypt from 'bcrypt';
import dotenv from 'dotenv';
import pg from 'pg';

dotenv.config();

const { Pool } = pg;
const pool = new Pool({
    connectionString: process.env.DB_URL,
    ssl: { rejectUnauthorized: false } 
});

const saltRounds = 10;

// 1. DATABASE INITIALIZATION
const initializeDatabase = async () => {
    const createTableQuery = `
        CREATE TABLE IF NOT EXISTS users (
            id SERIAL PRIMARY KEY,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,           
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
    `;
    try {
        await pool.query(createTableQuery);
    } catch (error) {
        console.error('Error initializing database:', error.message);
        process.exit(1);
    }
};

// 2. CORE FUNCTIONS|
async function registerUser(username, password) {
    try {
        const res = await pool.query('SELECT * FROM users WHERE username = $1', [username]);
        if (res.rows.length > 0) {
            console.log(`User @${username} already exists.`);
            return;
        }

        const hash = await bcrypt.hash(password, saltRounds);
        await pool.query(
            'INSERT INTO users (username, password_hash) VALUES ($1, $2)', 
            [username, hash]
        );
        console.log(`User @${username} registered successfully.`);
    } catch (err) {
        console.error(`Error registering user, this user @${username} is already exists`);
    }
}

async function loginUser(username, password) {
    try {
        const res = await pool.query('SELECT * FROM users WHERE username = $1', [username]);
        if (res.rows.length === 0) {
            console.log(`User @${username} not found.`);
            return;
        }

        const user = res.rows[0];
        const isMatch = await bcrypt.compare(password, user.password_hash);
        
        if (isMatch) {
            console.log(`Login successful. Welcome, @${username}.`);
        } else {
            console.log('Invalid password.');
        }
    } catch (err) {
        console.error('Error during login:', err.message);
    }
}

async function updateUserPassword(username, currentPassword, newPassword) {
    try {
        const res = await pool.query('SELECT * FROM users WHERE username = $1', [username]);
        if (res.rows.length === 0) {
            console.log(`User @${username} not found.`);
            return;
        }

        const user = res.rows[0];
        const isMatch = await bcrypt.compare(currentPassword, user.password_hash);
        
        if (isMatch) {
            const newHash = await bcrypt.hash(newPassword, saltRounds);
            await pool.query('UPDATE users SET password_hash = $1 WHERE username = $2', [newHash, username]);
            console.log(`Password for @${username} updated successfully.`);
        } else {
            console.log('Current password is incorrect. Update cancelled.');
        }
    } catch (err) {
        console.error('Error updating password:', err.message);
    }
}

async function deleteUser(id) {
    try {
        await pool.query('DELETE FROM users WHERE id = $1', [id]);
        console.log(`User with ID ${id} has been deleted from the database.`);
    } catch (err) {
         console.error('Error deleting user:', err.message);
    }
}

async function getAllUsers() {
    try {
        const res = await pool.query('SELECT id, username, created_at FROM users ORDER BY id ASC');
        console.log('List of all users:');
        console.table(res.rows);
    } catch (err) {
         console.error('Error fetching user list:');
    }
}


const runCLI = async () => {
await initializeDatabase();

    const command = process.argv[2];
    const username = process.argv[3];
    const password = process.argv[4];
    const newPassword = process.argv[5];

    switch (command) {
        case 'list':
            await getAllUsers();
            break;

        case 'register':
            if (!username || !password) {
                console.error('Usage: node hash.js register <username> <password>');
                break;
            }
            await registerUser(username, password);
            break;

        case 'login':
            if (!username || !password) {
                console.error('Usage: node hash.js login <username> <password>');
                break;
            }
            await loginUser(username, password);
            break;

        case 'update-password':
            if (!username || !password || !newPassword) {
                console.error('Usage: node hash.js update-password <username> <current_password> <new_password>');
                break;
            }
            await updateUserPassword(username, password, newPassword);
            break;

        case 'delete':
            if (!username) {
                console.error('Usage: node hash.js delete <user_id>');
                break;
            }
            await deleteUser(username); 
            break;

        case 'help':
            console.log('--------------------------------------------------');
            console.log('Available commands:');
            console.log('  list             - Display all users');
            console.log('  register         - Register a new user: node hash.js register <username> <password>');
            console.log('  login            - Login as user: node hash.js login <username> <password>');
            console.log('  update-password  - Update password: node hash.js update-password <username> <current> <new>');
            console.log('  delete           - Delete user by ID: node hash.js delete <user_id>');
            console.log('  help             - Display this help menu');
            console.log('--------------------------------------------------');
            break;

        default:
            console.log('Unknown command or no command provided. Type "node hash.js help" for available commands.');
            break;
    }

    await pool.end();
};

runCLI();
