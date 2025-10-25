import sqlite3
import os
from datetime import datetime

class DatabaseManager:
    def __init__(self, db_path='cybersecurity.db'):
        self.db_path = db_path
        self.init_database()
    
    def init_database(self):
        """Initialize database with required tables"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        # Users table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        # Analysis history table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS analysis_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                input_text TEXT NOT NULL,
                vulnerability_type TEXT,
                severity TEXT,
                confidence REAL,
                risk_level TEXT,
                iocs TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users (id)
            )
        ''')
        
        # Threat intelligence table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS threat_intelligence (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source TEXT,
                content TEXT,
                vulnerability_type TEXT,
                severity TEXT,
                iocs TEXT,
                confidence REAL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        conn.commit()
        conn.close()
    
    def get_connection(self):
        """Get database connection"""
        return sqlite3.connect(self.db_path)
    
    def add_user(self, username, email, password):
        """Add new user to database"""
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            cursor.execute(
                'INSERT INTO users (username, email, password) VALUES (?, ?, ?)',
                (username, email, password)
            )
            conn.commit()
            user_id = cursor.lastrowid
            conn.close()
            return user_id
        except sqlite3.IntegrityError:
            return None
    
    def get_user(self, username):
        """Get user by username"""
        conn = self.get_connection()
        cursor = conn.cursor()
        cursor.execute(
            'SELECT * FROM users WHERE username = ?', 
            (username,)
        )
        user = cursor.fetchone()
        conn.close()
        return user
    
    def save_analysis(self, user_id, input_text, result):
        """Save analysis results to database"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        cursor.execute('''
            INSERT INTO analysis_history 
            (user_id, input_text, vulnerability_type, severity, confidence, risk_level, iocs)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', (
            user_id,
            input_text,
            result.get('vulnerability_type'),
            result.get('severity'),
            result.get('confidence'),
            result.get('risk_level'),
            str(result.get('iocs', {}))
        ))
        
        conn.commit()
        analysis_id = cursor.lastrowid
        conn.close()
        return analysis_id
    
    def get_user_analysis_history(self, user_id, limit=10):
        """Get analysis history for a user"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        cursor.execute('''
            SELECT * FROM analysis_history 
            WHERE user_id = ? 
            ORDER BY created_at DESC 
            LIMIT ?
        ''', (user_id, limit))
        
        history = cursor.fetchall()
        conn.close()
        return history
    
    def add_threat_intelligence(self, source, content, analysis_result):
        """Add threat intelligence data"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        cursor.execute('''
            INSERT INTO threat_intelligence 
            (source, content, vulnerability_type, severity, iocs, confidence)
            VALUES (?, ?, ?, ?, ?, ?)
        ''', (
            source,
            content,
            analysis_result.get('vulnerability_type'),
            analysis_result.get('severity'),
            str(analysis_result.get('iocs', {})),
            analysis_result.get('confidence')
        ))
        
        conn.commit()
        conn.close()
    
    def get_recent_threats(self, limit=20):
        """Get recent threat intelligence"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        cursor.execute('''
            SELECT * FROM threat_intelligence 
            ORDER BY created_at DESC 
            LIMIT ?
        ''', (limit,))
        
        threats = cursor.fetchall()
        conn.close()
        return threats
    
    def get_analysis_stats(self, user_id):
        """Get analysis statistics for user"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        # Total analyses
        cursor.execute(
            'SELECT COUNT(*) FROM analysis_history WHERE user_id = ?',
            (user_id,)
        )
        total_analyses = cursor.fetchone()[0]
        
        # Analyses by severity
        cursor.execute('''
            SELECT severity, COUNT(*) 
            FROM analysis_history 
            WHERE user_id = ? 
            GROUP BY severity
        ''', (user_id,))
        severity_stats = dict(cursor.fetchall())
        
        conn.close()
        
        return {
            'total_analyses': total_analyses,
            'severity_distribution': severity_stats
        }

# Singleton instance
db_manager = DatabaseManager()