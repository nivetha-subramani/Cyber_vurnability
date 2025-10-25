# Configuration file for the Cybersecurity NLP System

import os
from datetime import timedelta

class Config:
    """Base configuration"""
    # Flask settings
    SECRET_KEY = os.environ.get('SECRET_KEY') or 'cybersecurity-nlp-secret-key-2024'
    DEBUG = False
    TESTING = False
    
    # Database settings
    DATABASE_PATH = 'cybersecurity.db'
    
    # Model settings
    MODEL_PATH = 'saved_models/vulnerability_model.pth'
    TOKENIZER_NAME = 'distilbert-base-uncased'
    MAX_SEQUENCE_LENGTH = 512
    
    # Vulnerability types
    VULNERABILITY_TYPES = {
        0: 'RCE',
        1: 'DoS', 
        2: 'SQL Injection',
        3: 'XSS',
        4: 'Fileless Malware'
    }
    
    # Severity levels
    SEVERITY_LEVELS = {
        0: 'Low',
        1: 'Medium',
        2: 'High'
    }
    
    # Risk assessment thresholds
    RISK_THRESHOLDS = {
        'low': 0.3,
        'medium': 0.6,
        'high': 0.8
    }
    
    # API settings
    API_TIMEOUT = 30
    BATCH_SIZE = 32
    
    # Session settings
    PERMANENT_SESSION_LIFETIME = timedelta(days=1)
    
    # File upload settings
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024  # 16MB max file size
    ALLOWED_EXTENSIONS = {'txt', 'csv', 'json'}
    
    # Security headers
    SECURITY_HEADERS = {
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'DENY',
        'X-XSS-Protection': '1; mode=block'
    }

class DevelopmentConfig(Config):
    """Development configuration"""
    DEBUG = True
    TESTING = True
    
    # Development-specific settings
    MODEL_PATH = 'backend/saved_models/vulnerability_model.pth'
    DATABASE_PATH = 'backend/cybersecurity.db'

class ProductionConfig(Config):
    """Production configuration"""
    DEBUG = False
    TESTING = False
    
    # Production-specific settings
    SECRET_KEY = os.environ.get('SECRET_KEY')
    
    # Use environment variables for production
    DATABASE_PATH = os.environ.get('DATABASE_URL', 'cybersecurity.db')
    MODEL_PATH = os.environ.get('MODEL_PATH', 'saved_models/vulnerability_model.pth')

class TestingConfig(Config):
    """Testing configuration"""
    TESTING = True
    DEBUG = True
    
    # Test-specific settings
    DATABASE_PATH = ':memory:'  # Use in-memory database for testing
    MODEL_PATH = 'test_models/test_model.pth'

# Configuration dictionary
config = {
    'development': DevelopmentConfig,
    'production': ProductionConfig,
    'testing': TestingConfig,
    'default': DevelopmentConfig
}

def get_config(config_name=None):
    """Get configuration based on environment"""
    if config_name is None:
        config_name = os.environ.get('FLASK_ENV', 'default')
    return config[config_name]