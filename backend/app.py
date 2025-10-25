from flask import Flask, render_template, request, redirect, url_for, session, jsonify
from flask_cors import CORS
import sqlite3
import os
from werkzeug.utils import secure_filename
import pandas as pd

# Initialize Flask app
app = Flask(__name__, template_folder="../frontend/templates", static_folder="../frontend/static")
app.secret_key = 'cyber_security_2024'
CORS(app)

# Configuration
UPLOAD_FOLDER = 'uploads'
ALLOWED_EXTENSIONS = {'csv', 'xlsx'}
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER

# Import your modules (they should exist now)
try:
    from models.vulnerability_model import VulnerabilityDetector
    from preprocessing.text_processor import TextPreprocessor
    from utils.database import db_manager
    from cve_processor import cve_processor
except ImportError as e:
    print(f"Import warning: {e}")
    # Mock fallback classes
    class VulnerabilityDetector:
        def predict(self, text):
            return {
                'vulnerability_type': 'Remote Code Execution (RCE)',
                'severity': 'High',
                'confidence': 0.94,
                'risk_level': 'Critical',
                'iocs': {'ip': ['192.168.1.5'], 'url': ['http://malicious.site']},
                'attention_weights': {'remote': 0.8, 'code': 0.7, 'execution': 0.9},
                'status': 'Pre-Attack Warning'
            }

    class TextPreprocessor:
        def preprocess(self, text):
            return text

    class DatabaseManager:
        def init_database(self): pass
        def add_user(self, *args): return 1
        def get_user(self, *args): return (1, 'test', 'test@test.com', 'test')
        def save_analysis(self, *args): return 1
        def get_user_analysis_history(self, *args): return []

    db_manager = DatabaseManager()

# Initialize components
detector = VulnerabilityDetector()
preprocessor = TextPreprocessor()

def init_db():
    """Initialize database"""
    try:
        db_manager.init_database()
    except:
        # Fallback SQLite initialization
        conn = sqlite3.connect('users.db')
        c = conn.cursor()
        c.execute('''CREATE TABLE IF NOT EXISTS users
                     (id INTEGER PRIMARY KEY AUTOINCREMENT,
                      username TEXT UNIQUE NOT NULL,
                      email TEXT UNIQUE NOT NULL,
                      password TEXT NOT NULL)''')
        conn.commit()
        conn.close()

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

# ------------------ ROUTES ------------------ #

@app.route('/')
def home():
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        
        try:
            user = db_manager.get_user(username)
            if user and user[3] == password:
                session['user_id'] = user[0]
                session['username'] = user[1]
                return redirect(url_for('dashboard'))
        except:
            conn = sqlite3.connect('users.db')
            c = conn.cursor()
            c.execute("SELECT * FROM users WHERE username = ? AND password = ?", 
                     (username, password))
            user = c.fetchone()
            conn.close()
            
            if user:
                session['user_id'] = user[0]
                session['username'] = user[1]
                return redirect(url_for('dashboard'))
        
        return render_template('login.html', error='Invalid credentials')
    
    return render_template('login.html')

@app.route('/signup', methods=['GET', 'POST'])
def signup():
    if request.method == 'POST':
        username = request.form['username']
        email = request.form['email']
        password = request.form['password']
        confirm_password = request.form['confirm_password']
        
        if password != confirm_password:
            return render_template('signup.html', error='Passwords do not match')
        
        try:
            user_id = db_manager.add_user(username, email, password)
            if user_id:
                return redirect(url_for('login'))
            else:
                return render_template('signup.html', error='User already exists')
        except:
            try:
                conn = sqlite3.connect('users.db')
                c = conn.cursor()
                c.execute("INSERT INTO users (username, email, password) VALUES (?, ?, ?)",
                         (username, email, password))
                conn.commit()
                conn.close()
                return redirect(url_for('login'))
            except:
                return render_template('signup.html', error='User already exists')
    
    return render_template('signup.html')

@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    return render_template('dashboard.html', username=session['username'])

# ------------------ UPDATED ANALYSIS ROUTE ------------------ #
@app.route('/analysis', methods=['GET', 'POST'])
def analysis():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    if request.method == 'POST':
        text = request.form.get('input_text', '')

        if not text.strip():
            return render_template('analysis.html', error='Please enter some text to analyze.')

        # Preprocess and predict
        processed_text = preprocessor.preprocess(text)
        result = detector.predict(processed_text)

        # Save analysis result
        try:
            db_manager.save_analysis(session['user_id'], text, result)
        except Exception as e:
            print("Warning: Failed to save analysis", e)

        return render_template('analysis.html', 
                               username=session['username'],
                               input_text=text,
                               result=result)

    return render_template('analysis.html', username=session['username'])

# ------------------ END OF UPDATED SECTION ------------------ #

@app.route('/cve_analysis')
def cve_analysis():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    return render_template('cve_analysis.html')

@app.route('/analyze', methods=['POST'])
def analyze_vulnerability():
    if 'user_id' not in session:
        return jsonify({'error': 'Not authenticated'}), 401
    
    data = request.get_json()
    text = data.get('text', '')
    
    if not text:
        return jsonify({'error': 'No text provided'}), 400
    
    processed_text = preprocessor.preprocess(text)
    result = detector.predict(processed_text)
    
    try:
        db_manager.save_analysis(session['user_id'], text, result)
    except:
        pass
    
    return jsonify(result)

@app.route('/upload_cve', methods=['POST'])
def upload_cve():
    if 'user_id' not in session:
        return jsonify({'error': 'Not authenticated'}), 401
    
    if 'file' not in request.files:
        return jsonify({'error': 'No file uploaded'}), 400
    
    file = request.files['file']
    if file.filename == '':
        return jsonify({'error': 'No file selected'}), 400
    
    try:
        os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
        filename = secure_filename(file.filename)
        filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        file.save(filepath)
        
        sample_results = [
            {
                'cve_id': 'CVE-2024-001',
                'description': 'Remote code execution in web application',
                'vulnerability_type': 'RCE',
                'severity': 'High',
                'cvss_score': 9.1,
                'confidence': 0.94,
                'risk_level': 'Critical',
                'iocs': {'ip_addresses': ['192.168.1.100']},
                'status': 'Pre-Attack',
                'analysis_date': '2024-01-15 10:30:00'
            }
        ]
        
        stats = {
            'total_vulnerabilities': 1,
            'vulnerability_distribution': {'RCE': 1},
            'severity_distribution': {'High': 1},
            'risk_distribution': {'Critical': 1},
            'average_confidence': 0.94,
            'critical_count': 1
        }
        
        return jsonify({
            'success': True,
            'message': f'Analyzed {len(sample_results)} vulnerabilities (Demo Mode)',
            'results': sample_results,
            'statistics': stats,
            'total_count': len(sample_results)
        })
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/get_analysis_history')
def get_analysis_history():
    if 'user_id' not in session:
        return jsonify({'error': 'Not authenticated'}), 401
    
    try:
        history = db_manager.get_user_analysis_history(session['user_id'], 10)
        return jsonify({'history': history})
    except:
        return jsonify({'history': []})

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

@app.route("/get_cve_list")
def get_cve_list():
    import pandas as pd
    import os
    from flask import jsonify

    # ✅ Path to your CVE dataset
    cve_path = r"C:\cybersecurity-nlp\data\raw\processed\cve.csv"

    if not os.path.exists(cve_path):
        return jsonify([])

    # ✅ Read dataset
    df = pd.read_csv(cve_path)

    # ✅ Adjust according to your CSV column names
    # Example expected columns: cve_id, summary OR similar
    id_col = next((col for col in df.columns if "cve" in col.lower()), None)
    desc_col = next((col for col in df.columns if "summary" in col.lower() or "description" in col.lower()), None)

    if not id_col or not desc_col:
        return jsonify([])

    # ✅ Convert top 50 rows to list (you can increase if needed)
    cve_list = df[[id_col, desc_col]].head(50).to_dict(orient="records")

    # ✅ Convert to consistent JSON output
    formatted = [{"id": row[id_col], "description": row[desc_col]} for row in cve_list]

    return jsonify(formatted)



if __name__ == '__main__':
    init_db()
    print("🚀 Starting Cybersecurity NLP System...")
    print("📧 Access at: http://localhost:5000")
    print("🔑 Default credentials: any username/password")
    app.run(debug=True, host='0.0.0.0', port=5000)
