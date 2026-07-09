"""
PHP Vulnerability Detection System - DeepSeek Edition
Hybrid Static Analysis + Machine Learning with DeepSeek LLM Integration
"""

import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import re
import os
import json
import pickle
import hashlib
from datetime import datetime
from typing import List, Dict, Tuple, Optional
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.metrics import classification_report, accuracy_score, confusion_matrix
import requests
import tempfile
import time
from collections import defaultdict
import base64

# --- Page Configuration ---
st.set_page_config(
    page_title="PHP Vulnerability Detection System",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# --- Custom CSS for better UI ---
st.markdown("""
<style>
    .main-header { font-size: 2.5rem; font-weight: 700; color: #2c3e50; }
    .sub-header { font-size: 1.2rem; color: #7f8c8d; margin-bottom: 1rem; }
    .metric-card { background: #f8f9fa; padding: 1rem; border-radius: 10px; border-left: 4px solid #3498db; }
    .critical-badge { background: #dc3545; color: white; padding: 2px 10px; border-radius: 12px; font-size: 0.8rem; }
    .high-badge { background: #fd7e14; color: white; padding: 2px 10px; border-radius: 12px; font-size: 0.8rem; }
    .medium-badge { background: #ffc107; color: #333; padding: 2px 10px; border-radius: 12px; font-size: 0.8rem; }
    .low-badge { background: #28a745; color: white; padding: 2px 10px; border-radius: 12px; font-size: 0.8rem; }
    .stExpander { border: 1px solid #e0e0e0; border-radius: 8px; margin-bottom: 0.5rem; }
    div[data-testid="stMetricValue"] { font-size: 1.8rem; font-weight: 700; }
    .fix-container { background: #f8f9fa; padding: 15px; border-radius: 8px; margin: 10px 0; }
    .vulnerable-code { border-left: 4px solid #dc3545; padding-left: 15px; }
    .secure-code { border-left: 4px solid #28a745; padding-left: 15px; }
</style>
""", unsafe_allow_html=True)

# --- Session State Initialization ---
if 'ml_model' not in st.session_state:
    st.session_state.ml_model = None
if 'vectorizer' not in st.session_state:
    st.session_state.vectorizer = None
if 'training_data' not in st.session_state:
    st.session_state.training_data = []
if 'analysis_history' not in st.session_state:
    st.session_state.analysis_history = []
if 'model_performance' not in st.session_state:
    st.session_state.model_performance = {}
if 'theme' not in st.session_state:
    st.session_state.theme = 'light'

# --- Complete FIX_EXAMPLES Dictionary ---
FIX_EXAMPLES = {
    'CWE-89': {
        'title': 'SQL Injection Prevention',
        'vulnerable': '''// ❌ VULNERABLE CODE
$email = $_POST['email'];
$query = "SELECT * FROM users WHERE email = '" . $email . "'";
$result = mysqli_query($conn, $query);

// ❌ Also vulnerable
$query = "SELECT * FROM users WHERE id = " . $_GET['id'];
$result = DB::select($query);''',
        'secure': '''// ✅ SECURE - Using Prepared Statements (MySQLi)
$stmt = $conn->prepare("SELECT * FROM users WHERE email = ?");
$stmt->bind_param("s", $_POST['email']);
$stmt->execute();
$result = $stmt->get_result();

// ✅ SECURE - Using Laravel Eloquent
$user = User::where('email', $request->email)->first();

// ✅ SECURE - Using Laravel Query Builder
$user = DB::table('users')->where('email', $request->email)->first();''',
        'explanation': 'SQL Injection occurs when user input is directly concatenated into SQL queries. Attackers can manipulate input to execute arbitrary SQL commands.',
        'impact': 'Data theft, data manipulation, database compromise, complete system takeover',
        'owasp': 'A03:2021 - Injection'
    },
    'CWE-798': {
        'title': 'Hardcoded Credentials Prevention',
        'vulnerable': '''// ❌ VULNERABLE CODE
$db_pass = 'password123';
$api_key = 'sk_test_51H...';
define('STRIPE_SECRET', 'sk_test_51H...');
$aws_secret = 'AKIAIOSFODNN7EXAMPLE';''',
        'secure': '''// ✅ SECURE - Using Environment Variables
$db_pass = getenv('DB_PASSWORD');
$api_key = getenv('STRIPE_SECRET_KEY');

// ✅ SECURE - Using .env file (Laravel)
$api_key = env('STRIPE_SECRET_KEY');
$db_pass = env('DB_PASSWORD');

// .env file content:
// DB_PASSWORD=secure_password_here
// STRIPE_SECRET_KEY=sk_test_...''',
        'explanation': 'Hardcoded credentials are exposed in source code and version control systems. Attackers who gain access to the codebase can steal these credentials.',
        'impact': 'Unauthorized system access, data breach, API abuse, privilege escalation',
        'owasp': 'A07:2021 - Identification and Authentication Failures'
    },
    'CWE-209': {
        'title': 'Information Disclosure Prevention',
        'vulnerable': '''// ❌ VULNERABLE CODE
error_reporting(E_ALL);
ini_set('display_errors', 1);
ini_set('display_startup_errors', 1);

// Exposing database errors
die("Database Error: " . mysqli_connect_error());

// Exposing file paths
echo "File not found in /var/www/html/includes/";''',
        'secure': '''// ✅ SECURE - Production Settings
ini_set('display_errors', 0);
ini_set('display_startup_errors', 0);
error_reporting(0);

// ✅ SECURE - Log errors instead
error_log("Database connection failed: " . mysqli_connect_error());
die("An error occurred. Please try again later.");

// ✅ SECURE - Custom error handler
function customErrorHandler($errno, $errstr, $errfile, $errline) {
    error_log("Error: $errstr in $errfile on line $errline");
    return true;
}
set_error_handler("customErrorHandler");''',
        'explanation': 'Information disclosure occurs when detailed error messages reveal sensitive information about the application, server configuration, or database structure.',
        'impact': 'System fingerprinting, attack surface expansion, targeted exploitation',
        'owasp': 'A05:2021 - Security Misconfiguration'
    },
    'CWE-614': {
        'title': 'Secure Session Management',
        'vulnerable': '''// ❌ VULNERABLE CODE
session_start();
// No security flags set

// Session ID in URL (dangerous)
echo "<a href='page.php?session_id=" . session_id() . "'>Link</a>";

// Session without timeout
// Session cookie not secure''',
        'secure': '''// ✅ SECURE - With Security Flags
ini_set('session.cookie_secure', 1);        // HTTPS only
ini_set('session.cookie_httponly', 1);      // No JavaScript access
ini_set('session.cookie_samesite', 'Strict'); // CSRF protection
session_start();

// ✅ SECURE - Regenerate session ID on login
session_regenerate_id(true);

// ✅ SECURE - Session timeout
ini_set('session.gc_maxlifetime', 3600); // 1 hour timeout

// ✅ SECURE - Destroy session properly
session_start();
session_destroy();
session_unset();
$_SESSION = array();''',
        'explanation': 'Insecure session management allows attackers to hijack user sessions, impersonate legitimate users, and gain unauthorized access.',
        'impact': 'Session hijacking, account takeover, unauthorized access, data theft',
        'owasp': 'A04:2021 - Insecure Design'
    },
    'CWE-79': {
        'title': 'Cross-Site Scripting (XSS) Prevention',
        'vulnerable': '''// ❌ VULNERABLE CODE
echo $_GET['name'];
echo $_POST['comment'];
print_r($_REQUEST['data']);''',
        'secure': '''// ✅ SECURE - Using htmlspecialchars
echo htmlspecialchars($_GET['name'], ENT_QUOTES, 'UTF-8');

// ✅ SECURE - Using filter_input
$name = filter_input(INPUT_GET, 'name', FILTER_SANITIZE_SPECIAL_CHARS);

// ✅ SECURE - Using Laravel Blade (auto-escaped)
{{ $name }}
// In Blade, all variables are automatically escaped by default''',
        'explanation': 'XSS occurs when unsanitized user input is rendered in web pages. Attackers can inject malicious JavaScript to steal cookies or hijack sessions.',
        'impact': 'Session theft, data theft, website defacement, phishing attacks',
        'owasp': 'A03:2021 - Injection'
    },
    'CWE-78': {
        'title': 'Command Injection Prevention',
        'vulnerable': '''// ❌ VULNERABLE CODE
system("ping " . $_POST['ip']);
exec("ls " . $_GET['dir']);
shell_exec("grep " . $_REQUEST['pattern'] . " /var/log/app.log");''',
        'secure': '''// ✅ SECURE - With validation
$ip = filter_var($_POST['ip'], FILTER_VALIDATE_IP);
if ($ip) {
    system("ping " . escapeshellarg($ip));
}

// ✅ SECURE - Avoid system calls entirely
// Use built-in PHP functions instead
// For file operations: scandir(), glob(), file_get_contents()

// ✅ SECURE - Whitelist allowed commands
$allowed_commands = ['ping', 'traceroute'];
if (in_array($command, $allowed_commands)) {
    system($command);
}''',
        'explanation': 'Command injection allows attackers to execute arbitrary system commands on the server. This can lead to complete server compromise.',
        'impact': 'Server compromise, data breach, system destruction, network pivoting',
        'owasp': 'A03:2021 - Injection'
    },
    'CWE-285': {
        'title': 'Broken Access Control Prevention',
        'vulnerable': '''// ❌ VULNERABLE CODE
Route::get('/admin/delete-user', [AdminController::class, 'delete']);

// Unprotected admin route
if ($_SESSION['role'] == 'admin') {
    // Admin functionality
}

// IDOR - Insecure Direct Object Reference
$user_id = $_GET['id'];
$user = User::find($user_id);''',
        'secure': '''// ✅ SECURE - With Middleware (Laravel)
Route::get('/admin/delete-user', [AdminController::class, 'delete'])
    ->middleware(['auth', 'can:delete-users']);

// ✅ SECURE - Using Policy (Laravel)
public function delete(User $user, $userId) {
    if ($user->cannot('delete', User::class)) {
        abort(403);
    }
    // Delete logic
}

// ✅ SECURE - Check ownership
$user = User::find($request->id);
if ($user->id !== auth()->id() && !auth()->user()->isAdmin()) {
    abort(403);
}''',
        'explanation': 'Broken Access Control allows unauthorized users to access restricted functionality or data. This includes IDOR where attackers can access other users\' data.',
        'impact': 'Data breach, unauthorized access, privilege escalation, data manipulation',
        'owasp': 'A01:2021 - Broken Access Control'
    },
    'CWE-287': {
        'title': 'Authentication Bypass Prevention',
        'vulnerable': '''// ❌ VULNERABLE CODE
if ($_POST['password'] == 'admin123') {
    Auth::loginUsingId(1);
}

// Hardcoded admin credentials
if ($_POST['username'] == 'admin' && $_POST['password'] == 'password') {
    $_SESSION['logged_in'] = true;
}''',
        'secure': '''// ✅ SECURE - Using Laravel Auth
public function login(Request $request) {
    $credentials = $request->validate([
        'email' => 'required|email',
        'password' => 'required'
    ]);
    
    if (Auth::attempt($credentials)) {
        $request->session()->regenerate();
        return redirect()->intended('dashboard');
    }
    return back()->withErrors([
        'email' => 'Invalid credentials',
    ]);
}

// ✅ SECURE - Using bcrypt for password hashing
$hashedPassword = password_hash($password, PASSWORD_DEFAULT);
if (password_verify($password, $hashedPassword)) {
    // Authentication successful
}''',
        'explanation': 'Authentication bypass occurs when weak or improper authentication mechanisms allow attackers to log in without valid credentials.',
        'impact': 'Account takeover, unauthorized access, data breach, identity theft',
        'owasp': 'A07:2021 - Identification and Authentication Failures'
    },
    'CWE-327': {
        'title': 'Weak Cryptography Prevention',
        'vulnerable': '''// ❌ VULNERABLE CODE
$hash = md5($password);
$hash = sha1($password);
$token = md5($email . time());

// Using outdated encryption
$encrypted = mcrypt_encrypt(MCRYPT_RIJNDAEL_128, $key, $data, MCRYPT_MODE_CBC);''',
        'secure': '''// ✅ SECURE - Using password_hash
$hash = password_hash($password, PASSWORD_DEFAULT);
// Verify
if (password_verify($password, $hash)) {
    // Password matches
}

// ✅ SECURE - Generating secure tokens
$token = bin2hex(random_bytes(32));

// ✅ SECURE - Using Sodium (PHP 7.2+)
$encrypted = sodium_crypto_secretbox($data, $nonce, $key);''',
        'explanation': 'Weak cryptography uses outdated or broken algorithms that can be easily cracked. MD5 and SHA1 are considered broken for security purposes.',
        'impact': 'Password cracking, data exposure, token forging, authentication bypass',
        'owasp': 'A02:2021 - Cryptographic Failures'
    },
    'CWE-98': {
        'title': 'File Inclusion Prevention',
        'vulnerable': '''// ❌ VULNERABLE CODE
include($_GET['page'] . '.php');
require($_POST['file']);

// Remote File Inclusion
include($_GET['url']);''',
        'secure': '''// ✅ SECURE - Whitelist allowed files
$allowed_pages = ['home', 'about', 'contact', 'dashboard'];
$page = $_GET['page'] ?? 'home';

if (in_array($page, $allowed_pages)) {
    include($page . '.php');
} else {
    include('404.php');
}

// ✅ SECURE - Using routes instead of file includes
Route::get('/{page}', function ($page) {
    $pages = ['home', 'about', 'contact'];
    return view(in_array($page, $pages) ? $page : '404');
});''',
        'explanation': 'File inclusion vulnerabilities allow attackers to include and execute arbitrary files on the server. This can lead to code execution and complete server compromise.',
        'impact': 'Code execution, server compromise, data theft, website defacement',
        'owasp': 'A03:2021 - Injection'
    },
    'CWE-20': {
        'title': 'Improper Input Validation Prevention',
        'vulnerable': '''// ❌ VULNERABLE CODE
$title = $_POST['title'];
$book->save();

$age = $_GET['age'];
$user->age = $age;''',
        'secure': '''// ✅ SECURE - Using Laravel Validation
$validated = $request->validate([
    'title' => 'required|string|max:255',
    'email' => 'required|email',
    'age' => 'required|integer|min:1|max:150'
]);
$book->title = $validated['title'];

// ✅ SECURE - Using PHP filters
$age = filter_input(INPUT_GET, 'age', FILTER_VALIDATE_INT, [
    'options' => ['min_range' => 1, 'max_range' => 150]
]);
if ($age === false || $age === null) {
    die('Invalid age');
}''',
        'explanation': 'Improper input validation allows attackers to submit malformed data that can lead to injection attacks, data corruption, and application crashes.',
        'impact': 'Data corruption, injection attacks, application errors, business logic bypass',
        'owasp': 'A03:2021 - Injection'
    }
}

# --- Enhanced PHP Analyzer ---
class UltimatePHPAnalyzer:
    def __init__(self):
        self.vulnerability_patterns = self._load_patterns()
        self.vulnerability_count = 0
    
    def _load_patterns(self):
        return {
            'sql_injection': {
                'patterns': [
                    r'DB::select\s*\(\s*[\'"][^\'"]*\$[^\'"]*[\'"]',
                    r'DB::statement\s*\(\s*[\'"][^\'"]*\$[^\'"]*[\'"]',
                    r'mysqli_query\s*\([^,]+,\s*\$[^)]+\)',
                    r'mysql_query\s*\(\s*\$[^)]+\)',
                    r'->query\s*\(\s*\$[^)]+\)',
                    r'SELECT\s+.*?\s+FROM\s+.*?\s+WHERE\s+.*?\$',
                    r'INSERT\s+INTO\s+.*?\s+VALUES\s*\(.*?\$',
                    r'UPDATE\s+.*?\s+SET\s+.*?\$',
                ],
                'cwe': 'CWE-89',
                'cwe_name': 'SQL Injection',
                'category': 'Input Validation',
                'severity': 'Critical',
                'remediation': 'Use parameterized queries or Laravel Eloquent ORM',
                'owasp': 'A03:2021 - Injection'
            },
            'command_injection': {
                'patterns': [
                    r'system\s*\(\s*\$_(GET|POST|REQUEST)',
                    r'exec\s*\(\s*\$_(GET|POST|REQUEST)',
                    r'shell_exec\s*\(\s*\$_(GET|POST|REQUEST)',
                    r'passthru\s*\(\s*\$_(GET|POST|REQUEST)',
                    r'popen\s*\(\s*\$_(GET|POST|REQUEST)',
                    r'proc_open\s*\(\s*\$_(GET|POST|REQUEST)',
                ],
                'cwe': 'CWE-78',
                'cwe_name': 'OS Command Injection',
                'category': 'Input Validation',
                'severity': 'Critical',
                'remediation': 'Avoid system calls with user input; use escapeshellcmd() if necessary',
                'owasp': 'A03:2021 - Injection'
            },
            'hardcoded_credentials': {
                'patterns': [
                    r'password\s*=\s*[\'"][^\'"]+[\'"]',
                    r'api_key\s*=\s*[\'"][^\'"]+[\'"]',
                    r'secret\s*=\s*[\'"][^\'"]+[\'"]',
                    r'db_pass\s*=\s*[\'"][^\'"]+[\'"]',
                    r'db_user\s*=\s*[\'"][^\'"]+[\'"]',
                    r'define\s*\(\s*[\'"]STRIPE_SECRET[\'"]',
                    r'define\s*\(\s*[\'"]AWS_SECRET[\'"]',
                ],
                'cwe': 'CWE-798',
                'cwe_name': 'Hardcoded Credentials',
                'category': 'Secure Storage',
                'severity': 'High',
                'remediation': 'Store secrets in .env file, use environment variables',
                'owasp': 'A07:2021 - Identification and Authentication Failures'
            },
            'xss': {
                'patterns': [
                    r'echo\s*\$_(GET|POST|REQUEST)\[',
                    r'print\s*\$_(GET|POST|REQUEST)\[',
                    r'print_r\s*\(\s*\$_(GET|POST|REQUEST)\[',
                ],
                'cwe': 'CWE-79',
                'cwe_name': 'Cross-Site Scripting (XSS)',
                'category': 'Input Validation',
                'severity': 'High',
                'remediation': 'Use htmlspecialchars() or proper escaping',
                'owasp': 'A03:2021 - Injection'
            },
            'authentication_bypass': {
                'patterns': [
                    r'if\s*\(\s*\$_(GET|POST|REQUEST)\[\'?[^\']*\'?\]\s*==\s*[\'"][^\'"]+[\'"]',
                    r'Auth::loginUsingId\s*\(\s*[^)]+\)',
                    r'password\s*==\s*[\'"][^\'"]+[\'"]',
                ],
                'cwe': 'CWE-287',
                'cwe_name': 'Authentication Failures',
                'category': 'Authentication',
                'severity': 'High',
                'remediation': 'Use Laravel authentication scaffolding with bcrypt',
                'owasp': 'A07:2021 - Identification and Authentication Failures'
            },
            'access_control': {
                'patterns': [
                    r'Route::get\s*\(\s*[\'"]/admin[^\'"]*[\'"]',
                    r'Route::post\s*\(\s*[\'"]/admin[^\'"]*[\'"]',
                    r'\$_SESSION\[\'?role\'?\]\s*==\s*[\'"]admin[\'"]',
                ],
                'cwe': 'CWE-285',
                'cwe_name': 'Broken Access Control',
                'category': 'Access Control',
                'severity': 'High',
                'remediation': 'Use middleware (auth, can) and implement proper authorization',
                'owasp': 'A01:2021 - Broken Access Control'
            },
            'input_validation': {
                'patterns': [
                    r'\$_(GET|POST|REQUEST)\[',
                    r'\$request->input\s*\(\s*[\'"][^\'"]*[\'"]\s*\)(?!\s*->validate)',
                ],
                'cwe': 'CWE-20',
                'cwe_name': 'Improper Input Validation',
                'category': 'Input Validation',
                'severity': 'Medium',
                'remediation': 'Use Laravel Request::validate() or filter_input()',
                'owasp': 'A03:2021 - Injection'
            },
            'session_security': {
                'patterns': [
                    r'session_start\s*\(\s*\)(?!\s*;.*?(secure|httponly|samesite))',
                    r'ini_set\s*\(\s*[\'"]session\.cookie_secure[\'"]\s*,\s*0',
                ],
                'cwe': 'CWE-614',
                'cwe_name': 'Insecure Session Management',
                'category': 'Session Security',
                'severity': 'Medium',
                'remediation': 'Set session.cookie_secure, session.cookie_httponly, and session.cookie_samesite',
                'owasp': 'A04:2021 - Insecure Design'
            },
            'error_disclosure': {
                'patterns': [
                    r'error_reporting\s*\(\s*E_ALL\s*\)',
                    r'display_errors\s*=\s*1',
                    r'die\s*\(\s*.*?mysql_error\s*\(\)',
                    r'mysqli_connect_error\s*\(\)',
                ],
                'cwe': 'CWE-209',
                'cwe_name': 'Information Disclosure',
                'category': 'Error Handling',
                'severity': 'Medium',
                'remediation': 'Disable display_errors in production; use error_log() for debugging',
                'owasp': 'A05:2021 - Security Misconfiguration'
            },
            'weak_crypto': {
                'patterns': [
                    r'md5\s*\(\s*\$_(GET|POST|REQUEST)',
                    r'sha1\s*\(\s*\$_(GET|POST|REQUEST)',
                ],
                'cwe': 'CWE-327',
                'cwe_name': 'Weak Cryptography',
                'category': 'Secure Storage',
                'severity': 'Low',
                'remediation': 'Use password_hash() with PASSWORD_DEFAULT',
                'owasp': 'A02:2021 - Cryptographic Failures'
            },
            'file_inclusion': {
                'patterns': [
                    r'include\s*\(\s*\$_(GET|POST|REQUEST)',
                    r'require\s*\(\s*\$_(GET|POST|REQUEST)',
                ],
                'cwe': 'CWE-98',
                'cwe_name': 'File Inclusion',
                'category': 'Input Validation',
                'severity': 'Low',
                'remediation': 'Validate file paths; use whitelist of allowed files',
                'owasp': 'A03:2021 - Injection'
            }
        }
    
    def analyze(self, code: str) -> List[Dict]:
        vulnerabilities = []
        lines = code.split('\n')
        
        for vuln_type, config in self.vulnerability_patterns.items():
            for pattern_str in config['patterns']:
                pattern = re.compile(pattern_str, re.IGNORECASE | re.MULTILINE)
                for line_num, line in enumerate(lines, 1):
                    if pattern.search(line):
                        exists = False
                        for existing in vulnerabilities:
                            if (existing['line'] == line_num and 
                                existing['cwe'] == config['cwe']):
                                exists = True
                                break
                        if not exists:
                            vulnerabilities.append({
                                'cwe': config['cwe'],
                                'cwe_name': config['cwe_name'],
                                'category': config['category'],
                                'severity': config['severity'],
                                'line': line_num,
                                'source': 'Static',
                                'message': f"Pattern matched: {pattern_str[:30]}...",
                                'remediation': config['remediation'],
                                'owasp': config.get('owasp', 'N/A'),
                                'confidence': 1.0,
                                'code_snippet': line.strip()
                            })
        
        self.vulnerability_count = len(vulnerabilities)
        return vulnerabilities

# --- ML Model Manager ---
class MLModelManager:
    def __init__(self):
        self.model = None
        self.vectorizer = None
        self.is_trained = False
        self.training_history = []
        self.feature_importance = None
        self.model_performance = {}
        self.accuracy = 0.0
    
    def prepare_training_data(self, code_samples, labels):
        if not code_samples or not labels:
            return None, None
        
        self.vectorizer = TfidfVectorizer(
            max_features=1000,
            ngram_range=(1, 3),
            stop_words='english',
            lowercase=True,
            min_df=2
        )
        X = self.vectorizer.fit_transform(code_samples)
        y = np.array(labels)
        return X, y
    
    def train(self, code_samples, labels):
        if len(code_samples) < 10:
            return False, "Need at least 10 samples for training"
        
        X, y = self.prepare_training_data(code_samples, labels)
        if X is None:
            return False, "Invalid training data"
        
        self.model = RandomForestClassifier(
            n_estimators=150,
            max_depth=12,
            min_samples_split=5,
            random_state=42,
            n_jobs=-1,
            class_weight='balanced'
        )
        
        cv_scores = cross_val_score(self.model, X, y, cv=5)
        self.model_performance['cv_scores'] = cv_scores.tolist()
        self.model_performance['cv_mean'] = np.mean(cv_scores)
        self.model_performance['cv_std'] = np.std(cv_scores)
        
        self.model.fit(X, y)
        self.feature_importance = self.model.feature_importances_
        
        predictions = self.model.predict(X)
        self.accuracy = accuracy_score(y, predictions)
        
        self.is_trained = True
        self.training_history.append({
            'timestamp': datetime.now().isoformat(),
            'samples': len(code_samples),
            'accuracy': self.accuracy,
            'cv_mean': np.mean(cv_scores)
        })
        
        return True, f"Model trained with {self.accuracy*100:.1f}% accuracy (CV: {np.mean(cv_scores)*100:.1f}%)"
    
    def predict(self, code: str) -> Dict:
        if not self.is_trained or self.model is None:
            return {'vulnerabilities': [], 'confidence': 0.0, 'message': 'Model not trained'}
        
        X_test = self.vectorizer.transform([code])
        probas = self.model.predict_proba(X_test)[0]
        prediction = self.model.predict(X_test)[0]
        confidence = max(probas)
        
        if prediction == 1:
            return {
                'vulnerabilities': [{
                    'cwe': 'CWE-89',
                    'cwe_name': 'SQL Injection (ML Detected)',
                    'category': 'Input Validation',
                    'severity': 'Critical',
                    'source': 'ML',
                    'confidence': confidence,
                    'remediation': 'Use parameterized queries',
                    'owasp': 'A03:2021 - Injection'
                }],
                'confidence': confidence,
                'message': f'Vulnerable ({confidence:.1%} confidence)'
            }
        else:
            return {
                'vulnerabilities': [],
                'confidence': confidence,
                'message': f'Secure ({confidence:.1%} confidence)'
            }
    
    def save_model(self, path: str):
        if self.model and self.vectorizer:
            with open(path, 'wb') as f:
                pickle.dump({
                    'model': self.model,
                    'vectorizer': self.vectorizer,
                    'feature_importance': self.feature_importance,
                    'model_performance': self.model_performance,
                    'accuracy': self.accuracy,
                    'training_history': self.training_history,
                    'timestamp': datetime.now().isoformat()
                }, f)
            return True
        return False
    
    def load_model(self, path: str):
        try:
            with open(path, 'rb') as f:
                data = pickle.load(f)
                self.model = data['model']
                self.vectorizer = data['vectorizer']
                self.feature_importance = data.get('feature_importance', None)
                self.model_performance = data.get('model_performance', {})
                self.accuracy = data.get('accuracy', 0.0)
                self.training_history = data.get('training_history', [])
                self.is_trained = True
            return True
        except:
            return False
    
    def get_performance_report(self) -> Dict:
        if not self.is_trained:
            return {'status': 'Not trained'}
        
        return {
            'status': 'Trained',
            'accuracy': f"{self.accuracy*100:.1f}%",
            'cv_mean': f"{self.model_performance.get('cv_mean', 0)*100:.1f}%",
            'cv_std': f"{self.model_performance.get('cv_std', 0)*100:.1f}%",
            'training_samples': self.training_history[-1].get('samples', 0) if self.training_history else 0,
            'feature_count': len(self.vectorizer.get_feature_names_out()) if self.vectorizer else 0
        }

# --- DEEPSEEK LLM Integration ---
def get_deepseek_explanation(vulnerabilities: List[Dict], api_key: str, code: str = "") -> str:
    """Get intelligent explanation from DeepSeek API."""
    if not api_key or not vulnerabilities:
        return ""
    
    # Clean the API key
    api_key = api_key.strip()
    
    # Validate API key format
    if not api_key.startswith('sk-') or len(api_key) < 20:
        return "⚠️ Invalid API key format. DeepSeek keys should start with 'sk-' and be at least 20 characters."
    
    # Build vulnerability summary
    vuln_text = "\n".join([
        f"- {v['cwe']}: {v.get('cwe_name', v['cwe'])} (Line {v.get('line', 'N/A')}) - {v.get('severity', 'Medium')} severity - OWASP: {v.get('owasp', 'N/A')}"
        for v in vulnerabilities
    ])
    
    # Build the prompt
    prompt = f"""You are a senior PHP security expert with 15+ years of experience. Analyze these vulnerabilities found in PHP code:

Vulnerabilities detected:
{vuln_text}

Provide a comprehensive security analysis including:

1. **Executive Summary**: Brief overview of the security posture
2. **Detailed Analysis**: For each vulnerability explain:
   - What it is and its root cause
   - Real-world impact and exploitation methods
   - OWASP Top 10 category
3. **Remediation Steps**: Step-by-step fixes with code examples
4. **Prevention Tips**: How to avoid these issues
5. **Risk Prioritization**: Which to fix first

Be practical, actionable, and professional. Use clear formatting with sections."""
    
    try:
        # DeepSeek API endpoint
        api_url = "https://api.deepseek.com/chat/completions"
        
        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json"
        }
        
        # DeepSeek models to try (in order of preference)
        models_to_try = [
            "deepseek-chat",      # DeepSeek-V3 (most capable)
            "deepseek-reasoner"   # DeepSeek-R1 (reasoning-focused)
        ]
        
        last_error = ""
        
        for model in models_to_try:
            try:
                payload = {
                    "model": model,
                    "messages": [
                        {"role": "system", "content": "You are a senior PHP security expert providing detailed vulnerability analysis. Respond in clear, structured English."},
                        {"role": "user", "content": prompt}
                    ],
                    "temperature": 0.3,
                    "max_tokens": 1500
                }
                
                response = requests.post(
                    api_url,
                    headers=headers,
                    json=payload,
                    timeout=60
                )
                
                if response.status_code == 200:
                    return response.json()["choices"][0]["message"]["content"]
                elif response.status_code == 401:
                    return """
⚠️ **Authentication Failed (Error 401)**

Your DeepSeek API key is invalid. Please:
1. Go to https://platform.deepseek.com/
2. Sign up for an account
3. Navigate to API Keys section
4. Create a new API key
5. Copy and paste the new key here

DeepSeek offers 5 million free tokens for new accounts!
"""
                elif response.status_code == 402:
                    return """
⚠️ **Insufficient Balance (Error 402)**

Your DeepSeek account needs credits. However, DeepSeek offers:
- **5 million free tokens** for new accounts (no credit card required!)
- Very low pricing: ~$0.27 per million tokens

**To get free credits:**
1. Go to https://platform.deepseek.com/
2. Your account should already have free credits
3. If not, contact DeepSeek support
"""
                elif response.status_code == 429:
                    return "⚠️ **Rate Limit Exceeded (Error 429)**\n\nYou've made too many requests. Wait a minute and try again. Free tier has generous limits."
                elif response.status_code == 404:
                    last_error = f"Model '{model}' not found"
                    continue
                else:
                    last_error = f"HTTP {response.status_code}: {response.text[:200]}"
                    continue
                    
            except requests.exceptions.Timeout:
                last_error = "Request timeout"
                continue
            except Exception as e:
                last_error = str(e)
                continue
        
        # If all models failed
        if "5 million free tokens" in str(last_error) or "free credits" in str(last_error):
            return f"""
⚠️ **DeepSeek Service Issue**

{last_error}

**Getting Started with DeepSeek (Free):**

1. Go to https://platform.deepseek.com/
2. Sign up for a free account
3. Navigate to API Keys
4. Create a new API key
5. Paste it here

DeepSeek offers **5 million free tokens** for new users!

**The tool works perfectly without LLM!** All static analysis and ML features are still available.
"""
        else:
            return f"""
⚠️ **DeepSeek Service Unavailable**

Could not connect to DeepSeek API. Tried multiple models.

**Last error:** {last_error}

**Getting Started with DeepSeek (Free):**

1. Go to https://platform.deepseek.com/
2. Sign up (no credit card required)
3. Get your API key from the dashboard
4. Paste it here

DeepSeek offers **5 million free tokens** - enough for hundreds of analyses!

**The tool works perfectly without LLM!** All static analysis features are still available.
"""
            
    except requests.exceptions.ConnectionError:
        return """
🌐 **Connection Error**

Could not connect to DeepSeek API. Please check your internet connection.

**Note:** DeepSeek API requires internet access. All other features (static analysis, ML detection) work offline.
"""
    except Exception as e:
        return f"❌ **DeepSeek Service Error**\n\n{str(e)}\n\nTry again later or use the tool without LLM."

# --- HTML Report Generator ---
def generate_report_html(results: Dict) -> str:
    findings = results['vulnerabilities']
    html = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <title>PHP Vulnerability Report</title>
        <style>
            body {{ font-family: Arial, sans-serif; margin: 40px; background: #f5f5f5; }}
            .container {{ max-width: 1200px; margin: 0 auto; background: white; padding: 30px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }}
            h1 {{ color: #2c3e50; border-bottom: 3px solid #3498db; padding-bottom: 10px; }}
            .summary {{ background: #f8f9fa; padding: 20px; border-radius: 8px; margin: 20px 0; }}
            .score {{ font-size: 2rem; font-weight: bold; color: #28a745; }}
            table {{ width: 100%; border-collapse: collapse; margin: 20px 0; }}
            th, td {{ border: 1px solid #ddd; padding: 12px; text-align: left; }}
            th {{ background: #3498db; color: white; }}
            .critical {{ background: #ffebee; }}
            .high {{ background: #fff3e0; }}
            .medium {{ background: #fff8e1; }}
            .low {{ background: #e8f5e9; }}
            .badge {{ padding: 2px 10px; border-radius: 12px; color: white; font-size: 0.8rem; }}
            .badge-critical {{ background: #dc3545; }}
            .badge-high {{ background: #fd7e14; }}
            .badge-medium {{ background: #ffc107; color: #333; }}
            .badge-low {{ background: #28a745; }}
            .footer {{ text-align: center; margin-top: 30px; color: #666; font-size: 0.9rem; border-top: 1px solid #ddd; padding-top: 20px; }}
        </style>
    </head>
    <body>
        <div class="container">
            <h1>🛡️ PHP Vulnerability Report</h1>
            <p>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
            
            <div class="summary">
                <h2>Security Summary</h2>
                <p>Total Vulnerabilities: <strong>{len(findings)}</strong></p>
                <p>Security Score: <span class="score">{results.get('security_score', 0):.0f}%</span></p>
                <p>Analysis Time: {results.get('analysis_time', 0):.2f} seconds</p>
            </div>
            
            <h2>Detailed Findings</h2>
            <table>
                <thead>
                    <tr>
                        <th>#</th>
                        <th>CWE</th>
                        <th>Name</th>
                        <th>OWASP</th>
                        <th>Category</th>
                        <th>Severity</th>
                        <th>Line</th>
                    </tr>
                </thead>
                <tbody>
    """
    
    for idx, f in enumerate(findings, 1):
        severity_class = f.get('severity', '').lower()
        html += f"""
            <tr class="{severity_class}">
                <td>{idx}</td>
                <td>{f['cwe']}</td>
                <td>{f['cwe_name']}</td>
                <td>{f.get('owasp', 'N/A')}</td>
                <td>{f['category']}</td>
                <td><span class="badge badge-{severity_class}">{f['severity']}</span></td>
                <td>{f['line'] if f['line'] > 0 else 'ML'}</td>
            </tr>
        """
    
    html += """
                </tbody>
            </table>
            <div class="footer">
                🔬 Generated by PHP Vulnerability Detection System
            </div>
        </div>
    </body>
    </html>
    """
    return html

# --- Main Application ---
def main():
    # Sidebar
    with st.sidebar:
        st.title("⚙️ Settings")
        
        analysis_mode = st.selectbox(
            "Analysis Mode",
            ["Hybrid (Static + ML)", "Static Only", "ML Only", "LLM Enhanced"]
        )
        
        ml_threshold = st.slider(
            "ML Confidence Threshold",
            min_value=0.1,
            max_value=0.9,
            value=0.3,
            step=0.05
        )
        
        st.divider()
        
        # LLM Settings - Updated for DeepSeek
        st.subheader("🤖 DeepSeek LLM Settings")
        st.caption("DeepSeek offers 5 million free tokens for new accounts!")
        use_llm = st.checkbox("Enable LLM Explanation", value=False)
        deepseek_key = st.text_input("DeepSeek API Key", type="password", 
                                     placeholder="sk-...") if use_llm else ""
        
        if use_llm and deepseek_key:
            st.info("🔑 Get your free API key at: https://platform.deepseek.com/")
        
        st.divider()
        
        # ML Training Section
        st.subheader("🧠 ML Training")
        st.info("Train the ML model with your own PHP samples")
        
        uploaded_json = st.file_uploader("Upload training data (JSON)", type=['json'])
        if uploaded_json:
            try:
                train_data = json.load(uploaded_json)
                st.success(f"Loaded {len(train_data)} training samples")
                
                vuln_count = sum(1 for item in train_data if item.get('label', 0) == 1)
                secure_count = len(train_data) - vuln_count
                col1, col2 = st.columns(2)
                col1.metric("Vulnerable Samples", vuln_count)
                col2.metric("Secure Samples", secure_count)
                
                if st.button("🚀 Train ML Model", type="primary"):
                    with st.spinner("Training model..."):
                        code_samples = [item['code'] for item in train_data]
                        labels = [item['label'] for item in train_data]
                        ml_manager = MLModelManager()
                        success, msg = ml_manager.train(code_samples, labels)
                        if success:
                            st.session_state.ml_manager = ml_manager
                            st.success(f"✅ {msg}")
                            st.session_state.model_performance = ml_manager.get_performance_report()
                        else:
                            st.error(f"Training failed: {msg}")
            except Exception as e:
                st.error(f"Error loading data: {e}")
        
        # Model Performance
        if st.session_state.get('model_performance'):
            perf = st.session_state.model_performance
            st.subheader("📊 Model Performance")
            col1, col2 = st.columns(2)
            col1.metric("Accuracy", perf.get('accuracy', 'N/A'))
            col2.metric("CV Score", perf.get('cv_mean', 'N/A'))
        
        st.divider()
        
        # Export
        st.subheader("📤 Export")
        if st.button("📥 Export JSON"):
            if 'results' in st.session_state:
                json_str = json.dumps(st.session_state.results, indent=2, default=str)
                st.download_button(
                    label="Download JSON",
                    data=json_str,
                    file_name=f"vuln_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
                    mime="application/json"
                )
        
        if st.button("📊 Export HTML"):
            if 'results' in st.session_state:
                html = generate_report_html(st.session_state.results)
                st.download_button(
                    label="Download HTML",
                    data=html,
                    file_name=f"report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html",
                    mime="text/html"
                )
        
        st.divider()
        
        # Model Management
        st.subheader("💾 Model Management")
        if st.button("Save Model"):
            if st.session_state.get('ml_manager') and st.session_state.ml_manager.is_trained:
                if st.session_state.ml_manager.save_model('model.pkl'):
                    st.success("Model saved!")
                    with open('model.pkl', 'rb') as f:
                        st.download_button(
                            label="Download Model",
                            data=f,
                            file_name="model.pkl",
                            mime="application/octet-stream"
                        )
                else:
                    st.error("Failed to save model")
        
        uploaded_model = st.file_uploader("Load Model", type=['pkl'])
        if uploaded_model:
            try:
                with tempfile.NamedTemporaryFile(delete=False, suffix='.pkl') as tmp:
                    tmp.write(uploaded_model.read())
                    tmp_path = tmp.name
                ml_manager = MLModelManager()
                if ml_manager.load_model(tmp_path):
                    st.session_state.ml_manager = ml_manager
                    st.session_state.model_performance = ml_manager.get_performance_report()
                    st.success("Model loaded successfully!")
                else:
                    st.error("Failed to load model")
                os.unlink(tmp_path)
            except Exception as e:
                st.error(f"Error loading model: {e}")
    
    # Main content
    st.title("🔒 Ultimate PHP Vulnerability Detector")
    st.markdown("""
    ### Advanced Security Analysis Tool for PHP Web Applications
    
    Features:
    - **Static Analysis**: 11 vulnerability categories mapped to CWE and OWASP Top 10
    - **Machine Learning**: Trainable ML model with cross-validation
    - **DeepSeek LLM Integration**: Intelligent explanations and remediation (5M free tokens!)
    - **Risk Assessment**: Prioritized vulnerability reporting with Security Score
    - **Export Options**: JSON and HTML report generation
    - **Detailed Fix Examples**: Complete code examples for each vulnerability
    """)
    
    # Input
    st.subheader("📥 Input PHP Code")
    
    input_method = st.radio("Select input method:", ["Paste Code", "Upload File", "Example"])
    
    code_input = ""
    
    if input_method == "Paste Code":
        code_input = st.text_area(
            "Paste your PHP code here:",
            height=300,
            placeholder="""<?php
// Paste your PHP code for analysis
?>"""
        )
    elif input_method == "Upload File":
        uploaded_file = st.file_uploader("Upload a .php file", type=['php'])
        if uploaded_file is not None:
            try:
                code_input = uploaded_file.read().decode('utf-8')
                st.success(f"✅ File '{uploaded_file.name}' loaded successfully")
                lines = len(code_input.split('\n'))
                chars = len(code_input)
                col1, col2 = st.columns(2)
                col1.metric("Lines", lines)
                col2.metric("Characters", chars)
            except Exception as e:
                st.error(f"Error reading file: {e}")
    else:
        example_code = """<?php
// ============================================
// VULNERABLE CONFIGURATION
// ============================================

// CRITICAL: Error reporting enabled in production
error_reporting(E_ALL);
ini_set('display_errors', 1);

// CRITICAL: Hardcoded database credentials
$db_host = 'localhost';
$db_user = 'root';
$db_pass = '';  // Default password
$db_name = 'vulnerable_app';

// SQL Injection Vulnerability
$conn = mysqli_connect($db_host, $db_user, $db_pass, $db_name);
if (!$conn) {
    die("Connection failed: " . mysqli_connect_error());
}

// HIGH: Session without security flags
session_start();

// HIGH: Unsafe query construction
$email = $_POST['email'];
$query = "SELECT * FROM users WHERE email = '" . $email . "'";
$result = mysqli_query($conn, $query);

// HIGH: Authentication bypass
if ($_POST['password'] == 'admin123') {
    $_SESSION['role'] = 'admin';
}

// MEDIUM: Weak crypto
$token = md5($email . time());

// MEDIUM: Information disclosure
echo "Debug: " . print_r($_SERVER, true);

// HIGH: XSS vulnerability
echo "Welcome " . $_GET['name'];

// HIGH: Command injection
system("ping " . $_POST['ip']);

// MEDIUM: File inclusion
include($_GET['page'] . '.php');

// LOW: Hardcoded API key
define('STRIPE_SECRET', 'sk_test_51H...');

// HIGH: Unprotected admin route
Route::get('/admin/delete-user', [AdminController::class, 'delete']);
?>"""
        code_input = example_code
        st.code(example_code, language='php')
    
    # Analysis button
    col1, col2, col3 = st.columns([1, 2, 1])
    with col2:
        analyze_button = st.button("🔍 Analyze Code", type="primary", use_container_width=True)
    
    if analyze_button and code_input.strip():
        with st.spinner("Analyzing PHP code..."):
            static_analyzer = UltimatePHPAnalyzer()
            start_time = time.time()
            
            static_vulns = []
            ml_vulns = []
            llm_explanation = ""
            
            if analysis_mode in ["Hybrid (Static + ML)", "Static Only", "LLM Enhanced"]:
                static_vulns = static_analyzer.analyze(code_input)
            
            if analysis_mode in ["Hybrid (Static + ML)", "ML Only"]:
                if 'ml_manager' in st.session_state and st.session_state.ml_manager.is_trained:
                    ml_result = st.session_state.ml_manager.predict(code_input)
                    ml_vulns = ml_result.get('vulnerabilities', [])
                    ml_vulns = [v for v in ml_vulns if v.get('confidence', 0) >= ml_threshold]
                else:
                    st.warning("ML model not trained. Using static analysis only.")
            
            all_vulns = []
            seen_keys = set()
            
            for v in static_vulns:
                key = f"{v['cwe']}_{v['line']}"
                if key not in seen_keys:
                    seen_keys.add(key)
                    all_vulns.append(v)
            
            for v in ml_vulns:
                key = f"{v['cwe']}_ml"
                if key not in seen_keys:
                    seen_keys.add(key)
                    all_vulns.append(v)
            
            # DeepSeek LLM Explanation (replaced OpenAI)
            if use_llm and deepseek_key and all_vulns:
                with st.spinner("Generating DeepSeek security analysis..."):
                    llm_explanation = get_deepseek_explanation(all_vulns, deepseek_key, code_input[:1000])
            
            risk_levels = {'Critical': 0, 'High': 0, 'Medium': 0, 'Low': 0}
            for v in all_vulns:
                severity = v.get('severity', 'Medium')
                if severity in risk_levels:
                    risk_levels[severity] += 1
            
            if all_vulns:
                weights = {'Critical': 10, 'High': 5, 'Medium': 2, 'Low': 1}
                total_weight = sum(weights.get(v.get('severity', 'Medium'), 1) for v in all_vulns)
                max_weight = len(all_vulns) * 10
                security_score = max(0, 100 - (total_weight / max_weight * 100))
            else:
                security_score = 100
            
            elapsed_time = time.time() - start_time
            
            st.session_state.results = {
                'vulnerabilities': all_vulns,
                'risk_levels': risk_levels,
                'total': len(all_vulns),
                'code': code_input,
                'static_count': len(static_vulns),
                'ml_count': len(ml_vulns),
                'llm_explanation': llm_explanation,
                'security_score': security_score,
                'analysis_time': elapsed_time,
                'timestamp': datetime.now().isoformat()
            }
            
            st.session_state.analysis_history.append({
                'timestamp': datetime.now().isoformat(),
                'vulnerabilities': len(all_vulns),
                'security_score': security_score,
                'time': elapsed_time
            })
    
    # Display results
    if 'results' in st.session_state:
        results = st.session_state.results
        vulnerabilities = results['vulnerabilities']
        
        st.subheader("📊 Security Overview")
        
        col1, col2, col3, col4, col5, col6 = st.columns(6)
        with col1:
            st.metric("Total Findings", results['total'])
        with col2:
            st.metric("Critical", results['risk_levels']['Critical'],
                     delta_color="inverse" if results['risk_levels']['Critical'] > 0 else "off")
        with col3:
            st.metric("High", results['risk_levels']['High'],
                     delta_color="inverse" if results['risk_levels']['High'] > 0 else "off")
        with col4:
            st.metric("Medium", results['risk_levels']['Medium'])
        with col5:
            st.metric("Low", results['risk_levels']['Low'])
        with col6:
            score_color = "normal" if results['security_score'] >= 70 else "inverse"
            st.metric("Security Score", f"{results['security_score']:.0f}%", delta_color=score_color)
        
        if results['total'] == 0:
            st.success("✅ No vulnerabilities detected! Your code appears secure.")
            st.balloons()
        else:
            st.warning(f"⚠️ Found {results['total']} potential vulnerabilities")
        
        if results['total'] > 0:
            col1, col2 = st.columns(2)
            
            with col1:
                risk_data = pd.DataFrame({
                    'Severity': ['Critical', 'High', 'Medium', 'Low'],
                    'Count': [results['risk_levels']['Critical'], 
                             results['risk_levels']['High'],
                             results['risk_levels']['Medium'],
                             results['risk_levels']['Low']]
                })
                risk_data = risk_data[risk_data['Count'] > 0]
                
                if not risk_data.empty:
                    fig_risk = px.pie(
                        risk_data, 
                        values='Count', 
                        names='Severity',
                        title='Risk Distribution',
                        color='Severity',
                        color_discrete_map={
                            'Critical': '#dc3545',
                            'High': '#fd7e14',
                            'Medium': '#ffc107',
                            'Low': '#28a745'
                        }
                    )
                    st.plotly_chart(fig_risk, use_container_width=True)
            
            with col2:
                cwe_counts = {}
                for v in vulnerabilities:
                    cwe = v['cwe']
                    cwe_counts[cwe] = cwe_counts.get(cwe, 0) + 1
                
                cwe_df = pd.DataFrame({
                    'CWE': list(cwe_counts.keys()),
                    'Count': list(cwe_counts.values())
                }).sort_values('Count', ascending=False).head(10)
                
                fig_cwe = px.bar(
                    cwe_df,
                    x='CWE',
                    y='Count',
                    title='Vulnerabilities by CWE',
                    color='Count',
                    color_continuous_scale='Reds',
                    text='Count'
                )
                fig_cwe.update_traces(textposition='outside')
                st.plotly_chart(fig_cwe, use_container_width=True)
            
            st.subheader("📋 Detailed Vulnerability Report")
            
            display_data = []
            for idx, v in enumerate(vulnerabilities, 1):
                display_data.append({
                    '#': idx,
                    'CWE': v['cwe'],
                    'Name': v['cwe_name'],
                    'OWASP': v.get('owasp', 'N/A'),
                    'Category': v['category'],
                    'Severity': v['severity'],
                    'Line': v['line'] if v['line'] > 0 else 'ML',
                    'Source': v['source'],
                    'Confidence': f"{v['confidence']:.0%}" if v['source'] == 'ML' else '100%'
                })
            
            st.dataframe(pd.DataFrame(display_data), use_container_width=True)
            
            st.subheader("📄 Highlighted Code")
            code_lines = results['code'].split('\n')
            vuln_lines = {v['line']: v for v in vulnerabilities if v['line'] > 0}
            
            html_lines = []
            for i, line in enumerate(code_lines, 1):
                if i in vuln_lines:
                    vuln = vuln_lines[i]
                    colors = {
                        'Critical': '#dc3545',
                        'High': '#fd7e14',
                        'Medium': '#ffc107',
                        'Low': '#28a745'
                    }
                    color = colors.get(vuln.get('severity', 'Medium'), '#ffc107')
                    
                    html_lines.append(
                        f'<div style="background-color: {color}22; padding: 2px 5px; margin: 1px 0; border-left: 4px solid {color};">'
                        f'<span style="color: #666; font-weight: bold;">{i:4d}</span> '
                        f'<span style="font-family: monospace;">{line}</span>'
                        f'<span style="margin-left: 10px; font-size: 0.8em; background: rgba(0,0,0,0.05); padding: 1px 8px; border-radius: 10px;">⚠️ {vuln["cwe"]}</span>'
                        f'</div>'
                    )
                else:
                    html_lines.append(
                        f'<div style="padding: 2px 5px; margin: 1px 0;">'
                        f'<span style="color: #999; font-weight: bold;">{i:4d}</span> '
                        f'<span style="font-family: monospace;">{line}</span>'
                        f'</div>'
                    )
            
            st.markdown(
                f'<div style="background: #f8f9fa; padding: 15px; border-radius: 5px; max-height: 500px; overflow-y: auto; font-family: monospace; font-size: 13px;">'
                f'{"".join(html_lines)}'
                f'</div>',
                unsafe_allow_html=True
            )
            
            if results.get('llm_explanation'):
                st.subheader("🤖 DeepSeek Security Analysis")
                st.markdown(results['llm_explanation'])
            
            st.subheader("🛠️ Remediation Guide with Code Examples")
            
            remediation_summary = {}
            for v in vulnerabilities:
                if v['cwe'] not in remediation_summary:
                    remediation_summary[v['cwe']] = {
                        'name': v['cwe_name'],
                        'severity': v['severity'],
                        'remediation': v['remediation'],
                        'owasp': v.get('owasp', 'N/A'),
                        'count': 1
                    }
                else:
                    remediation_summary[v['cwe']]['count'] += 1
            
            severity_order = {'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3}
            
            for cwe, info in sorted(remediation_summary.items(), 
                                   key=lambda x: severity_order.get(x[1]['severity'], 4)):
                with st.expander(f"🔧 {cwe}: {info['name']} ({info['count']} occurrences) - {info['severity']}"):
                    st.markdown(f"**📌 OWASP Category:** {info['owasp']}")
                    st.markdown(f"**📌 Recommendation:** {info['remediation']}")
                    
                    if cwe in FIX_EXAMPLES:
                        fix = FIX_EXAMPLES[cwe]
                        st.markdown(f"### {fix['title']}")
                        
                        col1, col2 = st.columns(2)
                        with col1:
                            st.markdown("**❌ Vulnerable Code:**")
                            st.code(fix['vulnerable'], language='php')
                        with col2:
                            st.markdown("**✅ Secure Code:**")
                            st.code(fix['secure'], language='php')
                        
                        st.markdown(f"**💡 Explanation:** {fix['explanation']}")
                        st.markdown(f"**⚠️ Impact:** {fix['impact']}")
                    else:
                        st.info("Detailed fix example not available for this CWE.")
    
    st.markdown("---")
    st.markdown(
        """
        <div style="text-align: center; color: #666; font-size: 0.9em;">
        🔬 Built for academic research: <strong>"Static Analysis Meets Artificial Intelligence: A Hybrid Framework for PHP Vulnerability Detection Using DeepSeek LLM and Machine Learning By Orji, Cyrus Ebere, MCPN"</strong><br>
        📊 Static Analysis + ML + DeepSeek LLM Integration • OWASP Top 10 Mapped • Complete Code Examples<br>
        🆓 DeepSeek offers 5 million free tokens for new accounts!
        </div>
        """,
        unsafe_allow_html=True
    )

if __name__ == "__main__":
    main()
