> ## Update (November 2026): decisions that changed since this plan was written
>
> The plan below is kept as the original record. The implementation in `malware_detection_platform/` differs in these ways:
>
> | Topic | Original plan | What was built |
> |---|---|---|
> | Hosting | Railway backend + Vercel static CDN | Everything on **Vercel** (Hobby plan). Uploads are sent in 3 MiB chunks because Vercel limits a request body to about 4.5 MB |
> | Database | MySQL | **Postgres (Neon)** in production, SQLite locally. Vercel has no MySQL |
> | Email | Not specified | **Resend** HTTP API through a custom Django email backend; templates editable in the admin console |
> | Detection | ML models (Windows model from EMBER) | **Rule-based only** for both Android and Windows. The ML training work in `ml_training/` is paused and unused by the app |
> | Licence and scope | Possible commercial use | **Non-commercial college project** |
> | Uploaded files | Stored | Deleted right after the scan. Only the report is kept |
> | Verdict label | Benign | Shown as **Clean** (stored value stays `BENIGN`) |
> | Scan limit | 30 scans per day | Removed |
> | Sign-in | Email verification optional | Sign-in is refused until the email address is confirmed |
> | Admin | Django admin only | A separate **staff console** at `/console/` (users, scans, threat list, email templates, Resend delivery, activity, sign-ins) with its own login page. Django admin stays for database edits |
> | Theme | Dark only | Light, dark or match-device, saved per account |
>
> ---
>
# 🚀 Flask to Django Migration Plan
## Professional Malware Detection Platform (Android + Windows)

---

## 📋 PROJECT OVERVIEW

**Current State:** Flask-based Android APK malware detection system  
**Target State:** Professional Django platform supporting both Android APK and Windows PE malware detection  
**Deployment:** Railway (Backend + MySQL) + Vercel (Static CDN - Optional)  
**Tech Stack:** Python Django + MySQL + Bootstrap 5 + Jinja2 Templates

---

## 🎯 PHASE 1: DJANGO MIGRATION & DATABASE SETUP
**Duration: 1-2 weeks**

### 1.1 Django Project Structure
```
malware_detection_platform/
├── manage.py
├── config/                      # Project settings
│   ├── __init__.py
│   ├── settings/
│   │   ├── __init__.py
│   │   ├── base.py             # Base settings
│   │   ├── development.py      # Dev settings
│   │   └── production.py       # Production settings
│   ├── urls.py
│   ├── wsgi.py
│   └── asgi.py
├── apps/
│   ├── accounts/               # User authentication
│   │   ├── models.py
│   │   ├── views.py
│   │   ├── forms.py
│   │   └── urls.py
│   ├── core/                   # Common utilities
│   ├── scanner/                # Malware scanning engine
│   │   ├── models.py
│   │   ├── views.py
│   │   ├── android_analyzer.py
│   │   ├── windows_analyzer.py
│   │   └── ml_models.py
│   └── dashboard/              # Analytics & reporting
├── static/                     # CSS, JS, images
│   ├── css/
│   │   ├── bootstrap.min.css
│   │   └── custom.css
│   ├── js/
│   │   ├── bootstrap.bundle.min.js
│   │   ├── chart.min.js
│   │   └── custom.js
│   └── img/
├── media/                      # User uploads (temporary)
├── templates/                  # HTML templates
│   ├── base.html
│   ├── includes/
│   ├── accounts/
│   ├── scanner/
│   └── pages/
├── ml_models/                  # Pickled ML models
├── requirements/
│   ├── base.txt
│   ├── development.txt
│   └── production.txt
├── .env.example
├── .gitignore
├── README.md
└── railway.toml                # Railway deployment config
```

### 1.2 Database Schema Design (MySQL)

#### User Management
```python
# apps/accounts/models.py
from django.contrib.auth.models import AbstractUser
from django.db import models
import uuid

class User(AbstractUser):
    """Extended user model with additional fields"""
    email = models.EmailField(unique=True)
    organization = models.CharField(max_length=255, blank=True)
    api_key = models.CharField(max_length=100, unique=True, default=uuid.uuid4)
    scan_quota = models.IntegerField(default=100)
    scans_used = models.IntegerField(default=0)
    is_premium = models.BooleanField(default=False)
    email_verified = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    class Meta:
        db_table = 'users'
        verbose_name = 'User'
        verbose_name_plural = 'Users'
```

#### Scan History & Results
```python
# apps/scanner/models.py
from django.db import models
from django.contrib.auth import get_user_model

User = get_user_model()

class ScanResult(models.Model):
    """Store malware scan results"""
    
    FILE_TYPE_CHOICES = [
        ('APK', 'Android APK'),
        ('EXE', 'Windows PE'),
    ]
    
    CLASSIFICATION_CHOICES = [
        ('BENIGN', 'Benign'),
        ('SUSPICIOUS', 'Suspicious'),
        ('MALWARE', 'Malware'),
    ]
    
    MODEL_CHOICES = [
        ('LogisticRegression', 'Logistic Regression'),
        ('ExtraTreeClassifier', 'Extra Tree Classifier'),
        ('RandomForest', 'Random Forest'),
        ('StackingClassifier', 'Stacking Classifier'),
    ]
    
    # Relationships
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='scans')
    
    # File Information
    file_name = models.CharField(max_length=255)
    file_hash = models.CharField(max_length=64, db_index=True)  # SHA-256
    file_size = models.BigIntegerField()  # Bytes
    file_type = models.CharField(max_length=10, choices=FILE_TYPE_CHOICES)
    file_url = models.URLField(blank=True)  # S3/Cloud storage URL
    
    # Analysis Results
    classification = models.CharField(max_length=20, choices=CLASSIFICATION_CHOICES, db_index=True)
    risk_score = models.IntegerField()  # 0-100
    ml_model_used = models.CharField(max_length=50, choices=MODEL_CHOICES)
    confidence = models.DecimalField(max_digits=5, decimal_places=2)  # Percentage
    
    # Detection Details (JSON fields)
    permissions = models.JSONField(default=dict)  # List of permissions found
    suspicious_indicators = models.JSONField(default=list)  # List of red flags
    dangerous_apis = models.JSONField(default=list)  # Suspicious API calls
    metadata = models.JSONField(default=dict)  # Package name, version, etc.
    
    # Performance Metrics
    scan_duration = models.DecimalField(max_digits=5, decimal_places=2)  # Seconds
    
    # Audit Information
    ip_address = models.GenericIPAddressField()
    user_agent = models.CharField(max_length=500, blank=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    
    class Meta:
        db_table = 'scan_results'
        ordering = ['-created_at']
        indexes = [
            models.Index(fields=['user', '-created_at']),
            models.Index(fields=['file_hash']),
            models.Index(fields=['classification', '-created_at']),
        ]
        verbose_name = 'Scan Result'
        verbose_name_plural = 'Scan Results'
    
    def __str__(self):
        return f"{self.file_name} - {self.classification}"
```

#### Threat Intelligence Database
```python
class ThreatSignature(models.Model):
    """Known malware signatures and threat intelligence"""
    
    SEVERITY_CHOICES = [
        ('LOW', 'Low'),
        ('MEDIUM', 'Medium'),
        ('HIGH', 'High'),
        ('CRITICAL', 'Critical'),
    ]
    
    hash_value = models.CharField(max_length=64, unique=True, db_index=True)
    threat_name = models.CharField(max_length=255)
    threat_family = models.CharField(max_length=100, blank=True)
    threat_type = models.CharField(max_length=100)  # Trojan, Ransomware, etc.
    severity = models.CharField(max_length=20, choices=SEVERITY_CHOICES)
    description = models.TextField()
    indicators = models.JSONField(default=list)  # IOCs
    mitigation = models.TextField(blank=True)
    
    # Tracking
    first_seen = models.DateTimeField()
    last_updated = models.DateTimeField(auto_now=True)
    source = models.CharField(max_length=100)  # VirusTotal, Internal, etc.
    is_active = models.BooleanField(default=True)
    
    class Meta:
        db_table = 'threat_signatures'
        ordering = ['-last_updated']
        verbose_name = 'Threat Signature'
        verbose_name_plural = 'Threat Signatures'
```

#### User Activity Logs
```python
class ActivityLog(models.Model):
    """Audit trail for user actions"""
    
    ACTION_CHOICES = [
        ('LOGIN', 'User Login'),
        ('LOGOUT', 'User Logout'),
        ('SCAN', 'File Scan'),
        ('DOWNLOAD', 'Report Download'),
        ('API_CALL', 'API Request'),
    ]
    
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='activities')
    action = models.CharField(max_length=20, choices=ACTION_CHOICES)
    description = models.CharField(max_length=500)
    ip_address = models.GenericIPAddressField()
    metadata = models.JSONField(default=dict)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    
    class Meta:
        db_table = 'activity_logs'
        ordering = ['-created_at']
```

---

## 🎨 PHASE 2: MODERN UI/UX REDESIGN
**Duration: 2-3 weeks**

### 2.1 Technology Stack
- **Frontend Framework:** Django Templates + Jinja2
- **CSS Framework:** Bootstrap 5.3
- **JavaScript:** Vanilla JS + jQuery (for interactivity)
- **Charts:** Chart.js 4.x
- **Icons:** Bootstrap Icons + Font Awesome 6
- **Animations:** AOS (Animate On Scroll) + CSS animations
- **AJAX:** Fetch API for dynamic updates
- **File Upload:** Dropzone.js or custom drag-and-drop

### 2.2 Design System (Bootstrap 5 Customization)
```css
/* static/css/custom.css */
:root {
  --bs-primary: #6366f1;     /* Indigo */
  --bs-secondary: #8b5cf6;   /* Purple */
  --bs-success: #10b981;     /* Green */
  --bs-warning: #f59e0b;     /* Amber */
  --bs-danger: #ef4444;      /* Red */
  --bs-info: #3b82f6;        /* Blue */
  --bs-light: #f9fafb;       /* Light Gray */
  --bs-dark: #1f2937;        /* Charcoal */
  
  --font-primary: 'Inter', 'Segoe UI', sans-serif;
}

body {
  font-family: var(--font-primary);
}

h1, h2, h3, h4, h5, h6 {
  font-weight: 700;
}

.card-hover {
  transition: transform 0.3s, box-shadow 0.3s;
}

.card-hover:hover {
  transform: translateY(-5px);
  box-shadow: 0 10px 30px rgba(0,0,0,0.15);
}

.bg-gradient-primary {
  background: linear-gradient(135deg, #6366f1 0%, #8b5cf6 100%);
}

.btn-gradient {
  background: linear-gradient(135deg, #6366f1, #8b5cf6);
  border: none;
  color: white;
}

.btn-gradient:hover {
  background: linear-gradient(135deg, #5558e3, #7c4de7);
  transform: translateY(-2px);
  box-shadow: 0 5px 15px rgba(99, 102, 241, 0.4);
}
```

### 2.3 Template Structure
```
templates/
├── base.html                    # Base template with navbar, footer
├── includes/
│   ├── navbar.html
│   ├── footer.html
│   ├── messages.html
│   └── pagination.html
├── accounts/
│   ├── login.html
│   ├── register.html
│   ├── profile.html
│   ├── password_reset.html
│   └── email_verify.html
├── scanner/
│   ├── dashboard.html           # Main dashboard
│   ├── upload.html              # File upload page
│   ├── scanning.html            # Real-time progress
│   ├── result.html              # Detailed results
│   └── history.html             # Scan history table
├── pages/
│   ├── home.html                # Landing page
│   ├── about.html
│   ├── features.html
│   ├── pricing.html
│   ├── docs.html                # API documentation
│   └── contact.html
└── errors/
    ├── 404.html
    ├── 500.html
    └── 403.html
```

### 2.4 Key UI Pages

#### 🏠 Landing Page Features
- Hero section with animated gradient background
- Feature showcase cards (Android + Windows support)
- Real-time statistics counter (animated)
- Testimonials carousel
- Pricing comparison table
- FAQ accordion
- Newsletter signup
- Footer with links

#### 🔐 Authentication Pages
- Clean login/register forms (Crispy Forms + Bootstrap 5)
- Password strength indicator
- Social auth buttons (optional)
- Password reset flow with email
- Email verification page
- Remember me functionality
- Real-time form validation

#### 📊 Dashboard Components
- Statistics cards with icons (total scans, threats, clean files)
- Line chart for scan activity (Chart.js)
- Pie chart for threat distribution
- Recent scans table (sortable, searchable)
- Quick actions (New Scan, View Reports)
- API key display with copy button
- Usage meter (quota remaining)

#### 🔍 Scanner Pages
- Tabbed interface: "Android APK" | "Windows PE"
- Drag-and-drop file upload zone
- File validation (size, type)
- Real-time upload progress bar
- Scanning animation/spinner
- Live status updates via AJAX

#### 📈 Results Page
- Header with file info and classification badge
- Risk score gauge (0-100)
- Detailed sections:
  - Permissions Analysis (table)
  - Suspicious Indicators (list with icons)
  - API Calls Detected (collapsible list)
  - File Metadata (key-value pairs)
  - Comparison with Threat DB
- Action buttons (Download PDF, Delete, Rescan)
- Share report functionality

#### 📜 Scan History
- Advanced filters (date range, file type, classification)
- Search by filename/hash
- Sortable columns
- Pagination (Bootstrap)
- Bulk actions dropdown
- Export to CSV button
- Delete confirmation modal

---

## 🖥️ PHASE 3: WINDOWS MALWARE DETECTION
**Duration: 2-3 weeks**

### 3.1 Windows PE Analysis Features

#### Static Analysis Components
```python
# apps/scanner/windows_analyzer.py

import pefile
import yara
import magic
import hashlib
from collections import Counter

class WindowsPEAnalyzer:
    """Comprehensive Windows PE file analysis"""
    
    SUSPICIOUS_IMPORTS = [
        'VirtualAllocEx', 'WriteProcessMemory', 'CreateRemoteThread',
        'NtCreateThreadEx', 'RtlCreateUserThread',
        'SetWindowsHookEx', 'GetAsyncKeyState',  # Keyloggers
        'InternetOpen', 'URLDownloadToFile',      # Network
        'CryptEncrypt', 'CryptDecrypt',           # Encryption
        'RegSetValueEx', 'RegDeleteKey',          # Registry
        'IsDebuggerPresent', 'CheckRemoteDebuggerPresent',  # Anti-debug
    ]
    
    PACKER_SIGNATURES = {
        'UPX': b'UPX!',
        'ASPack': b'aPLib',
        'PECompact': b'PEC2',
        'NSPack': b'NSPack',
    }
    
    def analyze_pe_file(self, file_path):
        """
        Perform comprehensive PE analysis
        Returns dict with all findings
        """
        results = {
            'classification': 'BENIGN',
            'risk_score': 0,
            'suspicious_indicators': [],
            'imports': [],
            'sections': [],
            'resources': [],
            'is_packed': False,
            'packer_type': None,
            'entropy': {},
            'signatures': [],
        }
        
        try:
            # Parse PE file
            pe = pefile.PE(file_path)
            
            # Basic PE info
            results['file_type'] = 'PE32+' if pe.OPTIONAL_HEADER.Magic == 0x20b else 'PE32'
            results['machine'] = pefile.MACHINE_TYPE[pe.FILE_HEADER.Machine]
            results['timestamp'] = pe.FILE_HEADER.TimeDateStamp
            
            # Check for suspicious imports
            results['imports'] = self._analyze_imports(pe)
            
            # Analyze sections
            results['sections'] = self._analyze_sections(pe)
            
            # Check entropy (packed files have high entropy)
            results['entropy'] = self._calculate_entropy(pe)
            
            # Detect packers
            results['is_packed'], results['packer_type'] = self._detect_packer(file_path)
            
            # Check digital signature
            results['is_signed'] = self._check_signature(pe)
            
            # Calculate risk score
            results['risk_score'] = self._calculate_risk_score(results)
            
            # Determine classification
            if results['risk_score'] >= 60:
                results['classification'] = 'MALWARE'
            elif results['risk_score'] >= 35:
                results['classification'] = 'SUSPICIOUS'
            else:
                results['classification'] = 'BENIGN'
            
            pe.close()
            
        except Exception as e:
            results['error'] = str(e)
            results['classification'] = 'ERROR'
        
        return results
    
    def _analyze_imports(self, pe):
        """Extract and analyze imported functions"""
        suspicious_count = 0
        imports = []
        
        if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll_name = entry.dll.decode('utf-8')
                for imp in entry.imports:
                    if imp.name:
                        func_name = imp.name.decode('utf-8')
                        imports.append({
                            'dll': dll_name,
                            'function': func_name
                        })
                        
                        if func_name in self.SUSPICIOUS_IMPORTS:
                            suspicious_count += 1
        
        return {
            'total': len(imports),
            'suspicious_count': suspicious_count,
            'details': imports[:100]  # Limit for storage
        }
    
    def _analyze_sections(self, pe):
        """Analyze PE sections for anomalies"""
        sections = []
        
        for section in pe.sections:
            name = section.Name.decode('utf-8').strip('\x00')
            entropy = section.get_entropy()
            
            sections.append({
                'name': name,
                'virtual_size': section.Misc_VirtualSize,
                'raw_size': section.SizeOfRawData,
                'entropy': round(entropy, 2),
                'is_suspicious': entropy > 7.0  # High entropy = packed/encrypted
            })
        
        return sections
    
    def _calculate_entropy(self, pe):
        """Calculate overall file entropy"""
        data = pe.write()
        if not data:
            return 0
        
        byte_counts = Counter(data)
        total = len(data)
        entropy = 0
        
        for count in byte_counts.values():
            p = count / total
            entropy -= p * (p and math.log2(p))
        
        return round(entropy, 2)
    
    def _detect_packer(self, file_path):
        """Detect if file is packed"""
        with open(file_path, 'rb') as f:
            data = f.read()
            
            for packer, signature in self.PACKER_SIGNATURES.items():
                if signature in data:
                    return True, packer
        
        return False, None
    
    def _check_signature(self, pe):
        """Check if PE file is digitally signed"""
        return hasattr(pe, 'DIRECTORY_ENTRY_SECURITY')
    
    def _calculate_risk_score(self, results):
        """Calculate overall risk score"""
        score = 0
        
        # Suspicious imports
        score += results['imports']['suspicious_count'] * 5
        
        # High entropy sections (packed)
        if results['is_packed']:
            score += 30
        
        # High entropy
        if results['entropy'] > 7.0:
            score += 20
        
        # No digital signature
        if not results['is_signed']:
            score += 15
        
        # Suspicious section names
        for section in results['sections']:
            if section['is_suspicious']:
                score += 10
        
        return min(score, 100)
```

#### Required Python Libraries
```txt
pefile>=2023.2.7
yara-python>=4.3.1
python-magic>=0.4.27
ssdeep>=3.4
pyimpfuzzy>=0.4
```

### 3.2 ML Model Training for Windows
- **Dataset:** Windows PE malware corpus (VirusShare, Ember dataset)
- **Features:**
  - Import function counts and types
  - Section characteristics (size, entropy, permissions)
  - PE header anomalies
  - String patterns (URLs, IPs, suspicious keywords)
  - Resource information
  - Entropy values
  - Packer detection
- **Models:** Same ensemble as Android (Random Forest, Extra Trees, Stacking)

---

## 🔒 PHASE 4: SECURITY & AUTHENTICATION
**Duration: 1 week**

### 4.1 Django Security Configuration

```python
# config/settings/production.py

# Security Settings
SECURE_SSL_REDIRECT = True
SESSION_COOKIE_SECURE = True
CSRF_COOKIE_SECURE = True
SECURE_BROWSER_XSS_FILTER = True
SECURE_CONTENT_TYPE_NOSNIFF = True
X_FRAME_OPTIONS = 'DENY'

# HTTPS
SECURE_HSTS_SECONDS = 31536000  # 1 year
SECURE_HSTS_INCLUDE_SUBDOMAINS = True
SECURE_HSTS_PRELOAD = True

# Password Validation
AUTH_PASSWORD_VALIDATORS = [
    {'NAME': 'django.contrib.auth.password_validation.UserAttributeSimilarityValidator'},
    {'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator', 'OPTIONS': {'min_length': 8}},
    {'NAME': 'django.contrib.auth.password_validation.CommonPasswordValidator'},
    {'NAME': 'django.contrib.auth.password_validation.NumericPasswordValidator'},
]

# Rate Limiting
RATELIMIT_ENABLE = True
RATELIMIT_USE_CACHE = 'default'
```

### 4.2 Authentication Features
- ✅ User registration with email verification
- ✅ Login/logout with session management
- ✅ Password reset via email
- ✅ Password strength validation
- ✅ API key authentication for API endpoints
- ✅ CSRF protection (Django built-in)
- ✅ Rate limiting (django-ratelimit)
- ✅ Brute force protection
- ✅ User activity logging

### 4.3 File Upload Security
```python
# apps/scanner/validators.py

ALLOWED_EXTENSIONS = {
    'APK': ['.apk'],
    'EXE': ['.exe', '.dll', '.sys']
}

MAX_FILE_SIZE = 100 * 1024 * 1024  # 100MB

def validate_file(file, file_type):
    """Validate uploaded file"""
    # Check extension
    ext = os.path.splitext(file.name)[1].lower()
    if ext not in ALLOWED_EXTENSIONS[file_type]:
        raise ValidationError(f"Invalid file type. Expected {file_type}")
    
    # Check size
    if file.size > MAX_FILE_SIZE:
        raise ValidationError("File too large. Max 100MB")
    
    # Check magic bytes
    file.seek(0)
    mime = magic.from_buffer(file.read(2048), mime=True)
    
    if file_type == 'APK' and mime != 'application/zip':
        raise ValidationError("Invalid APK file")
    
    if file_type == 'EXE' and not mime.startswith('application/'):
        raise ValidationError("Invalid PE file")
    
    file.seek(0)
    return True
```

---

## 🚀 PHASE 5: PRODUCTION DEPLOYMENT
**Duration: 2-3 weeks**

### 5.1 Railway Deployment Configuration

#### Project Structure for Deployment
```
├── railway.toml
├── Procfile
├── runtime.txt
├── requirements.txt
├── .env.example
└── config/
    └── settings/
        └── production.py
```

#### railway.toml
```toml
[build]
builder = "NIXPACKS"

[deploy]
startCommand = "python manage.py migrate && python manage.py collectstatic --noinput && gunicorn config.wsgi:application"
healthcheckPath = "/health/"
restartPolicyType = "ON_FAILURE"

[[deploy.healthcheckPaths]]
path = "/health/"
```

#### Procfile
```
web: gunicorn config.wsgi:application --bind 0.0.0.0:$PORT --workers 3
worker: celery -A config worker --loglevel=info
```

#### requirements.txt (Production)
```txt
# Django
Django==4.2.7
django-environ==0.11.2
mysqlclient==2.2.0

# Web Server
gunicorn==21.2.0
whitenoise==6.6.0

# Database & Cache
redis==5.0.1
celery==5.3.4

# Authentication
django-allauth==0.57.0
django-crispy-forms==2.1
crispy-bootstrap5==2.0.0

# Forms & Validation
django-ratelimit==4.1.0

# File Storage
boto3==1.29.7
django-storages==1.14.2

# ML & Analysis
scikit-learn==1.4.2
pandas==2.2.2
numpy==1.26.4
xgboost==2.0.3

# Android Analysis
python-magic==0.4.27

# Windows Analysis
pefile==2023.2.7
yara-python==4.3.1

# Monitoring
sentry-sdk==1.39.1

# Utilities
python-decouple==3.8
Pillow==10.1.0
```

### 5.2 Environment Variables (.env)
```bash
# Django
SECRET_KEY=your-secret-key-here
DEBUG=False
ALLOWED_HOSTS=your-domain.com,.railway.app

# Database (Railway MySQL)
DATABASE_URL=mysql://user:password@host:port/database

# Redis (Railway Redis)
REDIS_URL=redis://default:password@host:port

# Email
EMAIL_HOST=smtp.sendgrid.net
EMAIL_HOST_USER=apikey
EMAIL_HOST_PASSWORD=your-sendgrid-api-key
EMAIL_PORT=587
EMAIL_USE_TLS=True
DEFAULT_FROM_EMAIL=noreply@yourdomain.com

# AWS S3 (File Storage)
AWS_ACCESS_KEY_ID=your-access-key
AWS_SECRET_ACCESS_KEY=your-secret-key
AWS_STORAGE_BUCKET_NAME=malware-detection-files
AWS_S3_REGION_NAME=us-east-1

# Sentry (Error Tracking)
SENTRY_DSN=your-sentry-dsn

# Security
CSRF_TRUSTED_ORIGINS=https://your-domain.com
```

### 5.3 Database Migration Strategy
```bash
# Initial setup
python manage.py makemigrations
python manage.py migrate

# Create superuser
python manage.py createsuperuser

# Load initial data (threat signatures)
python manage.py loaddata threat_signatures.json

# Collect static files
python manage.py collectstatic --noinput
```

### 5.4 Performance Optimization

#### Database Optimization
- Proper indexing on frequently queried fields
- Use `select_related()` and `prefetch_related()` for queries
- Database connection pooling
- Query result caching with Redis

#### Caching Strategy
```python
# Cache scan results
CACHES = {
    'default': {
        'BACKEND': 'django_redis.cache.RedisCache',
        'LOCATION': env('REDIS_URL'),
        'OPTIONS': {
            'CLIENT_CLASS': 'django_redis.client.DefaultClient',
        },
        'KEY_PREFIX': 'malware_detection',
        'TIMEOUT': 3600,  # 1 hour
    }
}

# Cache templates
TEMPLATES[0]['OPTIONS']['loaders'] = [
    ('django.template.loaders.cached.Loader', [
        'django.template.loaders.filesystem.Loader',
        'django.template.loaders.app_directories.Loader',
    ]),
]
```

#### Static Files (Whitenoise + S3)
```python
# Serve static files with Whitenoise in production
MIDDLEWARE.insert(1, 'whitenoise.middleware.WhiteNoiseMiddleware')
STATICFILES_STORAGE = 'whitenoise.storage.CompressedManifestStaticFilesStorage'

# Or use S3 for all static/media
DEFAULT_FILE_STORAGE = 'storages.backends.s3boto3.S3Boto3Storage'
STATICFILES_STORAGE = 'storages.backends.s3boto3.S3StaticStorage'
```

### 5.5 Monitoring & Logging

#### Sentry Integration
```python
# config/settings/production.py
import sentry_sdk
from sentry_sdk.integrations.django import DjangoIntegration

sentry_sdk.init(
    dsn=env('SENTRY_DSN'),
    integrations=[DjangoIntegration()],
    traces_sample_rate=0.1,
    send_default_pii=False,
)
```

#### Custom Logging
```python
LOGGING = {
    'version': 1,
    'disable_existing_loggers': False,
    'formatters': {
        'verbose': {
            'format': '{levelname} {asctime} {module} {message}',
            'style': '{',
        },
    },
    'handlers': {
        'file': {
            'level': 'INFO',
            'class': 'logging.handlers.RotatingFileHandler',
            'filename': 'logs/django.log',
            'maxBytes': 1024 * 1024 * 10,  # 10MB
            'backupCount': 5,
            'formatter': 'verbose',
        },
    },
    'loggers': {
        'django': {
            'handlers': ['file'],
            'level': 'INFO',
            'propagate': True,
        },
        'apps.scanner': {
            'handlers': ['file'],
            'level': 'INFO',
        },
    },
}
```

### 5.6 CI/CD Pipeline (GitHub Actions)

```yaml
# .github/workflows/deploy.yml
name: Deploy to Railway

on:
  push:
    branches: [main]

jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
      
      - name: Set up Python
        uses: actions/setup-python@v4
        with:
          python-version: '3.11'
      
      - name: Install dependencies
        run: |
          pip install -r requirements/development.txt
      
      - name: Run tests
        run: |
          python manage.py test
      
      - name: Run linting
        run: |
          flake8 apps/
          black --check apps/
  
  deploy:
    needs: test
    runs-on: ubuntu-latest
    if: github.ref == 'refs/heads/main'
    steps:
      - uses: actions/checkout@v3
      
      - name: Deploy to Railway
        uses: bervProject/railway-deploy@main
        with:
          railway_token: ${{ secrets.RAILWAY_TOKEN }}
          service: malware-detection
```

---

## 📱 PHASE 6: ADDITIONAL FEATURES
**Duration: 2-4 weeks (Optional)**

### 6.1 RESTful API
```python
# apps/scanner/api/views.py
from rest_framework import viewsets, status
from rest_framework.decorators import action
from rest_framework.response import Response
from rest_framework.permissions import IsAuthenticated
from .serializers import ScanResultSerializer

class ScanViewSet(viewsets.ModelViewSet):
    """API endpoints for malware scanning"""
    serializer_class = ScanResultSerializer
    permission_classes = [IsAuthenticated]
    
    def get_queryset(self):
        return ScanResult.objects.filter(user=self.request.user)
    
    @action(detail=False, methods=['post'])
    def upload_apk(self, request):
        """Upload and scan APK file"""
        # Implementation
        pass
    
    @action(detail=False, methods=['post'])
    def upload_exe(self, request):
        """Upload and scan PE file"""
        # Implementation
        pass
```

### 6.2 Advanced Features
- 🔄 Real-time scanning status (WebSockets/Django Channels)
- 📧 Email notifications for critical threats
- 📊 Advanced analytics dashboard
- 🤖 PDF report generation
- 🔍 Batch scanning (multiple files)
- 🌍 Multi-language support (Django i18n)
- 👥 Team collaboration features
- 🔗 VirusTotal API integration
- 📱 Progressive Web App (PWA)
- 🌙 Dark mode toggle

---

## 📦 DELIVERABLES CHECKLIST

### ✅ Core Features
- [ ] Django project with MySQL database
- [ ] User authentication & authorization
- [ ] Android APK analysis (migrated from Flask)
- [ ] Windows PE analysis (new feature)
- [ ] 4 ML models integration
- [ ] Modern Bootstrap 5 UI
- [ ] Responsive design (mobile-friendly)
- [ ] Scan history & reports

### ✅ Security
- [ ] HTTPS/SSL enabled
- [ ] Secure user authentication
- [ ] Rate limiting implemented
- [ ] Input validation
- [ ] File upload security
- [ ] CSRF protection
- [ ] XSS prevention
- [ ] SQL injection protection (ORM)

### ✅ Production
- [ ] Railway deployment configured
- [ ] MySQL database setup
- [ ] Redis caching
- [ ] Static file serving (Whitenoise/S3)
- [ ] Error monitoring (Sentry)
- [ ] Logging configured
- [ ] CI/CD pipeline (GitHub Actions)
- [ ] Environment variables managed
- [ ] Database backups scheduled

### ✅ Documentation
- [ ] README.md with setup instructions
- [ ] API documentation (if API built)
- [ ] User guide
- [ ] Admin documentation
- [ ] Code comments
- [ ] Deployment guide

### ✅ Legal & Compliance
- [ ] Privacy policy page
- [ ] Terms of service page
- [ ] Cookie consent banner
- [ ] GDPR compliance (if needed)
- [ ] Data retention policy

---

## 📅 TIMELINE SUMMARY

| Phase | Description | Duration | Priority |
|-------|-------------|----------|----------|
| 1 | Django Migration & Database | 1-2 weeks | ⭐⭐⭐ HIGH |
| 2 | UI Redesign (Bootstrap 5) | 2-3 weeks | ⭐⭐⭐ HIGH |
| 3 | Windows PE Support | 2-3 weeks | ⭐⭐⭐ HIGH |
| 4 | Security & Authentication | 1 week | ⭐⭐⭐ HIGH |
| 5 | Production Deployment | 2-3 weeks | ⭐⭐⭐ HIGH |
| 6 | Advanced Features | 2-4 weeks | ⭐⭐ MEDIUM |

**Total Estimated Time:** 10-16 weeks (2.5-4 months)

---

## 💰 ESTIMATED COSTS (Monthly)

### Railway Deployment
- **Starter Plan:** $5/month
  - Web service
  - MySQL database
  - Redis cache
  - 500 hours execution time
  
- **Developer Plan:** $20/month (Recommended)
  - All starter features
  - More resources
  - Better performance
  - Priority support

### Additional Services
- **AWS S3 (File Storage):** $1-5/month (pay per use)
- **SendGrid (Email):** Free tier (100 emails/day) or $15/month
- **Sentry (Error Tracking):** Free tier (5K events/month) or $26/month
- **Domain + SSL:** $12-15/year (~$1/month)

**Total Monthly Cost:**
- **MVP/Testing:** $5-10/month
- **Production:** $25-50/month

---

## 🎯 NEXT STEPS

### Immediate Actions
1. ✅ Review and approve this migration plan
2. ⚙️ Set up development environment
3. 🗄️ Create Django project structure
4. 📊 Design and implement database models
5. 🎨 Create base templates with Bootstrap 5
6. 🔄 Migrate Flask code to Django views
7. 🚀 Deploy to Railway staging environment

### Key Decisions Needed
- [ ] Confirm timeline (MVP fast-track vs full build)
- [ ] Approve UI design direction (Bootstrap 5)
- [ ] Choose file storage (S3, Cloudinary, Railway volumes)
- [ ] Decide on optional features priority
- [ ] Select domain name
- [ ] Confirm budget allocation

### Questions to Address
1. Do you want social authentication (Google, GitHub)?
2. Should we implement API access for developers?
3. Need multi-language support?
4. Want dark mode theme?
5. Require GDPR compliance features?
6. Any specific security certifications needed?

---

## 📚 TECHNOLOGY STACK SUMMARY

### Backend (Python)
- **Framework:** Django 4.2+
- **Database:** MySQL 8.0
- **Cache:** Redis 7
- **Task Queue:** Celery
- **API:** Django REST Framework
- **Web Server:** Gunicorn

### Frontend
- **Templates:** Django Templates (Jinja2)
- **CSS:** Bootstrap 5.3
- **JavaScript:** Vanilla JS + jQuery
- **Charts:** Chart.js
- **Icons:** Bootstrap Icons + Font Awesome

### ML & Analysis
- **ML:** scikit-learn, XGBoost
- **Android:** python-magic, zipfile
- **Windows:** pefile, yara-python
- **Data:** pandas, numpy

### DevOps
- **Hosting:** Railway
- **CI/CD:** GitHub Actions
- **Monitoring:** Sentry
- **Storage:** AWS S3 or Railway volumes

---

## 🔥 MVP APPROACH (4-6 weeks)

If you want to launch faster:

### Week 1-2: Django Setup + Basic Auth
- Django project with MySQL
- User registration/login (no social auth)
- Basic dashboard

### Week 2-3: Android Migration
- Port Flask APK analysis to Django
- Simple upload form
- Results page

### Week 3-4: Windows Basic Support
- Basic PE analysis with pefile
- Detection using imports only
- Results display

### Week 4-5: UI Polish
- Apply Bootstrap 5 styling
- Professional landing page
- Clean dashboard

### Week 5-6: Deploy
- Railway deployment
- Domain setup
- Basic monitoring

**Then iterate** with ML improvements, advanced features, and optimizations.

---

## 📞 SUPPORT & MAINTENANCE

### Post-Launch Activities
- Monitor error logs (Sentry)
- Review user feedback
- Update ML models regularly
- Add new threat signatures
- Performance optimization
- Security patches
- Feature enhancements

### Recommended Maintenance Schedule
- **Daily:** Check error logs, monitor uptime
- **Weekly:** Review user activity, update threat DB
- **Monthly:** Security audits, performance review
- **Quarterly:** Major feature updates, ML model retraining

---

**Ready to begin? Let me know if you want to:**
1. Start with Phase 1 (Django migration)
2. Adjust any part of the plan
3. Focus on MVP approach first
4. Discuss technical details

🚀 Let's build something amazing!
