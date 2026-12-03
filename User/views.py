from django.shortcuts import render
from django.http import HttpResponseRedirect, JsonResponse
from datetime import datetime
# Create your views here.
from django.contrib.auth.models import User,auth
from django.contrib import messages
from .models import MaliciousBot
import logging

logger = logging.getLogger(__name__)

# Always import these basic modules
import re
import string
import hashlib
from urllib.parse import urlparse
import os
import traceback
import threading

# ML imports - made optional for local development
try:
    import numpy as np
    import pandas as pd
    from sklearn.model_selection import train_test_split
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import Pipeline
    import ipaddress
    ML_AVAILABLE = True
except ImportError as e:
    print(f"ML dependencies not available: {e}")
    print("Running in local mode without ML features")
    ML_AVAILABLE = False

# Try to import tldextract, but have a fallback
try:
    from tldextract import extract as tld_extract
    TLDEXTRACT_AVAILABLE = True
except ImportError:
    print("Warning: tldextract not available, using fallback domain extraction")
    TLDEXTRACT_AVAILABLE = False

# Global pipeline variable
pipeline = None
model_trained = False
_model_training_lock = threading.Lock()

# Define helper functions
def hash_encode(category):
    hash_object = hashlib.md5(str(category).encode())
    return int(hash_object.hexdigest(), 16) % (10 ** 8)

def extract_root_domain(url):
    """Extract root domain from URL with fallback method"""
    try:
        if TLDEXTRACT_AVAILABLE:
            extracted = tld_extract(url)
            root_domain = extracted.domain
            return root_domain
        else:
            # Fallback: simple extraction
            from urllib.parse import urlparse
            parsed = urlparse(url)
            domain = parsed.netloc or parsed.path
            # Remove 'www.' prefix if present
            if domain.startswith('www.'):
                domain = domain[4:]
            # Get the main domain part
            parts = domain.split('.')
            if len(parts) >= 2:
                return parts[-2]
            return domain
    except Exception as e:
        logger.warning("Root domain extraction failed: %s", type(e).__name__)
        return "unknown"

# Define feature extraction functions if ML is available
if ML_AVAILABLE:
    def get_url_length(url):
        prefixes = ['http://', 'https://']
        for prefix in prefixes:
            if url.startswith(prefix):
                url = url[len(prefix):]
        url = url.replace('www.', '')
        return len(url)

    def count_letters(url):
        return sum(char.isalpha() for char in url)

    def count_digits(url):
        return sum(char.isdigit() for char in url)

    def count_special_chars(url):
        special_chars = set(string.punctuation)
        return sum(char in special_chars for char in url)

    def has_shortening_service(url):
        pattern = re.compile(r'bit\.ly|goo\.gl|shorte\.st|go2l\.ink|x\.co|ow\.ly|t\.co|tinyurl|tr\.im|is\.gd|cli\.gs|'
                            r'yfrog\.com|migre\.me|ff\.im|tiny\.cc|url4\.eu|twit\.ac|su\.pr|twurl\.nl|snipurl\.com|'
                            r'short\.to|BudURL\.com|ping\.fm|post\.ly|Just\.as|bkite\.com|snipr\.com|fic\.kr|loopt\.us|'
                            r'doiop\.com|short\.ie|kl\.am|wp\.me|rubyurl\.com|om\.ly|to\.ly|bit\.do|t\.co|lnkd\.in|'
                            r'db\.tt|qr\.ae|adf\.ly|goo\.gl|bitly\.com|cur\.lv|tinyurl\.com|ow\.ly|bit\.ly|ity\.im|'
                            r'q\.gs|is\.gd|po\.st|bc\.vc|twitthis\.com|u\.to|j\.mp|buzurl\.com|cutt\.us|u\.bb|yourls\.org|'
                            r'x\.co|prettylinkpro\.com|scrnch\.me|filoops\.info|vzturl\.com|qr\.net|1url\.com|tweez\.me|v\.gd|'
                            r'tr\.im|link\.zip\.net')
        match = pattern.search(url)
        return int(bool(match))

    def abnormal_url(url):
        parsed_url = urlparse(url)
        hostname = parsed_url.hostname
        if hostname:
            hostname = str(hostname)
            match = re.search(hostname, url)
            if match:
                return 1
        return 0

    def secure_http(url):
        scheme = urlparse(url).scheme
        if scheme == 'https':
            return 1
        else:
            return 0

    def have_ip_address(url):
        pattern = r'(([01]?\d\d?|2[0-4]\d|25[0-5])\.([01]?\d\d?|2[0-4]\d|25[0-5])\.([01]?\d\d?|2[0-4]\d|25[0-5])\.' \
                r'([01]?\d\d?|2[0-4]\d|25[0-5])\/)|' \
                r'(([01]?\d\d?|2[0-4]\d|25[0-5])\.([01]?\d\d?|2[0-4]\d|25[0-5])\.([01]?\d\d?|2[0-4]\d|25[0-5])\.' \
                r'([01]?\d\d?|2[0-4]\d|25[0-5])\/)|' \
                r'((0x[0-9a-fA-F]{1,2})\.(0x[0-9a-fA-F]{1,2})\.(0x[0-9a-fA-F]{1,2})\.(0x[0-9a-fA-F]{1,2})\/)' \
                r'(?:[a-fA-F0-9]{1,4}:){7}[a-fA-F0-9]{1,4}|' \
                r'([0-9]+(?:\.[0-9]+){3}:[0-9]+)|' \
                r'((?:(?:\d|[01]?\d\d|2[0-4]\d|25[0-5])\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d|\d)(?:\/\d{1,2})?)'
        match = re.search(pattern, url)
        if match:
            return 1
        else:
            return 0

    def get_url_region(primary_domain):
        ccTLD_to_region = {
            ".ac": "Ascension Island", ".ad": "Andorra", ".ae": "United Arab Emirates", ".af": "Afghanistan",
            ".ag": "Antigua and Barbuda", ".ai": "Anguilla", ".al": "Albania", ".am": "Armenia",
            ".an": "Netherlands Antilles", ".ao": "Angola", ".aq": "Antarctica", ".ar": "Argentina",
            ".as": "American Samoa", ".at": "Austria", ".au": "Australia", ".aw": "Aruba",
            ".ax": "�& land Islands", ".az": "Azerbaijan", ".ba": "Bosnia and Herzegovina",
            ".bb": "Barbados", ".bd": "Bangladesh", ".be": "Belgium", ".bf": "Burkina Faso",
            ".bg": "Bulgaria", ".bh": "Bahrain", ".bi": "Burundi", ".bj": "Benin",
            ".bm": "Bermuda", ".bn": "Brunei Darussalam", ".bo": "Bolivia", ".br": "Brazil",
            ".bs": "Bahamas", ".bt": "Bhutan", ".bv": "Bouvet Island", ".bw": "Botswana",
            ".by": "Belarus", ".bz": "Belize", ".ca": "Canada", ".cc": "Cocos Islands",
            ".cd": "Democratic Republic of the Congo", ".cf": "Central African Republic",
            ".cg": "Republic of the Congo", ".ch": "Switzerland", ".ci": "Côte d'Ivoire",
            ".ck": "Cook Islands", ".cl": "Chile", ".cm": "Cameroon", ".cn": "China",
            ".co": "Colombia", ".cr": "Costa Rica", ".cu": "Cuba", ".cv": "Cape Verde",
            ".cw": "Curaçao", ".cx": "Christmas Island", ".cy": "Cyprus", ".cz": "Czech Republic",
            ".de": "Germany", ".dj": "Djibouti", ".dk": "Denmark", ".dm": "Dominica",
            ".do": "Dominican Republic", ".dz": "Algeria", ".ec": "Ecuador", ".ee": "Estonia",
            ".eg": "Egypt", ".er": "Eritrea", ".es": "Spain", ".et": "Ethiopia",
            ".eu": "European Union", ".fi": "Finland", ".fj": "Fiji", ".fk": "Falkland Islands",
            ".fm": "Federated States of Micronesia", ".fo": "Faroe Islands", ".fr": "France",
            ".ga": "Gabon", ".gb": "United Kingdom", ".gd": "Grenada", ".ge": "Georgia",
            ".gf": "French Guiana", ".gg": "Guernsey", ".gh": "Ghana", ".gi": "Gibraltar",
            ".gl": "Greenland", ".gm": "Gambia", ".gn": "Guinea", ".gp": "Guadeloupe",
            ".gq": "Equatorial Guinea", ".gr": "Greece", ".gs": "South Georgia and the South Sandwich Islands",
            ".gt": "Guatemala", ".gu": "Guam", ".gw": "Guinea-Bissau", ".gy": "Guyana",
            ".hk": "Hong Kong", ".hm": "Heard Island and McDonald Islands", ".hn": "Honduras",
            ".hr": "Croatia", ".ht": "Haiti", ".hu": "Hungary", ".id": "Indonesia",
            ".ie": "Ireland", ".il": "Israel", ".im": "Isle of Man", ".in": "India",
            ".io": "British Indian Ocean Territory", ".iq": "Iraq", ".ir": "Iran",
            ".is": "Iceland", ".it": "Italy", ".je": "Jersey", ".jm": "Jamaica",
            ".jo": "Jordan", ".jp": "Japan", ".ke": "Kenya", ".kg": "Kyrgyzstan",
            ".kh": "Cambodia", ".ki": "Kiribati", ".km": "Comoros", ".kn": "Saint Kitts and Nevis",
            ".kp": "North Korea", ".kr": "South Korea", ".kw": "Kuwait", ".ky": "Cayman Islands",
            ".kz": "Kazakhstan", ".la": "Laos", ".lb": "Lebanon", ".lc": "Saint Lucia",
            ".li": "Liechtenstein", ".lk": "Sri Lanka", ".lr": "Liberia", ".ls": "Lesotho",
            ".lt": "Lithuania", ".lu": "Luxembourg", ".lv": "Latvia", ".ly": "Libya",
            ".ma": "Morocco", ".mc": "Monaco", ".md": "Moldova", ".me": "Montenegro",
            ".mf": "Saint Martin", ".mg": "Madagascar", ".mh": "Marshall Islands",
            ".mk": "North Macedonia", ".ml": "Mali", ".mm": "Myanmar", ".mn": "Mongolia",
            ".mo": "Macao", ".mp": "Northern Mariana Islands", ".mq": "Martinique",
            ".mr": "Mauritania", ".ms": "Montserrat", ".mt": "Malta", ".mu": "Mauritius",
            ".mv": "Maldives", ".mw": "Malawi", ".mx": "Mexico", ".my": "Malaysia",
            ".mz": "Mozambique", ".na": "Namibia", ".nc": "New Caledonia", ".ne": "Niger",
            ".nf": "Norfolk Island", ".ng": "Nigeria", ".ni": "Nicaragua", ".nl": "Netherlands",
            ".no": "Norway", ".np": "Nepal", ".nr": "Nauru", ".nu": "Niue",
            ".nz": "New Zealand", ".om": "Oman", ".pa": "Panama", ".pe": "Peru",
            ".pf": "French Polynesia", ".pg": "Papua New Guinea", ".ph": "Philippines",
            ".pk": "Pakistan", ".pl": "Poland", ".pm": "Saint Pierre and Miquelon",
            ".pn": "Pitcairn", ".pr": "Puerto Rico", ".ps": "Palestine", ".pt": "Portugal",
            ".pw": "Palau", ".py": "Paraguay", ".qa": "Qatar", ".re": "Réunion",
            ".ro": "Romania", ".rs": "Serbia", ".ru": "Russia", ".rw": "Rwanda",
            ".sa": "Saudi Arabia", ".sb": "Solomon Islands", ".sc": "Seychelles",
            ".sd": "Sudan", ".se": "Sweden", ".sg": "Singapore", ".sh": "Saint Helena",
            ".si": "Slovenia", ".sj": "Svalbard and Jan Mayen", ".sk": "Slovakia",
            ".sl": "Sierra Leone", ".sm": "San Marino", ".sn": "Senegal", ".so": "Somalia",
            ".sr": "Suriname", ".ss": "South Sudan", ".st": "São Tomé and Príncipe",
            ".sv": "El Salvador", ".sx": "Sint Maarten", ".sy": "Syria", ".sz": "Eswatini",
            ".tc": "Turks and Caicos Islands", ".td": "Chad", ".tf": "French Southern Territories",
            ".tg": "Togo", ".th": "Thailand", ".tj": "Tajikistan", ".tk": "Tokelau",
            ".tl": "Timor-Leste", ".tm": "Turkmenistan", ".tn": "Tunisia", ".to": "Tonga",
            ".tp": "East Timor", ".tr": "Turkey", ".tt": "Trinidad and Tobago", ".tv": "Tuvalu",
            ".tw": "Taiwan", ".tz": "Tanzania", ".ua": "Ukraine", ".ug": "Uganda",
            ".uk": "United Kingdom", ".um": "United States Minor Outlying Islands", ".us": "United States",
            ".uy": "Uruguay", ".uz": "Uzbekistan", ".va": "Vatican City", ".vc": "Saint Vincent and the Grenadines",
            ".ve": "Venezuela", ".vg": "British Virgin Islands", ".vi": "U.S. Virgin Islands",
            ".vn": "Vietnam", ".vu": "Vanuatu", ".wf": "Wallis and Futuna", ".ws": "Samoa",
            ".ye": "Yemen", ".yt": "Réunion", ".yu": "Yugoslavia", ".za": "South Africa",
            ".zm": "Zambia", ".zw": "Zimbabwe"
        }

        for ccTLD in ccTLD_to_region:
            if primary_domain.endswith(ccTLD):
                return ccTLD_to_region[ccTLD]
        return "Global"

def train_model():
    global pipeline, model_trained
    if not ML_AVAILABLE:
        print("ML not available - skipping model training")
        return False

    if pipeline is not None and model_trained:
        return True  # Already trained

    with _model_training_lock:
        if pipeline is not None and model_trained:
            return True
        return _do_train_model()

def _do_train_model():
    global pipeline, model_trained
    try:
        # Load and preprocess data
        urls_data = pd.read_csv(r'static/dataset/Phishing.csv')
        urls_data["url_type"] = urls_data["type"].replace({
            'benign': 0,
            'defacement': 1,
            'phishing': 2,
            'malware': 3
        })

        # Apply feature extraction
        urls_data['url_len'] = urls_data['url'].apply(lambda x: get_url_length(str(x)))
        urls_data['letters_count'] = urls_data['url'].apply(lambda x: count_letters(x))
        urls_data['digits_count'] = urls_data['url'].apply(lambda x: count_digits(x))
        urls_data['special_chars_count'] = urls_data['url'].apply(lambda x: count_special_chars(x))
        urls_data['shortened'] = urls_data['url'].apply(lambda x: has_shortening_service(x))
        urls_data['abnormal_url'] = urls_data['url'].apply(lambda x: abnormal_url(x))
        urls_data['secure_http'] = urls_data['url'].apply(lambda x: secure_http(x))
        urls_data['have_ip'] = urls_data['url'].apply(lambda x: have_ip_address(x))
        urls_data['pri_domain'] = urls_data['url'].apply(lambda x: extract_root_domain(x))
        urls_data['url_region'] = urls_data['pri_domain'].apply(lambda x: hash_encode(get_url_region(str(x))))
        urls_data['root_domain'] = urls_data['pri_domain'].apply(lambda x: hash_encode(str(x)))
        urls_data.fillna(0, inplace=True)

        # Prepare training data
        x = urls_data.drop(columns=['url_type', 'url', 'pri_domain', 'type'])
        y = pd.to_numeric(urls_data['url_type'], errors='coerce')
        valid_mask = y.notna()
        x = x.loc[valid_mask]
        y = y.loc[valid_mask].astype(int)

        # Additional data cleaning
        x = x.fillna(0)
        x = x.replace([np.inf, -np.inf], 0)

        # Memory optimization: limit training data size
        max_samples = min(10000, len(x))  # Cap at 10k samples for memory efficiency
        if len(x) > max_samples:
            print(f"Limiting training data to {max_samples} samples for memory efficiency")
            indices = np.random.choice(len(x), max_samples, replace=False)
            x = x.iloc[indices]
            y = y.iloc[indices]

        print(f"Training data shape: {x.shape}")
        print(f"Target distribution: {y.value_counts()}")

        x_train, x_test, y_train, y_test = train_test_split(x, y, test_size=0.3, random_state=42)

        # Train the model with memory-efficient settings
        pipeline = Pipeline([
            ('classifier', RandomForestClassifier(
                n_estimators=50,  # Reduced from default 100
                max_depth=15,     # Limit tree depth
                min_samples_split=10,
                min_samples_leaf=5,
                n_jobs=1,  # Use single thread to avoid memory issues
                random_state=42
            ))
        ])

        try:
            pipeline.fit(x_train, y_train)
            model_trained = True
            print("Model trained successfully")
            return True
        except Exception as e:
            print(f"RandomForest training failed: {e}")
            # Fallback to LogisticRegression (more memory efficient)
            try:
                pipeline = Pipeline([
                    ('classifier', LogisticRegression(
                        random_state=42,
                        max_iter=1000,
                        solver='lbfgs',
                        n_jobs=1
                    ))
                ])
                pipeline.fit(x_train, y_train)
                model_trained = True
                print("Fallback model (LogisticRegression) trained successfully")
                return True
            except Exception as e2:
                print(f"Fallback model training also failed: {e2}")
                return False

    except Exception as e:
        print(f"Model training failed: {e}")
        return False

# Train the model when module loads (only in production/on Render)
import os
if os.environ.get('RENDER') or os.environ.get('PRODUCTION') or not os.path.exists('.git'):  # Detect production environment
    # Disable automatic training on module import to avoid memory issues on Render
    # Model will be trained lazily on first prediction request
    print("Running in production mode - model training will happen on first prediction request")

def index(request):
    return render(request,'index.html')

def register(request):
    if request.method == 'POST':
        try:
            logger.debug("register: POST received")
            
            # Get form data
            try:
                username = request.POST.get('username', '').strip()
                email = request.POST.get('email', '').strip()
                password = request.POST.get('password', '')
                password2 = request.POST.get('password2', '')
            except Exception as e:
                logger.exception("register: could not read form data")
                return render(request, 'register.html')

            # Validate inputs
            if not username or not email or not password:
                logger.info("register: rejected (missing fields)")
                messages.error(request, 'All fields are required')
                return render(request, 'register.html')

            # Check password match
            if password != password2:
                logger.info("register: rejected (password mismatch)")
                messages.info(request, 'Password not matching')
                return render(request, 'register.html')

            # Check email exists
            try:
                if User.objects.filter(email=email).exists():
                    logger.info("register: rejected (email already registered)")
                    messages.info(request, 'Email already exists')
                    return render(request, 'register.html')
            except Exception as e:
                logger.exception("register: database error while checking email")
                messages.error(request, 'A database error occurred. Please try again.')
                return render(request, 'register.html')

            # Check username exists
            try:
                if User.objects.filter(username=username).exists():
                    logger.info("register: rejected (username taken)")
                    messages.info(request, 'Username already exists')
                    return render(request, 'register.html')
            except Exception as e:
                logger.exception("register: database error while checking username")
                messages.error(request, 'A database error occurred. Please try again.')
                return render(request, 'register.html')

            # Create user in control database and provision isolated user MySQL database
            created_user = None
            try:
                import time
                t0 = time.perf_counter()
                created_user = User.objects.create_user(username=username, email=email, password=password)
                t_user = time.perf_counter()
                
                # Provision dedicated MySQL database for this user
                from User.db_manager import ensure_user_database
                ensure_user_database(created_user)
                t_prov = time.perf_counter()
                logger.info("register: user id=%s created (user %.3fs, workspace provisioning %.3fs)",
                            created_user.id, t_user - t0, t_prov - t_user)
                messages.success(request, 'Registration successful! Please login.')
                return HttpResponseRedirect('/login')
            except Exception as e:
                logger.exception("register: user or workspace creation failed")
                if created_user and created_user.id:
                    try:
                        created_user.delete()
                    except Exception:
                        pass
                messages.error(request, 'Error creating account and provisioning workspace. Please try again.')
                return render(request, 'register.html')


        except Exception as e:
            logger.exception("register: unexpected error")
            messages.error(request, 'An error occurred during registration')
            return render(request, 'register.html')
    else:
        return render(request, 'register.html')

def login(request):
    if request.method == 'POST':
        try:
            logger.debug("login: POST received")
            
            try:
                username = request.POST.get('username', '').strip()
                password = request.POST.get('password', '')
            except Exception as e:
                logger.exception("login: could not read form data")
                return render(request, 'login.html')

            if not username or not password:
                logger.info("login: rejected (missing fields)")
                messages.error(request, 'Username and password are required')
                return render(request, 'login.html')

            try:
                user = auth.authenticate(username=username, password=password)
                
                if user is not None:
                    logger.info("login: success user id=%s", user.id)
                    auth.login(request, user)
                    messages.success(request, f'Welcome back, {username}!')
                    return HttpResponseRedirect('/predict')
                else:
                    logger.info("login: authentication failed")
                    messages.info(request, 'Invalid credentials')
                    return render(request, 'login.html')
            except Exception as e:
                logger.exception("login: authentication error")
                messages.error(request, 'Authentication is temporarily unavailable. Please try again.')
                return render(request, 'login.html')
        except Exception as e:
            logger.exception("login: unexpected error")
            messages.error(request, 'An error occurred during login')
            return render(request, 'login.html')
    else:
        return render(request, 'login.html')

def adminlogin(request):
    if request.method == 'POST':
        try:
            logger.debug("adminlogin: POST received")
            
            try:
                username = request.POST.get('username', '').strip()
                password = request.POST.get('password', '')
            except Exception as e:
                logger.exception("adminlogin: could not read form data")
                return render(request, 'adminlogin.html')

            if not username or not password:
                logger.info("adminlogin: rejected (missing fields)")
                messages.error(request, 'Username and password are required')
                return render(request, 'adminlogin.html')

            try:
                user = auth.authenticate(username=username, password=password)

                if user is not None and user.is_superuser:
                    logger.info("adminlogin: success user id=%s", user.id)
                    auth.login(request, user)
                    messages.success(request, f'Welcome Admin, {username}!')
                    return HttpResponseRedirect('/adminhome')
                elif user is not None:
                    logger.warning("adminlogin: non-admin user id=%s refused", user.id)
                    messages.info(request, 'User authenticated but not an admin')
                    return render(request, 'adminlogin.html')
                else:
                    logger.info("adminlogin: authentication failed")
                    messages.info(request, 'Invalid credentials')
                    return render(request, 'adminlogin.html')
            except Exception as e:
                logger.exception("adminlogin: authentication error")
                messages.error(request, 'Authentication is temporarily unavailable. Please try again.')
                return render(request, 'adminlogin.html')
        except Exception as e:
            logger.exception("adminlogin: unexpected error")
            messages.error(request, 'An error occurred during admin login')
            return render(request, 'adminlogin.html')
    else:
        return render(request, 'adminlogin.html')

def adminhome(request):
    try:
        if request.user.is_superuser:
            data = MaliciousBot.objects.all()
            return render(request, 'adminhome.html', {'data': data})
        else:
            return HttpResponseRedirect('/adminlogin')
    except Exception as e:
        print(f"Adminhome error: {str(e)}")
        messages.error(request, 'An error occurred accessing admin home')
        return HttpResponseRedirect('/adminlogin')

# ---------------------------------------------------------------------------
# Prediction (Primary Analysis -> optional Secondary Deep Analysis)
# ---------------------------------------------------------------------------
PREDICT_RESULT_TTL_SECONDS = 15 * 60
_SUBMISSION_TOKEN_RE = re.compile(r'^[0-9a-f]{32}$')


def _new_submission_token():
    import uuid
    return uuid.uuid4().hex


def _render_predict(request, context=None):
    """Render predict.html with a fresh one-time submission token."""
    ctx = dict(context or {})
    ctx['submission_token'] = _new_submission_token()
    # Read directly (not via FallbackOrchestrator) so GET /predict does not import
    # every collector module; default mirrors FallbackOrchestrator.MAX_TOTAL_SECONDS.
    try:
        budget = int(float(os.environ.get('SECONDARY_ANALYSIS_MAX_SECONDS', 45)))
    except ValueError:
        budget = 45
    ctx.setdefault('secondary_budget_seconds', budget)
    return render(request, 'predict.html', ctx)


def _await_original_submission(result_key, request):
    """A duplicate POST of an in-flight submission: wait for the original's result
    instead of starting a second investigation (no second Scan row)."""
    import time
    from User.services.nikhil.orchestration_service import FallbackOrchestrator
    from django.core.cache import cache
    deadline = time.monotonic() + FallbackOrchestrator.budget_seconds() + 30
    while time.monotonic() < deadline:
        stored = cache.get(result_key)
        if stored is not None:
            ctx = dict(stored)
            ctx['notices'] = list(ctx.get('notices', [])) + [
                ('info', 'This form was submitted more than once; showing the result of the '
                         'original submission instead of running a second analysis.')]
            return ctx
        time.sleep(0.25)
    return {'notices': [('warning', 'This URL is still being analysed from an earlier submission. '
                                    'Its result will appear in History when it finishes.')]}


def _run_prediction(request, url, user):
    """Primary Analysis and, when uncertain, Secondary Deep Analysis. Returns template context."""
    import time
    from User.models import Domain, URL
    from User.services import get_confidence_threshold
    from User.services.ml_service import MLPredictionService
    from User.services.fallback_service import FallbackIntegrationService
    from User.services.nikhil.nikhil_service import NikhilService

    notices = []
    t_primary = time.perf_counter()
    if not model_trained:
        logger.info("predict: training Primary Analysis model on first request")
        if not train_model():
            logger.error("predict: Primary Analysis model training failed")
            return {'error': 'The Primary Analysis model could not be loaded. Please try again later.'}

    # 1. Normalize Domain and URL in the tenant database
    pri_domain = extract_root_domain(url)
    domain_obj, _ = Domain.objects.get_or_create(
        domain_name=str(pri_domain),
        defaults={'tld': os.path.splitext(str(pri_domain))[1] or None}
    )
    url_obj, _ = URL.objects.get_or_create(url=url, defaults={'domain': domain_obj, 'source': 'USER_SCAN'})

    # 2-3. Scan record + Primary Analysis (RandomForest)
    scan = MLPredictionService.create_scan_record(url_obj, user=user)
    pred_data = MLPredictionService.make_prediction(pipeline, url, scan)
    initial_prediction = pred_data['predicted_class']
    initial_confidence_float = pred_data['confidence']
    initial_confidence_str = f"{initial_confidence_float * 100:.2f}%"
    is_confident = pred_data['is_confident']
    threshold = get_confidence_threshold()
    primary_seconds = time.perf_counter() - t_primary
    logger.info("predict: scan %s Primary Analysis=%s confidence=%.4f threshold=%.2f confident=%s (%.2fs)",
                scan.id, initial_prediction, initial_confidence_float, threshold, is_confident, primary_seconds)

    context = {'url': url, 'scan_id': scan.id, 'primary_seconds': f"{primary_seconds:.2f}"}

    if is_confident:
        prediction_result = f"URL classified as: {initial_prediction} (Confidence: {initial_confidence_str})"
        try:
            MaliciousBot.objects.create(
                user=user, url=url, prediction=prediction_result,
                prediction_type=initial_prediction, confidence=initial_confidence_str)
        except Exception:
            logger.exception("predict: scan %s history row could not be saved", scan.id)
            notices.append(('warning', 'The result was produced but could not be added to your History.'))
        context.update({
            'is_confident': True,
            'status': 'CONFIDENT',
            'prediction': prediction_result,
            'prediction_type': initial_prediction,
            'confidence': initial_confidence_str,
            'model_name': 'RandomForest',
            'notices': notices,
        })
        return context

    # UNCERTAIN -> Secondary Deep Analysis
    logger.info("predict: scan %s uncertain — starting Secondary Deep Analysis", scan.id)
    t_secondary = time.perf_counter()
    analysis_result = NikhilService().analyze_uncertain_url({
        'scan_id': scan.id,
        'url': url,
        'initial_prediction': initial_prediction,
        'initial_confidence': initial_confidence_float,
        'scan_status': 'UNCERTAIN',
        'pari_features': pred_data.get('pari_features'),
    })
    secondary_seconds = time.perf_counter() - t_secondary

    fallback_processed = FallbackIntegrationService.process_fallback_result(analysis_result)
    forensic_status = analysis_result.get('forensic_status', 'UNKNOWN')
    investigation_complete = analysis_result.get('investigation_complete', True)
    incomplete_reasons = analysis_result.get('incomplete_reasons', [])
    logger.info("predict: scan %s Secondary Deep Analysis %.2fs; classification saved=%s; "
                "forensic evidence=%s; complete=%s",
                scan.id, secondary_seconds, fallback_processed.get('success'), forensic_status,
                investigation_complete)
    if not fallback_processed.get('success'):
        logger.error("predict: scan %s result not saved: %s", scan.id, fallback_processed.get('message'))

    final_classification = analysis_result.get('final_classification', 'Unknown')
    risk_level = analysis_result.get('risk_level', 'MEDIUM')
    risk_score = analysis_result.get('risk_score', 0.5)

    if not investigation_complete:
        notices.append(('warning', 'Secondary Deep Analysis was incomplete — '
                        + '; '.join(incomplete_reasons)
                        + '. The result is based only on the evidence that could be collected'
                        + (' and needs review.' if final_classification == 'Unknown' else '.')))
    if not fallback_processed.get('success'):
        notices.append(('danger', 'The analysis finished, but its result could not be saved to the scan '
                                  'database. It will not appear in investigation records.'))
    if forensic_status == 'STORED':
        pass
    elif forensic_status == 'NOT_CONFIGURED':
        notices.append(('info', 'Forensic evidence storage (MongoDB) is not configured; the detailed '
                                'evidence was kept in server memory only.'))
    else:
        notices.append(('warning', 'The classification was saved, but the detailed forensic evidence could '
                                   'not be stored in MongoDB (database unreachable). It is kept temporarily '
                                   'in server memory only and will be lost on restart.'))

    try:
        MaliciousBot.objects.create(
            user=user, url=url,
            prediction=(f"Primary Analysis: {initial_prediction} ({initial_confidence_str}) → "
                        f"Secondary Deep Analysis: {final_classification} "
                        f"(Risk: {risk_level}, Score: {risk_score:.2f})"),
            prediction_type=final_classification,
            confidence=f"Initial: {initial_confidence_str}, Risk: {risk_level}")
    except Exception:
        logger.exception("predict: scan %s history row could not be saved", scan.id)
        notices.append(('warning', 'The result was produced but could not be added to your History.'))

    context.update({
        'is_confident': False,
        'status': 'UNCERTAIN',
        'fallback_invoked': True,
        'initial_prediction': initial_prediction,
        'initial_confidence': initial_confidence_str,
        'final_classification': final_classification,
        'risk_level': risk_level,
        'risk_score': f"{risk_score:.2f}",
        'evidence_summary': analysis_result.get('evidence_summary', ''),
        'threat_indicators': analysis_result.get('threat_indicators', []),
        'mongo_ref': analysis_result.get('mongo_document_reference'),
        'forensic_status': forensic_status,
        'investigation_complete': investigation_complete,
        'incomplete_reasons': incomplete_reasons,
        'collector_timings': analysis_result.get('collector_timings', {}),
        'secondary_seconds': f"{secondary_seconds:.2f}",
        'corroboration': analysis_result.get('corroboration', {}),
        'module_statuses': analysis_result.get('module_statuses', {}),
        'evidence_breakdown': analysis_result.get('evidence_breakdown', {}),
        'ai_display': analysis_result.get('ai_display', {}),
        'threat_intel_display': analysis_result.get('threat_intel_display', {}),
        'prediction': (f"Secondary Deep Analysis Result: {final_classification} "
                       f"(Risk: {risk_level}, Score: {risk_score:.2f})"),
        'prediction_type': final_classification,
        'confidence': f"Initial: {initial_confidence_str} (Below {threshold * 100:.0f}% threshold)",
        'notices': notices,
    })
    return context


def predict(request):
    if request.method != 'POST':
        return _render_predict(request)

    user = request.user
    if not user.is_authenticated:
        messages.error(request, 'You must be logged in to make predictions')
        return HttpResponseRedirect('/login')

    url = (request.POST.get('url') or '').strip()
    if not url:
        return _render_predict(request, {'notices': [('danger', 'URL cannot be empty')]})

    if not ML_AVAILABLE:
        return _render_predict(request, {
            'prediction': "Mock prediction: URL appears safe (ML not available)",
            'url': url, 'prediction_type': "Safe", 'is_confident': True, 'confidence': "N/A",
            'notices': [('warning', 'Running in mock mode - ML dependencies not available')],
        })

    # Idempotency: each rendered form carries a one-time token. The first POST with a
    # token claims it atomically; repeats (double click, Enter + click, browser retry
    # of a dropped connection, page refresh) replay that result instead of creating
    # another Scan. Scoped per user so tokens cannot cross tenants.
    from django.core.cache import cache
    token = (request.POST.get('submission_token') or '').strip().lower()
    result_key = None
    if _SUBMISSION_TOKEN_RE.match(token):
        claim_key = f"predict:claim:{user.id}:{token}"
        result_key = f"predict:result:{user.id}:{token}"
        if not cache.add(claim_key, '1', PREDICT_RESULT_TTL_SECONDS):
            logger.info("predict: duplicate submission suppressed (user id=%s)", user.id)
            return _render_predict(request, _await_original_submission(result_key, request))

    try:
        context = _run_prediction(request, url, user)
    except Exception:
        logger.exception("predict: unexpected error")
        context = {'error': 'The analysis could not be completed because of an internal error. '
                            'Please try again.'}
    if result_key:
        cache.set(result_key, context, PREDICT_RESULT_TTL_SECONDS)
    return _render_predict(request, context)


def data(request):
    if not request.user.is_authenticated:
        messages.warning(request, 'Please log in to view your predictions')
        return HttpResponseRedirect('/login')

    try:
        if not ML_AVAILABLE:
            # Mock data for local development
            messages.info(request, 'Displaying mock data - ML not fully available')
            mock_data = [
                {'url': 'https://example.com', 'prediction': 'Mock: Benign', 'prediction_type': 'Benign', 'confidence': 'N/A', 'timestamp': '2024-01-01'},
                {'url': 'http://suspicious-site.ru', 'prediction': 'Mock: Phishing', 'prediction_type': 'Phishing', 'confidence': 'N/A', 'timestamp': '2024-01-02'},
            ]
            return render(request, 'data.html', {'data': mock_data})

        try:
            from User.models import HistoryClearEvent
            latest_clear = HistoryClearEvent.objects.order_by('-cleared_at').first()
            user_data = MaliciousBot.objects.all().order_by('-timestamp')
            if latest_clear:
                user_data = user_data.filter(timestamp__gt=latest_clear.cleared_at)

            data_list = []

            mongo_repo = None
            for item in user_data:
                try:
                    ti_info = None
                    if item.prediction and ('Fallback' in item.prediction or 'Deep Analysis' in item.prediction):  # legacy + current wording
                        try:
                            from User.models import Scan
                            scan = Scan.objects.filter(url__url=item.url).order_by('-id').first()
                            if scan:
                                if mongo_repo is None:
                                    from User.services.nikhil.mongodb_repository import MongoDBRepository
                                    mongo_repo = MongoDBRepository()
                                evidence_doc = mongo_repo.get_evidence(scan.id)
                                if evidence_doc and 'threat_intelligence' in evidence_doc:
                                    ti_doc = evidence_doc['threat_intelligence']
                                    sources = ti_doc.get('sources', {})
                                    ti_info = {
                                        'threatfox': sources.get('threatfox', {}).get('status', 'NO_MATCH'),
                                        'urlhaus': sources.get('urlhaus', {}).get('status', 'NO_MATCH'),
                                        'abuseipdb': f"{sources.get('abuseipdb', {}).get('abuse_confidence_score', 0)}% abuse confidence",
                                        'local_sql': f"{sources.get('local_sql', {}).get('known_malicious_in_domain', 0)} historical malicious" if sources.get('local_sql', {}).get('known_malicious_in_domain', 0) > 0 else "No historical indicator",
                                        'trusted_domain': sources.get('trusted_domain', {}).get('category') or ("Verified" if sources.get('trusted_domain', {}).get('is_known') else "Not Listed")
                                    }
                        except Exception as e:
                            logger.debug(f"Could not load TI history details for {item.url}: {e}")

                    data_list.append({
                        'id': item.id,
                        'url': item.url,
                        'prediction': item.prediction,
                        'prediction_type': item.prediction_type,
                        'confidence': item.confidence,
                        'timestamp': item.timestamp.strftime('%Y-%m-%d %H:%M:%S') if item.timestamp else 'N/A',
                        'threat_intel': ti_info
                    })
                except Exception as e:
                    print(f"Error processing data item: {str(e)}")
                    continue

            if not data_list:
                messages.info(request, 'No prediction history found. Make a prediction to get started!')

            return render(request, 'data.html', {'data': data_list})

        except Exception as e:
            error_msg = f"Error retrieving prediction history: {str(e)}"
            print(error_msg)
            messages.error(request, error_msg)
            return render(request, 'data.html', {'data': [], 'error': error_msg})

    except Exception as e:
        error_msg = f"Critical error in data view: {str(e)}"
        print(error_msg)
        messages.error(request, error_msg)
        return render(request, 'data.html', {'error': error_msg})

def clear_history(request):
    """
    Non-destructive history visibility reset.
    Does NOT delete any record from MySQL or MongoDB.
    Inserts a HistoryClearEvent timestamp so older scans are hidden from the UI.
    """
    if not request.user.is_authenticated:
        messages.warning(request, 'Please log in to clear history view')
        return HttpResponseRedirect('/login')
        
    if request.method == 'POST':
        from django.utils import timezone
        from User.models import HistoryClearEvent
        HistoryClearEvent.objects.create(
            user_id=request.user.id,
            cleared_at=timezone.now()
        )
        messages.info(request, "History cleared from view. Your records remain stored securely.")
        return HttpResponseRedirect('/data')
    return HttpResponseRedirect('/data')

def logout(request):

    auth.logout(request)
    return HttpResponseRedirect('/')

def health(request):
    """Health check endpoint for monitoring.

    Confirms that the Django application is running and that the core
    (maliciousbot_core) database connection is available. Deliberately cheap:
    it never trains a model and never triggers fallback/analysis work.
    Returns 503 when the core database cannot be reached.
    """
    from django.db import connection

    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1")
            cursor.fetchone()
    except Exception as e:
        db_message = str(e)
        print(f"Health check - Database error: {db_message}")
        return JsonResponse({
            'status': 'error',
            'message': f'Database error: {db_message}',
            'database': connection.settings_dict.get('ENGINE', 'unknown'),
        }, status=503)

    return JsonResponse({
        'status': 'ok',
        'message': 'Database connection is working',
        'database': connection.settings_dict.get('ENGINE', 'unknown'),
    })

def status(request):
    """Comprehensive status endpoint with detailed diagnostics"""
    try:
        import platform
        import sys
        
        # Database status
        db_status = "OK"
        db_user_count = 0
        db_prediction_count = 0
        db_message = ""

        try:
            from django.db import connection
            with connection.cursor() as cursor:
                cursor.execute("SELECT 1")
            db_user_count = User.objects.count()
            db_prediction_count = MaliciousBot.objects.count()
            db_message = "Database operational"
        except Exception as e:
            db_status = "ERROR"
            db_message = str(e)
            print(f"Status endpoint - Database error: {db_message}")

        # System information
        try:
            import psutil
            memory_info = psutil.virtual_memory()
            cpu_percent = psutil.cpu_percent(interval=0.1)
            memory_percent = memory_info.percent
            memory_available_mb = memory_info.available / (1024 * 1024)
        except ImportError:
            print("psutil not available - system metrics unavailable")
            cpu_percent = "N/A (psutil not installed)"
            memory_percent = "N/A (psutil not installed)"
            memory_available_mb = "N/A (psutil not installed)"
        except Exception as e:
            print(f"System metrics error: {str(e)}")
            cpu_percent = "N/A"
            memory_percent = "N/A"
            memory_available_mb = "N/A"

        # Model status
        try:
            # Estimate model size
            model_size_bytes = sys.getsizeof(pipeline) if pipeline else 0
            model_size_mb = model_size_bytes / (1024 * 1024)
        except Exception as e:
            model_size_mb = "N/A"
            print(f"Model size check error: {str(e)}")

        # Build comprehensive response
        response_data = {
            "status": "operational" if db_status == "OK" else "degraded",
            "timestamp": str(datetime.now()),
            "environment": {
                "platform": platform.system(),
                "python_version": platform.python_version(),
                "request_user": str(request.user) if request.user else "anonymous",
                "is_authenticated": request.user.is_authenticated if request.user else False
            },
            "database": {
                "status": db_status,
                "message": db_message,
                "users": db_user_count,
                "predictions": db_prediction_count
            },
            "system_resources": {
                "cpu_usage_percent": cpu_percent,
                "memory_usage_percent": memory_percent,
                "memory_available_mb": memory_available_mb if isinstance(memory_available_mb, str) else f"{memory_available_mb:.2f}"
            },
            "ml_system": {
                "ml_available": ML_AVAILABLE,
                "model_trained": model_trained,
                "model_size_mb": model_size_mb if isinstance(model_size_mb, str) else f"{model_size_mb:.2f}",
                "tldextract_available": TLDEXTRACT_AVAILABLE
            },
            "application": {
                "version": "1.0.0",
                "name": "MaliciousBot Phishing Detector",
                "deployment": "Render.com" if os.environ.get('RENDER') else "Local"
            },
            "endpoints_available": {
                "index": "/",
                "register": "/register",
                "login": "/login",
                "adminlogin": "/adminlogin",
                "predict": "/predict",
                "data": "/data",
                "adminhome": "/adminhome",
                "health": "/health",
                "status": "/status",
                "logout": "/logout"
            }
        }

        print(f"Status check performed: Application operational, DB: {db_status}, ML: {ML_AVAILABLE}")
        return JsonResponse(response_data)

    except Exception as e:
        error_msg = f"Status endpoint error: {str(e)}"
        print(error_msg)
        return JsonResponse({
            "status": "error",
            "message": error_msg,
            "timestamp": str(datetime.now())
        }, status=500)
