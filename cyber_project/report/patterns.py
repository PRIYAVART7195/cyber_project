# patterns.py
# This file contains all the "fingerprints" we use to detect secrets
# A regex (regular expression) is a pattern that matches text

SECRET_PATTERNS = {
    "AWS Access Key": r'AKIA[0-9A-Z]{16}',
    "AWS Secret Key": r'(?i)aws_secret_access_key\s*=\s*["\']?([A-Za-z0-9/+=]{40})["\']?',
    "GitHub Token": r'ghp_[A-Za-z0-9]{36}',
    "GitHub OAuth": r'gho_[A-Za-z0-9]{36}',
    "Google API Key": r'AIza[0-9A-Za-z\-_]{35}',
    "Stripe Secret Key": r'sk_live_[0-9a-zA-Z]{24,}',
    "Stripe Publishable Key": r'pk_live_[0-9a-zA-Z]{24,}',
    "Slack Token": r'xox[baprs]-[0-9A-Za-z\-]{10,}',
    "Slack Webhook": r'https://hooks\.slack\.com/services/[A-Za-z0-9+/]{44,}',
    "Private Key": r'-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----',
    "JWT Token": r'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9._-]{10,}\.[A-Za-z0-9_-]{10,}',
    "Database URL": r'(mysql|postgres|mongodb|redis):\/\/[^\s"\'<>]+',
    "Generic Password": r'(?i)(password|passwd|pwd)\s*=\s*["\']([^"\']{6,})["\']',
    "Generic API Key": r'(?i)(api_key|apikey|api-key)\s*=\s*["\']([A-Za-z0-9_\-]{16,})["\']',
    "Generic Secret": r'(?i)(secret|token)\s*=\s*["\']([A-Za-z0-9_\-]{16,})["\']',
    "Email + Password Combo": r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+\s*:\s*\S+',
    "Heroku API Key": r'[hH]eroku[^\w].*[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}',
    "Twilio API Key": r'SK[0-9a-fA-F]{32}',
    "SendGrid API Key": r'SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}',
    "Telegram Bot Token": r'[0-9]{9}:[A-Za-z0-9_\-]{35}',
}