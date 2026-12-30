"""
utils/validators.py
Input validation and sanitization functions.
"""
import re


def validate_email(email: str) -> bool:
    """
    Validates an email address using a strict regex.
    
    Args:
        email: String to validate
        
    Returns:
        True if the email is valid, False otherwise
    """
    if not email or not isinstance(email, str):
        return False
    
    email = email.strip().lower()
    
    # Strict simplified RFC 5322 regex
    pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    
    if not re.match(pattern, email):
        return False
    
    # Additional validation: warn on known disposable email domains
    disposable_domains = [
        'tempmail.com', 'throwaway.email', 'guerrillamail.com',
        'mailinator.com', 'yopmail.com', '10minutemail.com'
    ]
    domain = email.split('@')[1]
    if domain in disposable_domains:
        print(f"[!] WARNING: Disposable email domain detected: {domain}")
    
    return True


def validate_phone_e164(phone: str) -> bool:
    """
    Validates a phone number in E.164 format.
    Format: +[country code 1-3 digits][number 6-14 digits]
    
    Args:
        phone: String to validate
        
    Returns:
        True if the phone number is valid in E.164 format, False otherwise
    """
    if not phone or not isinstance(phone, str):
        return False
    
    phone = phone.strip()
    
    # Regex for strict E.164 format
    pattern = r'^\+[1-9]\d{6,14}$'
    
    if not re.match(pattern, phone):
        return False
    
    return True


def normalize_phone(phone: str) -> str:
    """
    Attempts to normalize a phone number to E.164 format.
    
    Args:
        phone: Number in any format
        
    Returns:
        Number in E.164 format or empty string if it could not be normalized
    """
    if not phone:
        return ""
    
    # Remove non-numeric characters except +
    cleaned = re.sub(r'[^\d+]', '', phone)
    
    # If it does not start with +, assume the country code prefix is missing
    if not cleaned.startswith('+'):
        if cleaned.startswith('00'):
            cleaned = '+' + cleaned[2:]
        else:
            # Default behavior when no '+' prefix is present
            # In production the user should be prompted for the country code
            cleaned = '+' + cleaned
    
    return cleaned if validate_phone_e164(cleaned) else ""


def sanitize_text(text: str) -> str:
    """
    Sanitizes text to avoid injections or problematic characters.
    
    Args:
        text: String to sanitize
        
    Returns:
        Sanitized string
    """
    if not text:
        return ""
    # Remove control characters and line breaks
    text = re.sub(r'[\x00-\x1F\x7F-\x9F]', '', text)
    # Limit length to avoid issues
    return text[:200].strip()
