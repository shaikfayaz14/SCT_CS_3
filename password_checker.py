#!/usr/bin/env python3
"""
Password Strength Checker (Task 03)
An interactive and command-line utility to evaluate password strength.
Evaluates: Length, Uppercase, Lowercase, Digits, Special Characters, Entropy, Common Passwords, and Leaked status.
"""

import argparse
import hashlib
import math
import secrets
import string
import sys
from typing import Dict, Any, List, Tuple

# Attempt to import rich, fallback to simple printing if not installed (though requirements.txt specifies it)
try:
    from rich.console import Console, Group
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text
    from rich.align import Align
    from rich.columns import Columns
    import requests
    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False
    import requests  # standard library fallback but requests is external too

# Global Console for Rich printing
if RICH_AVAILABLE:
    console = Console()
else:
    class DummyConsole:
        def print(self, *args, **kwargs):
            print(*args)
    console = DummyConsole()

def supports_unicode() -> bool:
    """Checks if the output stream supports unicode character writing."""
    try:
        "🔐🔑✓✗█░".encode(sys.stdout.encoding or "ascii")
        return True
    except Exception:
        return False

if supports_unicode():
    CHAR_LOCK = "🔐"
    CHAR_KEY = "🔑"
    CHAR_CHECK = "✓"
    CHAR_CROSS = "✗"
    CHAR_BAR_FULL = "█"
    CHAR_BAR_EMPTY = "░"
    CHAR_BULLET = "•"
else:
    CHAR_LOCK = "[SECURE]"
    CHAR_KEY = "[KEY]"
    CHAR_CHECK = "[OK]"
    CHAR_CROSS = "[X]"
    CHAR_BAR_FULL = "#"
    CHAR_BAR_EMPTY = "-"
    CHAR_BULLET = "-"

# Hardcoded dictionary of highly common passwords to warn users instantly
COMMON_PASSWORDS = {
    "password", "123456", "12345678", "123456789", "12345", "1234567", "1234567890",
    "qwerty", "password123", "admin", "welcome", "secret", "login", "letmein",
    "password12", "football", "monkey", "charlie", "hunter2", "princess", "solo",
    "password1", "111111", "123123", "admin123", "changeit", "password!", "oracle",
    "root", "security", "iloveyou", "mustang", "shadow", "superman", "killer", "system",
    "qwertyuiop", "1234567890", "pass123"
}

def calculate_entropy(password: str) -> float:
    """
    Calculates the Shannon entropy of the password based on character pool size.
    Formula: E = L * log2(R) where L is length, R is size of character pool.
    """
    if not password:
        return 0.0
    
    pool_size = 0
    if any(c.islower() for c in password):
        pool_size += 26
    if any(c.isupper() for c in password):
        pool_size += 26
    if any(c.isdigit() for c in password):
        pool_size += 10
    
    # Check for printable symbols
    special_chars = string.punctuation
    if any(c in special_chars for c in password) or any(not c.isalnum() and not c.isspace() for c in password):
        pool_size += 32
        
    if pool_size == 0:
        return 0.0
        
    entropy = len(password) * math.log2(pool_size)
    return entropy

def has_repeating_chars(password: str) -> bool:
    """Checks if password consists of a single character repeated over and over."""
    return len(set(password)) == 1 and len(password) > 2

def has_sequential_chars(password: str) -> bool:
    """Checks for sequential keyboard or alphabetic/numeric patterns (e.g. 1234, abcd)."""
    if len(password) < 4:
        return False
    for i in range(len(password) - 3):
        chunk = password[i:i+4]
        # Ascending sequence check (e.g., '1234' or 'abcd')
        if all(ord(chunk[j+1]) - ord(chunk[j]) == 1 for j in range(3)):
            return True
        # Descending sequence check (e.g., '4321' or 'dcba')
        if all(ord(chunk[j]) - ord(chunk[j+1]) == 1 for j in range(3)):
            return True
    return False

def check_hibp_api(password: str) -> Tuple[int, bool]:
    """
    Checks Have I Been Pwned API for password leaks using secure K-Anonymity.
    Only the first 5 chars of the SHA-1 hash are sent to the API.
    Returns: (leak_count, api_success)
    """
    sha1 = hashlib.sha1(password.encode('utf-8')).hexdigest().upper()
    prefix = sha1[:5]
    suffix = sha1[5:]
    url = f"https://api.pwnedpasswords.com/range/{prefix}"
    try:
        response = requests.get(url, timeout=3)
        if response.status_code == 200:
            for line in response.text.splitlines():
                parts = line.split(':')
                if parts[0] == suffix:
                    return int(parts[1]), True
            return 0, True
    except Exception:
        # Gracefully handle network timeouts/failures (e.g., offline usage)
        pass
    return 0, False

def generate_strong_password(length: int = 16) -> str:
    """
    Generates a cryptographically secure strong password.
    Ensures at least one lowercase, one uppercase, one digit, and one special character.
    """
    if length < 8:
        length = 12
        
    lowercase = string.ascii_lowercase
    uppercase = string.ascii_uppercase
    digits = string.digits
    special = "!@#$%^&*()_+-=[]{}|;:,.<>?"
    
    password = [
        secrets.choice(lowercase),
        secrets.choice(uppercase),
        secrets.choice(digits),
        secrets.choice(special)
    ]
    
    all_chars = lowercase + uppercase + digits + special
    password += [secrets.choice(all_chars) for _ in range(length - 4)]
    
    # Shuffle cryptographically securely
    secrets.SystemRandom().shuffle(password)
    return "".join(password)

def analyze_password(password: str) -> Dict[str, Any]:
    """
    Analyzes the password and returns a structured dictionary of metrics,
    strength classification, and improvement suggestions.
    """
    length = len(password)
    has_upper = any(c.isupper() for c in password)
    has_lower = any(c.islower() for c in password)
    has_digit = any(c.isdigit() for c in password)
    special_chars = string.punctuation
    has_special = any(c in special_chars for c in password) or any(not c.isalnum() and not c.isspace() for c in password)
    
    # Criteria scoring (0 to 5)
    score = 0
    if length >= 8: score += 1
    if has_upper: score += 1
    if has_lower: score += 1
    if has_digit: score += 1
    if has_special: score += 1
    
    entropy = calculate_entropy(password)
    
    is_common = password.lower() in COMMON_PASSWORDS
    is_repeating = has_repeating_chars(password)
    is_sequential = has_sequential_chars(password)
    
    # Grading System
    if length == 0:
        classification = "Empty"
        color = "cyan"
    elif is_common:
        classification = "Compromised (Very Common Password)"
        color = "bright_red"
    elif is_repeating:
        classification = "Very Weak (Repeating Pattern)"
        color = "bright_red"
    elif length < 6:
        classification = "Very Weak (Too Short)"
        color = "bright_red"
    else:
        # Standard grading based on length, score, and entropy
        if length < 8:
            classification = "Weak (Short Length)"
            color = "orange3"
        elif score <= 2 or entropy < 30:
            classification = "Weak"
            color = "orange3"
        elif score <= 4 or entropy < 55:
            classification = "Medium"
            color = "yellow"
        elif score == 5 and entropy >= 80:
            classification = "Very Strong"
            color = "bright_green"
        else:
            classification = "Strong"
            color = "green"
            
    # Recommendations
    feedback = []
    if length < 8:
        feedback.append(f"{CHAR_BULLET} Password is too short ({length} chars). Make it [green]12 or more[/green] characters.")
    elif length < 12:
        feedback.append(f"{CHAR_BULLET} Acceptable length ({length} chars) but could be longer. Target [green]12+[/green] characters.")
        
    if not has_lower:
        feedback.append(f"{CHAR_BULLET} Add [green]lowercase letters[/green] (a-z) to increase complexity.")
    if not has_upper:
        feedback.append(f"{CHAR_BULLET} Add [green]uppercase letters[/green] (A-Z) to increase complexity.")
    if not has_digit:
        feedback.append(f"{CHAR_BULLET} Add [green]numbers[/green] (0-9) to increase complexity.")
    if not has_special:
        feedback.append(f"{CHAR_BULLET} Add [green]special characters[/green] (e.g. !, @, #, $, %) to increase complexity.")
        
    if is_sequential:
        feedback.append(f"{CHAR_BULLET} Avoid keyboard or alphabetic sequences (like '1234' or 'abcd').")
    if is_repeating:
        feedback.append(f"{CHAR_BULLET} Avoid repeating the same character (like 'aaaa').")
        
    return {
        "length": length,
        "has_upper": has_upper,
        "has_lower": has_lower,
        "has_digit": has_digit,
        "has_special": has_special,
        "score": score,
        "entropy": entropy,
        "is_common": is_common,
        "is_repeating": is_repeating,
        "is_sequential": is_sequential,
        "classification": classification,
        "color": color,
        "feedback": feedback
    }

def print_ui_dashboard(password: str, check_online: bool = True, show_plain: bool = False):
    """Renders a beautiful console UI dashboard representing the password analysis."""
    if not RICH_AVAILABLE:
        # Fallback for plain terminal output
        metrics = analyze_password(password)
        print("==================================================")
        print("           PASSWORD STRENGTH ANALYSIS             ")
        print("==================================================")
        print(f"Password Evaluated: {password if show_plain else '*' * len(password)}")
        print(f"Strength: {metrics['classification'].upper()}")
        print(f"Entropy: {metrics['entropy']:.1f} bits")
        print(f"Met Criteria: {metrics['score']}/5")
        if metrics['feedback']:
            print("\nSuggestions:")
            for f in metrics['feedback']:
                print(f.replace("[green]", "").replace("[/green]", "").replace("[yellow]", "").replace("[/yellow]", ""))
        return

    # Using rich for premium terminal UI
    metrics = analyze_password(password)
    
    # Hide password or show first/last if masked
    if show_plain:
        disp_pwd = password
    else:
        if len(password) <= 2:
            disp_pwd = "*" * len(password)
        else:
            disp_pwd = password[0] + "*" * (len(password) - 2) + password[-1]
            
    # Build strength visual meter
    score_bar = CHAR_BAR_FULL * (metrics['score'] * 2) + CHAR_BAR_EMPTY * ((5 - metrics['score']) * 2)
    strength_meter = f"[{metrics['color']}]{score_bar} ({metrics['classification']})[/{metrics['color']}]"
    
    # Checklist Table
    table = Table(title="[bold blue]Security Checklist[/bold blue]", show_header=True, header_style="bold magenta", box=None)
    table.add_column("Criterion", style="dim", width=30)
    table.add_column("Status", justify="right")
    
    def status_marker(met: bool) -> str:
        return f"[bold green]{CHAR_CHECK} Met[/bold green]" if met else f"[bold red]{CHAR_CROSS} Missing[/bold red]"

    table.add_row("Length is 8 or more characters", status_marker(metrics['length'] >= 8))
    table.add_row("Contains lowercase letters (a-z)", status_marker(metrics['has_lower']))
    table.add_row("Contains uppercase letters (A-Z)", status_marker(metrics['has_upper']))
    table.add_row("Contains numbers (0-9)", status_marker(metrics['has_digit']))
    table.add_row("Contains special characters", status_marker(metrics['has_special']))
    
    # Summary Details
    details_table = Table(show_header=False, box=None)
    details_table.add_column("Key")
    details_table.add_column("Value")
    details_table.add_row("[cyan]Entropy[/cyan]", f"{metrics['entropy']:.1f} bits")
    
    # Dictionary breach text
    dict_status = "[bold red]COMPROMISED (Common!)[/bold red]" if metrics['is_common'] else "[bold green]Clean[/bold green]"
    details_table.add_row("[cyan]Dictionary Check[/cyan]", dict_status)
    
    # Breach Check
    if check_online and password:
        with console.status("[bold blue]Checking Have I Been Pwned database...[/bold blue]"):
            leak_count, success = check_hibp_api(password)
        
        if success:
            if leak_count > 0:
                breach_status = f"[bold red]Breached {leak_count:,} times![/bold red] (Change immediately!)"
            else:
                breach_status = "[bold green]Clean[/bold green] (Not found in known breaches)"
        else:
            breach_status = "[yellow]Skipped (Offline / Network Error)[/yellow]"
    else:
        breach_status = "[yellow]Skipped[/yellow]"
        
    details_table.add_row("[cyan]Breach Database[/cyan]", breach_status)

    # Suggestions / Feedback section
    feedback_text = ""
    if metrics['feedback']:
        feedback_text = "\n".join(metrics['feedback'])
    else:
        feedback_text = f"[bold green]{CHAR_CHECK} Excellent password! No improvements needed.[/bold green]"
        
    # Build Panel contents
    panel_content = []
    panel_content.append(f"[bold]Password Analyzed:[/bold] [cyan]{disp_pwd}[/cyan]")
    panel_content.append(f"[bold]Overall Strength:[/bold] {strength_meter}")
    panel_content.append("")
    panel_content.append(table)
    panel_content.append("")
    panel_content.append(details_table)
    panel_content.append("")
    
    # Add Feedback Box
    panel_content.append(Panel(feedback_text, title="[bold yellow]Suggestions for Improvement[/bold yellow]", border_style="yellow"))
    
    # Add Random Recommendation if password is weak/medium
    if metrics['classification'] in ["Weak", "Weak (Short Length)", "Very Weak (Too Short)", "Very Weak (Repeating Pattern)", "Compromised (Very Common Password)", "Medium"]:
        strong_suggestion = generate_strong_password(16)
        panel_content.append("")
        panel_content.append(f"[bold cyan]Tip:[/bold cyan] Try a secure random password like: [bold green]{strong_suggestion}[/bold green]")
        
    # Render everything nicely
    console.print(Panel(
        Group(*panel_content),
        title=f"[bold white]{CHAR_LOCK} Password Strength Checker[/bold white]",
        border_style=metrics['color'],
        expand=False,
        padding=(1, 2)
    ))

def main():
    parser = argparse.ArgumentParser(
        description="Password Strength Checker - Evaluate password criteria, complexity, entropy, and compromise status.",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("password", nargs="?", default=None, help="The password to check (optional). If not provided, runs interactive mode.")
    parser.add_argument("-s", "--show", action="store_true", help="Display the evaluated password in plain text instead of masking it.")
    parser.add_argument("--no-api", action="store_true", help="Disable checking the online Have I Been Pwned breach database.")
    parser.add_argument("-g", "--generate", action="store_true", help="Generate a secure strong password instead of checking one.")
    parser.add_argument("-l", "--length", type=int, default=16, help="Length of password to generate (default: 16).")
    
    args = parser.parse_args()
    
    # Check for generate argument
    if args.generate:
        strong_pwd = generate_strong_password(args.length)
        if RICH_AVAILABLE:
            console.print(Panel(
                f"Generated Strong Password:\n[bold green]{strong_pwd}[/bold green]\n\n[dim]Entropy: {calculate_entropy(strong_pwd):.1f} bits (Very Strong)[/dim]",
                title=f"{CHAR_KEY} Cryptographically Secure Password",
                border_style="green"
            ))
        else:
            print(f"Generated Strong Password: {strong_pwd}")
            print(f"Entropy: {calculate_entropy(strong_pwd):.1f} bits")
        return
        
    # Direct command line argument evaluation
    if args.password is not None:
        print_ui_dashboard(args.password, check_online=not args.no_api, show_plain=args.show)
        return

    # Interactive CLI Mode
    if RICH_AVAILABLE:
        console.print("[bold cyan]=== Password Strength Checker ===[/bold cyan]")
        console.print("Evaluate complexity, entropy, and breach vulnerability.")
        console.print("Type [bold yellow]exit[/bold yellow] or [bold yellow]quit[/bold yellow] to leave.")
        console.print()
    else:
        print("=== Password Strength Checker ===")
        print("Type 'exit' or 'quit' to leave.\n")
        
    # Run the interactive loop
    import getpass
    while True:
        try:
            # Use standard password input (masked) for privacy
            if RICH_AVAILABLE:
                console.print("[bold white]Enter password to evaluate (input is hidden): [/bold white]", end="")
                user_pwd = getpass.getpass("")
            else:
                user_pwd = getpass.getpass("Enter password to evaluate (input is hidden): ")
                
            if user_pwd.lower() in ['exit', 'quit']:
                break
                
            if not user_pwd:
                if RICH_AVAILABLE:
                    console.print("[yellow]Empty password. Please try again.[/yellow]")
                else:
                    print("Empty password. Please try again.")
                continue
                
            # Offer to show or mask
            show_plain = False
            if RICH_AVAILABLE:
                reveal = input("Reveal password in output? (y/N): ").strip().lower()
                if reveal in ['y', 'yes']:
                    show_plain = True
            else:
                reveal = input("Reveal password in output? (y/N): ").strip().lower()
                if reveal in ['y', 'yes']:
                    show_plain = True
                    
            print_ui_dashboard(user_pwd, check_online=not args.no_api, show_plain=show_plain)
            if RICH_AVAILABLE:
                console.print("-" * 50)
            else:
                print("-" * 50)
        except (KeyboardInterrupt, EOFError):
            print("\nExiting. Stay secure!")
            sys.exit(0)

if __name__ == "__main__":
    main()
