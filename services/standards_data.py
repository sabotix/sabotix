"""OWASP Top 10 (2025 & 2021) Security Standards Catalog & Offline Knowledge Base.

Provides structured, self-contained educational and remediation references for
Sabotix. Ensures developers and security engineers have immediate access
to secure coding standards in air-gapped, offline, or enterprise intranet environments
without relying on external documentation that can 404 or suffer link rot.

OWASP-09b: the 2025 guide's prose (summary, impact, common weaknesses,
prevention checklist, attack scenarios) is marked with ``N_`` for the catalog
and stays plain English here: migrations seed ``n_taxonomy`` from these dicts,
and nothing that reads them may get another language. A page shows the prose
through ``localized_guide()`` / ``localized_summary()``, which translate it at
render time. Code examples, names, tags, CWE names and URLs are never
translated.

Attribution: the category names and identifiers are from the OWASP Top 10
(2025, 2021) and the OWASP API Security Top 10 (2023), (c) OWASP Foundation,
CC BY-SA 4.0 (https://creativecommons.org/licenses/by-sa/4.0/). The
descriptions are written for this application (OSS-01 HK-4); do not paste
OWASP's text into them.
"""

from __future__ import annotations
from typing import Any, Dict, List, Optional
import re

from flask_babel import gettext

from utils.errors import N_

# --- OWASP Top 10: 2025 Standard Catalog ---
OWASP_TOP_10_2025: Dict[str, Dict[str, Any]] = {
    "A01": {
        "code": "A01",
        "version": "2025",
        "name": "Broken Access Control",
        "tag": "OWASP-A01:2025",
        "theme": "danger",
        "summary": N_("The application does not check, or checks only in the browser, what the signed-in person is allowed to do, so one user can reach another user's records or a function reserved for a more privileged role."),
        "impact": N_("Someone with an ordinary account, or none, reads or changes data that belongs to others, takes administrative actions and steps around the rules of the business process."),
        "common_weaknesses": [
            N_("Insecure Direct Object References (IDOR / BOLA)"),
            N_("URL Redirection to Untrusted Site (Open Redirect - CWE-601)"),
            N_("Path / Directory Traversal (CWE-22)"),
            N_("Missing Function-Level Access Control (CWE-285)"),
            N_("A CORS policy that lets web pages from any origin call the API"),
            N_("A check that can be skipped by editing an address, a hidden form field or a request by hand")
        ],
        "vulnerable_code": """# VULNERABLE: Trusting user input for internal redirects and resource access
@app.route('/login', methods=['POST'])
def login():
    username = request.form.get('username')
    return_url = request.form.get('return_url')
    # ... authenticate user ...
    # Bug: return_url is not validated against the application domain
    return redirect(return_url)  # Open Redirect: could redirect to https://evil.com/phishing

@app.route('/invoice/<int:invoice_id>')
def view_invoice(invoice_id):
    # IDOR: Fetches invoice by ID without verifying current user owns it
    invoice = Invoice.query.get_or_404(invoice_id)
    return render_template('invoice.html', invoice=invoice)""",
        "secure_code": """# REMEDIATED: Strict validation, safe redirect helper, and ownership checks
from urllib.parse import urlparse, urljoin
from flask import request, redirect, url_for, abort
from flask_login import current_user

def is_safe_url(target):
    ref_url = urlparse(request.host_url)
    test_url = urlparse(urljoin(request.host_url, target))
    return test_url.scheme in ('http', 'https') and ref_url.netloc == test_url.netloc

@app.route('/login', methods=['POST'])
def login():
    return_url = request.form.get('return_url')
    # Validate destination host is local to avoid open redirects
    if not return_url or not is_safe_url(return_url):
        return_url = url_for('dashboard.index')
    return redirect(return_url)

@app.route('/invoice/<int:invoice_id>')
@login_required
def view_invoice(invoice_id):
    # Enforce tenant isolation & object ownership in database query
    invoice = Invoice.query.filter_by(id=invoice_id, user_id=current_user.id).first_or_404()
    return render_template('invoice.html', invoice=invoice)""",
        "prevention_checklist": [
            N_("Start from no access: a route answers only signed-in users who hold a named permission, unless you have chosen to make it public."),
            N_("Write the permission check once, as a helper or decorator, and apply it to each route; list the origins that may call the API across sites."),
            N_("Redirect only to targets on your own allowlist, or to addresses whose host is this site (compare `urlparse(target).netloc`)."),
            N_("Filter database queries by the owner as well as the record id (`filter_by(id=record_id, user_id=current_user.id)`), so that guessing an id returns nothing."),
            N_("Make sure the web server never lists folder contents and never serves backup copies or version control folders such as `.git`."),
            N_("Keep a record of each denial; a run of denials from one account or token usually means someone is probing, so raise an alert for it.")
        ],
        "attack_scenarios": [
            N_("A developer who can see only their own project changes the number in a finding's address to an id from another team's project. If the page loads the finding by id without checking project access, they read another team's vulnerabilities and file paths."),
            N_("An API token issued for one project's pipeline is used to import a scan into a different project. If the import checks only that the token is valid, and not which projects it may write to, one leaked token can change findings anywhere."),
            N_("The sign-in page sends the user on to whatever address its next parameter names. A crafted link signs the user in normally and then lands them on a look-alike page that asks for their password again.")
        ],
        "related_cwes": [
            {"id": "CWE-601", "name": "URL Redirection to Untrusted Site ('Open Redirect')", "url": "https://cwe.mitre.org/data/definitions/601.html"},
            {"id": "CWE-22", "name": "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')", "url": "https://cwe.mitre.org/data/definitions/22.html"},
            {"id": "CWE-639", "name": "Authorization Bypass Through User-Controlled Key (IDOR)", "url": "https://cwe.mitre.org/data/definitions/639.html"},
            {"id": "CWE-285", "name": "Improper Authorization", "url": "https://cwe.mitre.org/data/definitions/285.html"},
            {"id": "CWE-284", "name": "Improper Access Control", "url": "https://cwe.mitre.org/data/definitions/284.html"}
        ],
        "official_url": "https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/"
    },
    "A02": {
        "code": "A02",
        "version": "2025",
        "name": "Security Misconfiguration",
        "tag": "OWASP-A02:2025",
        "theme": "warning",
        "summary": N_("The software may be sound while the way it is set up is not: features left on, factory settings kept, response headers missing, or cloud and container rights wider than the job needs."),
        "impact": N_("An attacker finds a way in that needs no exploit: a known default login, an open debug page, or an error message that maps out the system and gives away secrets."),
        "common_weaknesses": [
            N_("Absent or lax HTTP security headers (HSTS, CSP, X-Frame-Options)"),
            N_("Debug routes, API consoles such as Swagger or unused services reachable in production"),
            N_("Factory user names and passwords that nobody changed"),
            N_("Error pages that print stack traces, SQL or table names"),
            N_("Public storage buckets, broad cloud roles or Kubernetes secrets that too many can read")
        ],
        "vulnerable_code": """# VULNERABLE: Debug mode enabled in production with default secret key
from flask import Flask
app = Flask(__name__)
app.config['SECRET_KEY'] = 'development-key-1234'  # Hardcoded default
app.config['DEBUG'] = True  # Exposes interactive debugger and full tracebacks

@app.errorhandler(500)
def handle_error(e):
    # Leaks full exception info, modules, and database structure to client
    return f"Internal Server Error: {str(e)}", 500""",
        "secure_code": """# REMEDIATED: Secure environment configuration, headers, and generic errors
import os
from flask import Flask, render_template

app = Flask(__name__)
# Load secrets from verified environment variables; fail closed if missing
app.config['SECRET_KEY'] = os.environ['SECRET_KEY']
app.config['DEBUG'] = False

@app.after_request
def apply_security_headers(response):
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    response.headers['Content-Security-Policy'] = "default-src 'self'"
    return response

@app.errorhandler(500)
def handle_error(e):
    # Log detailed trace internally, return clean generic page to user
    app.logger.error(f"Internal error: {e}", exc_info=True)
    return render_template('errors/500.html'), 500""",
        "prevention_checklist": [
            N_("Describe servers and containers as code, so that each environment is built in the same hardened way and changes are reviewed."),
            N_("Switch off debugging and profiling in production and in any environment that others can reach."),
            N_("Set Content-Security-Policy, Strict-Transport-Security, X-Frame-Options and X-Content-Type-Options on responses."),
            N_("Remove sample applications and default accounts, and keep management screens off the public network."),
            N_("Scan images and cloud accounts automatically for exposed ports and over-broad settings.")
        ],
        "attack_scenarios": [
            N_("The application goes to production with debug mode on. The first request that raises an error returns the interactive debugger, and anyone who reaches that page can run code on the server."),
            N_("A forgotten test instance still has its default administrator password and is reachable from the office network. Its settings hold the GitLab and mail credentials that were copied from production."),
            N_("Uploaded XML scan reports are parsed with external entities enabled. A report that declares an entity pointing at a file on the server gets that file's contents echoed back in the import error.")
        ],
        "related_cwes": [
            {"id": "CWE-16", "name": "Configuration Weakness", "url": "https://cwe.mitre.org/data/definitions/16.html"},
            {"id": "CWE-209", "name": "Generation of Error Message Containing Sensitive Information", "url": "https://cwe.mitre.org/data/definitions/209.html"},
            {"id": "CWE-1004", "name": "Sensitive Cookie Without 'HttpOnly' Flag", "url": "https://cwe.mitre.org/data/definitions/1004.html"},
            {"id": "CWE-611", "name": "Improper Restriction of XML External Entity Reference (XXE)", "url": "https://cwe.mitre.org/data/definitions/611.html"}
        ],
        "official_url": "https://owasp.org/Top10/2025/A02_2025-Security_Misconfiguration/"
    },
    "A03": {
        "code": "A03",
        "version": "2025",
        "name": "Software Supply Chain Failures",
        "tag": "OWASP-A03:2025",
        "theme": "danger",
        "summary": N_("Something you build with or depend on (a package, a build tool, a pipeline step) is tampered with or left unpatched, and it reaches production along a route you already trust."),
        "impact": N_("Attacker code runs on build machines and servers, everyone who receives your release gets it too, and the credentials held by the pipeline are exposed."),
        "common_weaknesses": [
            N_("Packages with look-alike names, or public packages that take the place of internal ones (PyPI, npm, Maven)"),
            N_("Dependencies and CI actions referred to by a moving version, with no hash to check them against"),
            N_("A build server that has been taken over, or releases that nobody signs or verifies"),
            N_("Components whose maintainers have stopped fixing security problems")
        ],
        "vulnerable_code": """# VULNERABLE: floating dependency ranges and an unpinned CI action
# requirements.txt
requests>=2.0            # resolves to whatever was published most recently
internal-billing-utils   # no index pinned: a public package of this name wins

# .gitlab-ci.yml
include:
  - remote: 'https://raw.githubusercontent.com/acme/ci/main/scan.yml'  # mutable ref""",
        "secure_code": """# REMEDIATED: pinned versions with hashes, and an immutable CI reference
# requirements.txt  (generated with: pip-compile --generate-hashes)
requests==2.32.3 \\
    --hash=sha256:55365417734eb18255590a9ff9eb97e9e1da868d4ccd6402399eaf68af20a760
internal-billing-utils==1.4.2 \\
    --hash=sha256:0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9
# and pip install --require-hashes, so an unpinned transitive dep fails the build

# .gitlab-ci.yml — pinned to an immutable commit, not a branch
include:
  - remote: 'https://raw.githubusercontent.com/acme/ci/8f3d21c9.../scan.yml'""",
        "prevention_checklist": [
            N_("Commit a lock file with exact versions and hashes (poetry.lock, package-lock.json) and make the install fail when a hash differs."),
            N_("Check dependencies for known CVEs all the time, not only at release, with tools such as Trivy or OWASP Dependency-Check, and let Renovate propose the updates."),
            N_("Refer to third-party CI actions and includes by full commit SHA, not by branch or tag."),
            N_("State which index each package comes from, so that a public registry can never answer for an internal name."),
            N_("Produce an SBOM for each release and check the signature of what you deploy.")
        ],
        "attack_scenarios": [
            N_("An internal package exists only on the company registry, but the build looks on the public index first. An attacker publishes a package with the same name and a higher version there, and the next pipeline installs it and runs its install script with the job's credentials."),
            N_("A CI template is included from another repository by branch name. Whoever can push to that branch changes the scan job so it uploads an empty report, and the project looks clean after the next import."),
            N_("A maintainer account of a popular npm package is taken over, and a release with a credential-stealing install script is published. Every project whose lockfile allows newer versions picks it up on its next build.")
        ],
        "related_cwes": [
            {"id": "CWE-1104", "name": "Use of Unmaintained Third-Party Components", "url": "https://cwe.mitre.org/data/definitions/1104.html"},
            {"id": "CWE-1357", "name": "Reliance on Insufficiently Trustworthy Component", "url": "https://cwe.mitre.org/data/definitions/1357.html"},
            {"id": "CWE-494", "name": "Download of Code Without Integrity Check", "url": "https://cwe.mitre.org/data/definitions/494.html"}
        ],
        "official_url": "https://owasp.org/Top10/2025/A03_2025-Software_Supply_Chain_Failures/"
    },
    "A04": {
        "code": "A04",
        "version": "2025",
        "name": "Cryptographic Failures",
        "tag": "OWASP-A04:2025",
        "theme": "danger",
        "summary": N_("Data that should stay secret is stored or sent readable, or protected in a way that no longer holds: an outdated algorithm, a key that others can find, or a value that can be predicted."),
        "impact": N_("Passwords, card and health data, tokens or session keys end up in the wrong hands, and can often be reused elsewhere."),
        "common_weaknesses": [
            N_("Plain-text protocols carrying sensitive data (HTTP, FTP, SMTP without STARTTLS)"),
            N_("Outdated algorithms such as MD5, SHA1, DES or RC4"),
            N_("Passwords, API tokens or encryption keys written into the source code"),
            N_("Tokens drawn from a generator that was not made for security, such as Python `random` instead of `secrets`"),
            N_("Passwords stored with a fast hash such as plain SHA-256 instead of bcrypt or argon2")
        ],
        "vulnerable_code": """# VULNERABLE: Storing passwords using fast MD5 hash and hardcoded salt
import hashlib

def store_password(username, password):
    # MD5 is broken and vulnerable to rainbow tables & fast GPU cracking
    password_hash = hashlib.md5(password.encode('utf-8')).hexdigest()
    db.execute("INSERT INTO users (username, password) VALUES (?, ?)", (username, password_hash))""",
        "secure_code": """# REMEDIATED: Adaptive password hashing with bcrypt / argon2id
import bcrypt

def store_password(username, password):
    # Generates unique salt with configurable work factor (cost 12)
    salt = bcrypt.gensalt(rounds=12)
    password_hash = bcrypt.hashpw(password.encode('utf-8'), salt).decode('utf-8')
    db.execute("INSERT INTO users (username, password) VALUES (?, ?)", (username, password_hash))

def verify_password(stored_hash, candidate_password):
    return bcrypt.checkpw(candidate_password.encode('utf-8'), stored_hash.encode('utf-8'))""",
        "prevention_checklist": [
            N_("List the sensitive data you hold (credentials, tokens, personal data) and write down how each kind is protected while stored and while moving."),
            N_("Carry sensitive data only over TLS 1.2 or 1.3 with current cipher suites."),
            N_("Store passwords with Argon2id, scrypt or bcrypt, which are salted and deliberately slow."),
            N_("Keep keys out of the repository; read them at run time from a key store such as Vault or AWS KMS."),
            N_("Generate tokens and keys with a cryptographic random source (the `secrets` module in Python).")
        ],
        "attack_scenarios": [
            N_("API tokens are stored in the database as plain text. Anyone who gets hold of a database backup can use every token at once; had only their hashes been stored, the backup would not give the tokens away."),
            N_("One-time links are built with Python's random module. After collecting a few of them, an attacker can predict the next ones and use a link that was issued to someone else."),
            N_("Notification e-mails are sent to the mail server without TLS. The finding details and links in them cross the network in cleartext, readable by anyone on the path.")
        ],
        "related_cwes": [
            {"id": "CWE-327", "name": "Use of a Broken or Risky Cryptographic Algorithm", "url": "https://cwe.mitre.org/data/definitions/327.html"},
            {"id": "CWE-259", "name": "Use of Hard-coded Password", "url": "https://cwe.mitre.org/data/definitions/259.html"},
            {"id": "CWE-319", "name": "Cleartext Transmission of Sensitive Information", "url": "https://cwe.mitre.org/data/definitions/319.html"},
            {"id": "CWE-330", "name": "Use of Insufficiently Random Values", "url": "https://cwe.mitre.org/data/definitions/330.html"}
        ],
        "official_url": "https://owasp.org/Top10/2025/A04_2025-Cryptographic_Failures/"
    },
    "A05": {
        "code": "A05",
        "version": "2025",
        "name": "Injection",
        "tag": "OWASP-A05:2025",
        "theme": "danger",
        "summary": N_("Text supplied from outside is pasted into a command, a query or a page, and the database, shell, template engine or browser that receives it obeys part of it as instructions."),
        "impact": N_("Depending on what receives the text, the attacker reads or rewrites the database, takes over other users' sessions or runs commands on the server."),
        "common_weaknesses": [
            N_("SQL Injection (SQLi - CWE-89)"),
            N_("Cross-Site Scripting (XSS - CWE-79) in HTML contexts"),
            N_("Command Injection (CWE-78)"),
            N_("Server-Side Template Injection (SSTI - Jinja2, Twig)"),
            N_("LDAP, XPath, or NoSQL injection in search queries")
        ],
        "vulnerable_code": """# VULNERABLE: Direct concatenation of user input into SQL query
@app.route('/users/search')
def search_users():
    query = request.args.get('q')
    # Attacker can supply: ' OR '1'='1' --
    sql = f"SELECT id, username, email FROM users WHERE username = '{query}'"
    cursor.execute(sql)
    return jsonify(cursor.fetchall())""",
        "secure_code": """# REMEDIATED: Parameterized queries or ORM expression
@app.route('/users/search')
def search_users():
    query = request.args.get('q', '').strip()
    # SQL query plan is pre-compiled; user input is treated strictly as data
    sql = "SELECT id, username, email FROM users WHERE username = %s"
    cursor.execute(sql, (query,))
    return jsonify(cursor.fetchall())""",
        "prevention_checklist": [
            N_("Pass values to the database as query parameters, through an ORM or a prepared statement, never by building the SQL text."),
            N_("Check input on the server and accept only the characters, formats or values you expect; lists of forbidden strings are easy to get around."),
            N_("Leave template auto-escaping on, and use `|safe` only for HTML that has been through a sanitizer."),
            N_("Give the database account only the rights it needs and fetch only the rows and columns you use, which shrinks the damage if an injection succeeds."),
            N_("When calling a program, LDAP or a NoSQL store, hand over arguments as separate values through its API instead of composing a command string.")
        ],
        "attack_scenarios": [
            N_("The findings search inserts the search text straight into its SQL. Searching for ' OR '1'='1 returns findings from every project, and a longer payload can read other tables."),
            N_("A scanner report carries a finding title that contains a script tag. If the finding page printed titles without escaping, the script would run in the browser of every analyst who opens it, with that analyst's session."),
            N_("A manual scan passes the branch name to a shell command. A branch named main;curl attacker.example|sh makes the runner execute the attacker's command.")
        ],
        "related_cwes": [
            {"id": "CWE-89", "name": "Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')", "url": "https://cwe.mitre.org/data/definitions/89.html"},
            {"id": "CWE-79", "name": "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')", "url": "https://cwe.mitre.org/data/definitions/79.html"},
            {"id": "CWE-78", "name": "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')", "url": "https://cwe.mitre.org/data/definitions/78.html"}
        ],
        "official_url": "https://owasp.org/Top10/2025/A05_2025-Injection/"
    },
    "A06": {
        "code": "A06",
        "version": "2025",
        "name": "Insecure Design",
        "tag": "OWASP-A06:2025",
        "theme": "warning",
        "summary": N_("The code may do exactly what was planned, but the plan left out a limit, a check or a boundary between parts that should not trust each other."),
        "impact": N_("People abuse the business process itself, for example by repeating or reordering steps, and a small patch does not help because the flow has to change."),
        "common_weaknesses": [
            N_("Features designed without asking how they could be attacked"),
            N_("No cap on how often a costly or sensitive operation can run (bookings, password resets)"),
            N_("Internal services that accept whatever another internal service sends"),
            N_("Password recovery that relies on facts others can find out, such as security questions")
        ],
        "vulnerable_code": """# VULNERABLE: Business logic allowing unthrottled discount coupon applications
@app.route('/checkout/coupon', methods=['POST'])
def apply_coupon():
    code = request.form.get('code')
    cart = get_cart()
    coupon = Coupon.query.filter_by(code=code).first()
    if coupon:
        # Bug: Logic allows applying the same coupon repeatedly without per-user checks
        cart.discount += coupon.amount
        cart.save()
    return jsonify(total=cart.total)""",
        "secure_code": """# REMEDIATED: Defense-in-depth with idempotency, user limits, and rate limiting
from utils.rate_limit import limiter

@app.route('/checkout/coupon', methods=['POST'])
@limiter.limit("5 per minute")
@login_required
def apply_coupon():
    code = request.form.get('code', '').strip().upper()
    cart = get_cart(current_user.id)
    coupon = Coupon.query.filter_by(code=code, active=True).first_or_404()
    
    # Enforce atomic business rules: single coupon per order and user usage limit
    if cart.applied_coupon_id:
        return jsonify(error="A coupon is already applied to this order"), 400
    if UserCouponUsage.has_reached_limit(current_user.id, coupon.id):
        return jsonify(error="You have already redeemed this promotion"), 400

    cart.apply_coupon(coupon)
    return jsonify(total=cart.total)""",
        "prevention_checklist": [
            N_("Before writing a login, payment or approval flow, ask how someone would cheat it and put the limits into the design."),
            N_("Next to each user story, note what must happen when a step is repeated, skipped or done out of order."),
            N_("Test the limits themselves: an automated test tries to go past each quota or rate and expects to be refused."),
            N_("Keep tenants and services apart, and make each service prove who it is with mutual TLS or a token."),
            N_("Answer a failed sign-in and an unknown account in the same way, so that accounts cannot be discovered by trying names.")
        ],
        "attack_scenarios": [
            N_("The person who requests a risk acceptance can also approve it. Under deadline pressure, a developer accepts their own critical finding and no one else ever looks at it."),
            N_("A bulk action can mark every open finding of a project as a false positive in one step, with no cap and no second reviewer. A team clears its list this way just before a release, and the release gate passes."),
            N_("A password reset sends a six-digit code and allows unlimited attempts. An attacker tries all one million codes in a few hours and takes over the account.")
        ],
        "related_cwes": [
            {"id": "CWE-209", "name": "Generation of Error Message Containing Sensitive Information", "url": "https://cwe.mitre.org/data/definitions/209.html"},
            {"id": "CWE-501", "name": "Trust Boundary Violation", "url": "https://cwe.mitre.org/data/definitions/501.html"},
            {"id": "CWE-840", "name": "Business Logic Errors", "url": "https://cwe.mitre.org/data/definitions/840.html"}
        ],
        "official_url": "https://owasp.org/Top10/2025/A06_2025-Insecure_Design/"
    },
    "A07": {
        "code": "A07",
        "version": "2025",
        "name": "Authentication Failures",
        "tag": "OWASP-A07:2025",
        "theme": "danger",
        "summary": N_("The application can be led to believe that someone is a user they are not: passwords can be guessed or replayed, or a session can be taken over or outlive its purpose."),
        "impact": N_("The intruder uses the victim's account with all of its rights; if it belongs to an administrator, the whole installation follows."),
        "common_weaknesses": [
            N_("Nothing slows repeated sign-in attempts, so leaked password lists can be tried one after another"),
            N_("Passwords as easy as '123456' or a dictionary word are accepted"),
            N_("Administrators signing in with a password alone"),
            N_("Session ids carried in the address, where history and logs keep them"),
            N_("A session id that survives sign-in or sign-out, which allows fixation and reuse")
        ],
        "vulnerable_code": """# VULNERABLE: No brute-force protection and unrotated session IDs
@app.route('/login', methods=['POST'])
def login():
    username = request.form.get('username')
    password = request.form.get('password')
    user = User.query.filter_by(username=username).first()
    # No rate limiting: attackers can attempt 10,000 passwords/minute
    if user and user.check_password(password):
        session['user_id'] = user.id  # Fails to regenerate session ID
        return redirect('/dashboard')
    return "Invalid credentials", 401""",
        "secure_code": """# REMEDIATED: Rate limiting, session regeneration, and MFA verification
from flask_login import login_user
from utils.rate_limit import limiter

@app.route('/login', methods=['POST'])
@limiter.limit("5 per minute")  # Blocks automated brute-force attacks
def login():
    username = request.form.get('username')
    password = request.form.get('password')
    user = User.query.filter_by(username=username).first()
    
    if not user or not user.check_password(password):
        # Consistent timing prevents username enumeration
        return render_template('login.html', error="Invalid username or password"), 401

    # Invalidate old session and generate brand new session ID
    session.clear()
    login_user(user, remember=False)
    session.regenerate()
    return redirect(url_for('dashboard.index'))""",
        "prevention_checklist": [
            N_("Ask for a second factor, above all from administrators and from people who accept risk or change settings."),
            N_("Install no account with a known password: each one, the first administrator included, gets a password of its own during setup."),
            N_("Require long passwords and reject those found in breach lists, for example through the HaveIBeenPwned API."),
            N_("Slow down or block repeated attempts on sign-in, password reset and other sensitive endpoints."),
            N_("End the session on the server at sign-out and after a period of inactivity.")
        ],
        "attack_scenarios": [
            N_("The sign-in form allows unlimited attempts. An attacker tries passwords leaked from other sites against every user name and gets into the accounts whose owners reused them."),
            N_("An API token never expires and was pasted into an unmasked CI variable. Months after its owner left, it still works, and anyone who reads an old job log can import scans or read findings with it."),
            N_("Signing out clears the page but not the session on the server. The next person at a shared computer reopens the browser and is still signed in as the previous user.")
        ],
        "related_cwes": [
            {"id": "CWE-287", "name": "Improper Authentication", "url": "https://cwe.mitre.org/data/definitions/287.html"},
            {"id": "CWE-384", "name": "Session Fixation", "url": "https://cwe.mitre.org/data/definitions/384.html"},
            {"id": "CWE-798", "name": "Use of Hard-coded Credentials", "url": "https://cwe.mitre.org/data/definitions/798.html"}
        ],
        "official_url": "https://owasp.org/Top10/2025/A07_2025-Authentication_Failures/"
    },
    "A08": {
        "code": "A08",
        "version": "2025",
        "name": "Software & Data Integrity Failures",
        "tag": "OWASP-A08:2025",
        "theme": "danger",
        "summary": N_("The system takes code, an update or a piece of data at its word, without proving who produced it or that nobody changed it on the way."),
        "impact": N_("A forged update or a crafted object runs as part of the application, or an altered record is treated as genuine."),
        "common_weaknesses": [
            N_("Rebuilding objects from outside data with Python `pickle` or Java serialization"),
            N_("Updaters that fetch code over unprotected connections or do not check who signed it"),
            N_("Pipelines that use container images and packages nobody has verified"),
            N_("Downloaded files that are run without a signature check")
        ],
        "vulnerable_code": """# VULNERABLE: Insecure deserialization using Python's pickle
import pickle
import base64
from flask import request

@app.route('/load_profile', methods=['POST'])
def load_profile():
    # Critical RCE: Attacker can supply malicious payload executing arbitrary commands
    data = base64.b64decode(request.form.get('profile_data'))
    profile = pickle.loads(data)
    return f"Welcome {profile['name']}!\"""",
        "secure_code": """# REMEDIATED: Safe standardized serialization format (JSON) with schema validation
import json
from pydantic import BaseModel, ValidationError
from flask import request, abort

class ProfileSchema(BaseModel):
    name: str
    preferences: dict = {}

@app.route('/load_profile', methods=['POST'])
def load_profile():
    payload = request.get_json(silent=True)
    if not payload:
        abort(400, "Invalid JSON body")
    try:
        # Strictly validates types, structure, and attributes
        profile = ProfileSchema(**payload)
    except ValidationError as e:
        abort(400, str(e))
    return f"Welcome {profile.name}!\"""",
        "prevention_checklist": [
            N_("Do not feed outside data to formats that can create arbitrary objects (Python pickle, Java ObjectInputStream, PHP serialize)."),
            N_("Exchange data in formats that carry only values, such as JSON, Protocol Buffers or MessagePack, and check it against a schema."),
            N_("Sign releases, updates and firmware with a private key and verify the signature before use."),
            N_("Let the package manager compare each download with the hash recorded in the lock file."),
            N_("Require review for changes to pipeline files, and keep pipeline secrets out of reach of unreviewed branches.")
        ],
        "attack_scenarios": [
            N_("A threat intelligence feed is downloaded and applied without checking its signature. Whoever can tamper with the download can mark actively exploited CVEs as harmless, and the findings drop down everyone's priority list."),
            N_("Objects are stored with pickle in a shared cache that needs no password. Anyone who can write to that cache can run code inside the application the next time it reads the object."),
            N_("Scan results come back from a runner job to a callback address. If the callback accepted any caller, without a credential bound to that job and a checksum of the report, anyone who reaches it could submit a fabricated report.")
        ],
        "related_cwes": [
            {"id": "CWE-502", "name": "Deserialization of Untrusted Data", "url": "https://cwe.mitre.org/data/definitions/502.html"},
            {"id": "CWE-494", "name": "Download of Code Without Integrity Check", "url": "https://cwe.mitre.org/data/definitions/494.html"},
            {"id": "CWE-829", "name": "Inclusion of Functionality from Untrusted Sphere", "url": "https://cwe.mitre.org/data/definitions/829.html"}
        ],
        "official_url": "https://owasp.org/Top10/2025/A08_2025-Software_or_Data_Integrity_Failures/"
    },
    "A09": {
        "code": "A09",
        "version": "2025",
        "name": "Security Logging & Alerting Failures",
        "tag": "OWASP-A09:2025",
        "theme": "warning",
        "summary": N_("What happens is not written down, or is written down and never looked at, so an attack can go on for weeks or months before anyone notices."),
        "impact": N_("The intruder has time to settle in, move to other machines and take or alter data, and afterwards there is little to reconstruct events from."),
        "common_weaknesses": [
            N_("No record of sign-ins, failed attempts or large transactions"),
            N_("Logs that stay on the machine that produced them"),
            N_("Errors and warnings that reach no person"),
            N_("User input written into logs as it is, so that line breaks forge entries (log injection)"),
            N_("No thresholds that turn unusual activity into an alert (SIEM, Slack, e-mail)")
        ],
        "vulnerable_code": """# VULNERABLE: Silent failures and log injection vulnerability
@app.route('/transfer', methods=['POST'])
def transfer_funds():
    recipient = request.form.get('recipient')
    amount = float(request.form.get('amount'))
    if amount > user.balance:
        # Silent failure: no security audit log, no warning
        return "Insufficient funds", 400
    
    # Log injection: recipient could contain newlines to forge fake log lines
    logging.info(f"User {user.id} transferred {amount} to {recipient}")""",
        "secure_code": """# REMEDIATED: Structured logging, audit trails, and security alerts
from utils.audit import log_action
import logging

audit_logger = logging.getLogger("secops.audit")

@app.route('/transfer', methods=['POST'])
@login_required
def transfer_funds():
    recipient = request.form.get('recipient', '').strip()
    amount = float(request.form.get('amount', 0))

    if amount > user.balance:
        # Record security anomaly in structured audit log
        log_action(user.id, "TRANSFER_FAILED", {
            "reason": "insufficient_balance",
            "attempted_amount": amount,
            "balance": user.balance
        })
        audit_logger.warning("Transfer threshold failed for user=%s amount=%s", user.id, amount)
        return "Insufficient funds", 400

    execute_transfer(user, recipient, amount)
    log_action(user.id, "TRANSFER_SUCCESS", {"amount": amount, "recipient": recipient})
    return "Transfer completed" """,
        "prevention_checklist": [
            N_("Log failed sign-ins, denied requests and rejected input with who, what, when and from where."),
            N_("Use a structured log format such as JSON and encode anything a user typed, so that it cannot pass for a separate entry."),
            N_("Decide which patterns need a person (a burst of failed sign-ins, a mass status change) and send them where somebody will see them."),
            N_("Never write passwords, card numbers or session tokens to a log; mask them first."),
            N_("Ship logs to a separate store or SIEM that the application cannot change, so that evidence survives a break-in.")
        ],
        "attack_scenarios": [
            N_("Failed API token checks are not logged. Someone tries stolen tokens against the import API for a week, and nobody notices until findings start changing."),
            N_("A risk acceptance is approved without an audit entry. When the accepted finding is exploited later, nobody can tell who approved it, or why."),
            N_("A user name containing a line break is written to the log as it is. The attacker adds a fake line saying that a sign-in came from an administrator's address, and the investigation follows the wrong trail.")
        ],
        "related_cwes": [
            {"id": "CWE-117", "name": "Improper Output Neutralization for Logs", "url": "https://cwe.mitre.org/data/definitions/117.html"},
            {"id": "CWE-778", "name": "Insufficient Logging", "url": "https://cwe.mitre.org/data/definitions/778.html"}
        ],
        "official_url": "https://owasp.org/Top10/2025/A09_2025-Security_Logging_and_Alerting_Failures/"
    },
    "A10": {
        "code": "A10",
        "version": "2025",
        "name": "Mishandling of Exceptional Conditions",
        "tag": "OWASP-A10:2025",
        "theme": "warning",
        "summary": N_("Something goes wrong, the program catches it and then carries on as if nothing had happened, or leaves the work half finished."),
        "impact": N_("A check that failed to run counts as passed, error details reach the caller, or data is left in a state that no normal path would produce."),
        "common_weaknesses": [
            N_("A catch-all handler that swallows the error (`except Exception: pass`), above all around a permission or signature check"),
            N_("Code that allows the action when the check itself could not be completed (fail-open)"),
            N_("Exception messages and stack traces sent back in responses (CWE-209)"),
            N_("Return values that are ignored, and multi-step changes with no rollback when one step fails")
        ],
        "vulnerable_code": """# VULNERABLE: the permission check fails open
from flask import request, abort

def user_may_export(user, product_id):
    try:
        return access_service.get_level(user, product_id) in ('owner', 'admin')
    except Exception:
        # Any error here - a DB blip, a bad id, a typo in get_level - is
        # swallowed and reported to the caller as "allowed".
        return True

@app.route('/export/<int:product_id>')
def export(product_id):
    if not user_may_export(current_user, product_id):
        abort(403)
    try:
        return build_export(product_id)
    except Exception as exc:
        # Leaks internals: driver messages, file paths, sometimes credentials.
        return f"Export failed: {exc}", 500""",
        "secure_code": """# REMEDIATED: errors deny, and are logged rather than returned
import logging
from flask import abort

logger = logging.getLogger(__name__)

def user_may_export(user, product_id):
    try:
        return access_service.get_level(user, product_id) in ('owner', 'admin')
    except AccessLookupError:
        # An answer we could not compute is not an affirmative answer.
        logger.warning("access lookup failed for user=%s product=%s", user.id, product_id,
                       exc_info=True)
        return False

@app.route('/export/<int:product_id>')
def export(product_id):
    if not user_may_export(current_user, product_id):
        abort(403)
    try:
        return build_export(product_id)
    except ExportError:
        logger.exception("export failed for product=%s", product_id)
        # The caller gets a correlation id; the detail stays in the log.
        abort(500)""",
        "prevention_checklist": [
            N_("Handle the specific errors you know how to recover from, and let any other error stop the operation."),
            N_("Write security checks so that the answer is no unless the check ran to the end and said yes."),
            N_("Show the caller a general message with a reference number, and keep the details in the server log."),
            N_("Run related changes in one transaction and check the result of each call, so that a failure leaves nothing half done."),
            N_("Write tests that force the errors to happen; a check that fails open looks correct as long as nothing goes wrong.")
        ],
        "attack_scenarios": [
            N_("The access check catches every exception and returns True. A database timeout during the check lets a user open another project's findings."),
            N_("A scan import fails halfway, after it has closed the old findings but before it has written the new ones. With no transaction around both steps, the project shows no open findings until the next scan."),
            N_("Saving a setting fails, and the error page shows the database exception. Its text includes the SQL statement and its parameters, among them the credential that was being saved.")
        ],
        "related_cwes": [
            {"id": "CWE-755", "name": "Improper Handling of Exceptional Conditions", "url": "https://cwe.mitre.org/data/definitions/755.html"},
            {"id": "CWE-209", "name": "Generation of Error Message Containing Sensitive Information", "url": "https://cwe.mitre.org/data/definitions/209.html"},
            {"id": "CWE-390", "name": "Detection of Error Condition Without Action", "url": "https://cwe.mitre.org/data/definitions/390.html"},
            {"id": "CWE-636", "name": "Not Failing Securely ('Failing Open')", "url": "https://cwe.mitre.org/data/definitions/636.html"}
        ],
        "official_url": "https://owasp.org/Top10/2025/A10_2025-Mishandling_of_Exceptional_Conditions/"
    }
}


# SSRF had its own slot in 2021. In 2025 it was folded into A01 Broken Access
# Control and A10 became Mishandling of Exceptional Conditions, so this content
# is defined here rather than derived from the 2025 catalog.
_SSRF_2021: Dict[str, Any] = {
        "code": "A10",
        "version": "2021",
        "name": "Server-Side Request Forgery (SSRF)",
        "tag": "OWASP-A10:2021",
        "theme": "danger",
        "summary": "The server fetches an address that a user controls without limiting where it may point, so it can be made to call places the user cannot reach directly.",
        "impact": "The attacker reads cloud metadata (169.254.169.254) and its credentials, talks to internal services or maps private networks.",
        "common_weaknesses": [
            "Features that fetch an address typed by the user: webhooks, avatar import, link previews",
            "Requests to the cloud metadata address (`http://169.254.169.254/latest/meta-data/`) to obtain IAM credentials",
            "Scanning of loopback and private ranges (127.0.0.1, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)",
            "Host names that pass the check and then resolve to an internal address (DNS rebinding)"
        ],
        "vulnerable_code": """# VULNERABLE: Direct HTTP request to user-supplied URL
import requests
from flask import request

@app.route('/import-avatar')
def import_avatar():
    url = request.args.get('url')
    # Critical SSRF: Attacker supplies http://169.254.169.254/latest/meta-data/iam/security-credentials/
    resp = requests.get(url, timeout=3)
    return resp.content, 200, {'Content-Type': 'image/png'}""",
        "secure_code": """# REMEDIATED: URL scheme allowlisting, DNS resolution, and IP range blocking
import ipaddress
import socket
from urllib.parse import urlparse
import requests
from flask import request, abort

def is_safe_ssrf_target(url):
    parsed = urlparse(url)
    if parsed.scheme not in ('http', 'https'):
        return False
    try:
        # Resolve hostname to IPv4 address before connecting
        ip_str = socket.gethostbyname(parsed.hostname)
        ip = ipaddress.ip_address(ip_str)
        # Block private, loopback, link-local (cloud metadata), and multicast ranges
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
            return False
        return True
    except (socket.gaierror, ValueError):
        return False

@app.route('/import-avatar')
def import_avatar():
    url = request.args.get('url', '')
    if not is_safe_ssrf_target(url):
        abort(400, "Target address is not permitted")
    resp = requests.get(url, timeout=3, allow_redirects=False)
    return resp.content, 200, {'Content-Type': resp.headers.get('Content-Type', 'image/png')}""",
        "prevention_checklist": [
            "Run the component that fetches remote addresses in a network segment that cannot reach internal systems.",
            "Check every value from the client that ends up in the outgoing request.",
            "Accept only the schemes, hosts and ports you have listed, and refuse `file://`, `gopher://` and `dict://`.",
            "Resolve the host name yourself, refuse private, loopback and link-local addresses, and connect to the address you checked.",
            "Turn off automatic redirects (`allow_redirects=False`) so that an allowed address cannot hand the request on to a forbidden one."
        ],
        "related_cwes": [
            {"id": "CWE-918", "name": "Server-Side Request Forgery (SSRF)", "url": "https://cwe.mitre.org/data/definitions/918.html"}
        ],
        "official_url": "https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/",
}

# --- OWASP Top 10: 2021 Standard Catalog ---
OWASP_TOP_10_2021: Dict[str, Dict[str, Any]] = {
    "A01": dict(OWASP_TOP_10_2025["A01"], version="2021", tag="OWASP-A01:2021", official_url="https://owasp.org/Top10/A01_2021-Broken_Access_Control/"),
    "A02": dict(OWASP_TOP_10_2025["A04"], code="A02", version="2021", tag="OWASP-A02:2021", official_url="https://owasp.org/Top10/A02_2021-Cryptographic_Failures/"),
    "A03": dict(OWASP_TOP_10_2025["A05"], code="A03", version="2021", tag="OWASP-A03:2021", official_url="https://owasp.org/Top10/A03_2021-Injection/"),
    "A04": dict(OWASP_TOP_10_2025["A06"], code="A04", version="2021", tag="OWASP-A04:2021", official_url="https://owasp.org/Top10/A04_2021-Insecure_Design/"),
    "A05": dict(OWASP_TOP_10_2025["A02"], code="A05", version="2021", tag="OWASP-A05:2021", official_url="https://owasp.org/Top10/A05_2021-Security_Misconfiguration/"),
    "A06": {
        "code": "A06",
        "version": "2021",
        "name": "Vulnerable and Outdated Components",
        "tag": "OWASP-A06:2021",
        "theme": "warning",
        "summary": "A library, framework or other component in use has a known flaw or no longer receives fixes.",
        "impact": "Attackers use a published exploit against the outdated part to steal data or take over the system.",
        "common_weaknesses": [
            "Operating systems, libraries or frameworks past their end of life",
            "No regular check of dependencies against newly published CVEs",
            "Vendor patches that wait too long to be applied",
            "No list of what the application is made of (SBOM)"
        ],
        "vulnerable_code": """# VULNERABLE: Using unpinned dependencies or vulnerable versions in requirements.txt
Flask==1.0.2        # Outdated, lacks modern cookie & security header protections
requests==2.19.1    # Known CVEs in session credentials handling
urllib3==1.24.1     # High severity CRLF injection and vulnerability""",
        "secure_code": """# REMEDIATED: Pinned dependencies with automated renovate/bot updates
Flask>=3.0.0,<4.0.0
requests>=2.31.0
urllib3>=2.0.0
# Automated SCA CI pipeline (Trivy, Dependency-Check) scans on every commit""",
        "prevention_checklist": [
            "Drop libraries, features and files that the application does not use.",
            "Keep an up-to-date SBOM of the server and client components and their versions.",
            "Let tools such as Renovate, Snyk or Trivy report vulnerable packages and propose upgrades.",
            "Download components only from their official sources over TLS, and check signatures or hashes."
        ],
        "related_cwes": [
            {"id": "CWE-1104", "name": "Use of Unmaintained Third-Party Components", "url": "https://cwe.mitre.org/data/definitions/1104.html"},
            {"id": "CWE-1035", "name": "Vulnerable Third Party Component", "url": "https://cwe.mitre.org/data/definitions/1035.html"}
        ],
        "official_url": "https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/"
    },
    "A07": dict(OWASP_TOP_10_2025["A07"], version="2021", tag="OWASP-A07:2021", name="Identification and Authentication Failures", official_url="https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/"),
    "A08": dict(OWASP_TOP_10_2025["A08"], version="2021", tag="OWASP-A08:2021", official_url="https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/"),
    "A09": dict(OWASP_TOP_10_2025["A09"], version="2021", tag="OWASP-A09:2021", name="Security Logging and Monitoring Failures", official_url="https://owasp.org/Top10/A09_2021-Security_Logging_and_Monitoring_Failures/"),
    "A10": dict(_SSRF_2021, official_url="https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/")
}


# --- OWASP API Security Top 10: 2023 Standard Catalog ---
OWASP_API_TOP_10_2023: Dict[str, Dict[str, Any]] = {
    "API1": {
        "code": "API1",
        "version": "2023",
        "name": "Broken Object Level Authorization",
        "tag": "OWASP-API1:2023",
        "theme": "danger",
        "summary": "An endpoint takes an object id from the client and returns or changes that object without checking that the caller may access it.",
        "official_url": "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/"
    },
    "API2": {
        "code": "API2",
        "version": "2023",
        "name": "Broken Authentication",
        "tag": "OWASP-API2:2023",
        "theme": "danger",
        "summary": "Weaknesses in how the API signs callers in or checks their tokens let an attacker act as someone else.",
        "official_url": "https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/"
    },
    "API3": {
        "code": "API3",
        "version": "2023",
        "name": "Broken Object Property Level Authorization",
        "tag": "OWASP-API3:2023",
        "theme": "warning",
        "summary": "The caller may see an object but not each of its fields, and the API returns or accepts the protected fields anyway (including mass assignment).",
        "official_url": "https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/"
    },
    "API4": {
        "code": "API4",
        "version": "2023",
        "name": "Unrestricted Resource Consumption",
        "tag": "OWASP-API4:2023",
        "theme": "warning",
        "summary": "Nothing limits how much a client can ask for (request rate, size, memory, running time), so the service can be exhausted or made expensive to run.",
        "official_url": "https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/"
    },
    "API5": {
        "code": "API5",
        "version": "2023",
        "name": "Broken Function Level Authorization",
        "tag": "OWASP-API5:2023",
        "theme": "danger",
        "summary": "An ordinary or anonymous caller can reach operations meant for administrators or another role.",
        "official_url": "https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/"
    },
    "API6": {
        "code": "API6",
        "version": "2023",
        "name": "Unrestricted Access to Sensitive Business Flows",
        "tag": "OWASP-API6:2023",
        "theme": "info",
        "summary": "A legitimate business action, such as buying tickets or posting comments, can be automated on a scale that harms the business.",
        "official_url": "https://owasp.org/API-Security/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows/"
    },
    "API7": {
        "code": "API7",
        "version": "2023",
        "name": "Server Side Request Forgery",
        "tag": "OWASP-API7:2023",
        "theme": "danger",
        "summary": "The API fetches an address supplied by the caller without restricting the destination (Server-Side Request Forgery, SSRF).",
        "official_url": "https://owasp.org/API-Security/editions/2023/en/0xa7-server-side-request-forgery/"
    },
    "API8": {
        "code": "API8",
        "version": "2023",
        "name": "Security Misconfiguration",
        "tag": "OWASP-API8:2023",
        "theme": "warning",
        "summary": "Missing patches, exposed files, loose CORS rules or weak HTTP headers leave the API open.",
        "official_url": "https://owasp.org/API-Security/editions/2023/en/0xa8-security-misconfiguration/"
    },
    "API9": {
        "code": "API9",
        "version": "2023",
        "name": "Improper Inventory Management",
        "tag": "OWASP-API9:2023",
        "theme": "info",
        "summary": "Old versions, debug endpoints or forgotten hosts stay reachable, often with the same data behind them and less protection.",
        "official_url": "https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/"
    },
    "API10": {
        "code": "API10",
        "version": "2023",
        "name": "Unsafe Consumption of APIs",
        "tag": "OWASP-API10:2023",
        "theme": "warning",
        "summary": "Data received from another company's API is trusted more than user input and processed without the same checks.",
        "official_url": "https://owasp.org/API-Security/editions/2023/en/0xaa-unsafe-consumption-of-apis/"
    }
}


def get_owasp_catalog(version: str = "2025") -> Dict[str, Dict[str, Any]]:
    """Return dictionary of all categories for the specified OWASP version."""
    v_str = str(version).strip()
    if v_str == "2021":
        return OWASP_TOP_10_2021
    if v_str == "2023" or v_str.upper() == "API":
        return OWASP_API_TOP_10_2023
    return OWASP_TOP_10_2025


def get_owasp_category(version: str, code: str) -> Optional[Dict[str, Any]]:
    """Return specific category item by version and code (e.g. '2025', 'A01' or '2023', 'API1')."""
    catalog = get_owasp_catalog(version)
    clean_code = (code or "").strip().upper()
    if clean_code.startswith("API"):
        pass
    elif not clean_code.startswith("A") and clean_code.isdigit():
        clean_code = f"A{clean_code.zfill(2)}"
    return catalog.get(clean_code)


#: Guide fields that are prose, shown in the reader's language (OWASP-09b). Everything else in an entry (code
#: examples, name, tag, related CWEs, URL) is shown as it is.
LOCALIZED_TEXT_FIELDS = ("summary", "impact")
LOCALIZED_LIST_FIELDS = ("common_weaknesses", "prevention_checklist", "attack_scenarios")


def localized_guide(item: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """A copy of a guide entry with its prose in the request's language.

    The prose was marked with ``N_`` where it is defined, so the catalog has it; it is translated here, at render
    time, the way ``LocalizedError.user_message()`` translates a stored msgid. Each value comes back as a plain
    ``str``, which Jinja escapes (never a lazy string). Text that is not in the catalog comes back unchanged. The
    catalog dicts themselves are never modified.
    """
    if not item:
        return item
    shown = dict(item)
    for key in LOCALIZED_TEXT_FIELDS:
        if shown.get(key):
            shown[key] = gettext(shown[key])
    for key in LOCALIZED_LIST_FIELDS:
        if shown.get(key):
            shown[key] = [gettext(text) if text else text for text in shown[key]]
    return shown


def localized_summary(version: Any, code: Any) -> Optional[str]:
    """The category's summary in the request's language, or None when the catalog has no such category.

    The finding page's OWASP card reads this rather than ``n_taxonomy.description``, so the card and the guide
    page show the same text in the same language.
    """
    item = get_owasp_category(str(version or "2025"), str(code or ""))
    # Read into a name first: a literal inside the gettext call would itself be extracted as a msgid.
    summary = (item or {}).get("summary")
    return gettext(summary) if summary else None


# --- Canonical MITRE CWE to OWASP Top 10 Category Mappings ---

CWE_TO_OWASP_2025: Dict[int, List[str]] = {
    # A01:2025 Broken Access Control
    22: ["A01"], 23: ["A01"], 35: ["A01"], 59: ["A01"], 200: ["A01"], 201: ["A01"],
    219: ["A01"], 264: ["A01"], 275: ["A01"], 276: ["A01"], 284: ["A01"], 285: ["A01"],
    352: ["A01"], 359: ["A01"], 377: ["A01"], 402: ["A01"], 425: ["A01"], 441: ["A01"],
    497: ["A01"], 538: ["A01"], 540: ["A01"], 548: ["A01"], 552: ["A01"], 566: ["A01"],
    601: ["A01"], 639: ["A01"], 651: ["A01"], 668: ["A01"], 706: ["A01"], 862: ["A01"],
    863: ["A01"], 913: ["A01"], 918: ["A01"], 922: ["A01"], 1275: ["A01"], 1313: ["A01"],

    # A02:2025 Security Misconfiguration
    2: ["A02"], 11: ["A02"], 13: ["A02"], 15: ["A02"], 16: ["A02"], 260: ["A02"],
    315: ["A02"], 520: ["A02"], 526: ["A02"], 537: ["A02"], 541: ["A02"], 547: ["A02"],
    611: ["A02"], 614: ["A02"], 756: ["A02"], 776: ["A02"], 942: ["A02"], 1004: ["A02"],
    1032: ["A02"], 1174: ["A02"],

    # A03:2025 Software Supply Chain Failures
    494: ["A03"], 937: ["A03"], 1035: ["A03"], 1104: ["A03"], 1357: ["A03"],

    # A04:2025 Cryptographic Failures
    259: ["A04"], 261: ["A04"], 296: ["A04"], 310: ["A04"], 319: ["A04"], 321: ["A04"],
    322: ["A04"], 323: ["A04"], 324: ["A04"], 325: ["A04"], 326: ["A04"], 327: ["A04"],
    328: ["A04"], 329: ["A04"], 330: ["A04"], 331: ["A04"], 335: ["A04"], 336: ["A04"],
    337: ["A04"], 338: ["A04"], 340: ["A04"], 347: ["A04"], 522: ["A04"], 523: ["A04"],
    720: ["A04"], 757: ["A04"], 759: ["A04"], 760: ["A04"], 780: ["A04"], 818: ["A04"],
    916: ["A04"],

    # A05:2025 Injection
    20: ["A05"], 74: ["A05"], 75: ["A05"], 77: ["A05"], 78: ["A05"], 79: ["A05"],
    80: ["A05"], 83: ["A05"], 87: ["A05"], 88: ["A05"], 89: ["A05"], 90: ["A05"],
    91: ["A05"], 93: ["A05"], 94: ["A05"], 95: ["A05"], 96: ["A05"], 97: ["A05"],
    98: ["A05"], 99: ["A05"], 100: ["A05"], 113: ["A05"], 116: ["A05"], 138: ["A05"],
    184: ["A05"], 470: ["A05"], 471: ["A05"], 564: ["A05"], 610: ["A05"], 643: ["A05"],
    644: ["A05"], 652: ["A05"], 917: ["A05"],

    # A06:2025 Insecure Design
    73: ["A06"], 183: ["A06"], 209: ["A06"], 213: ["A06"], 235: ["A06"], 256: ["A06"],
    257: ["A06"], 266: ["A06"], 269: ["A06"], 280: ["A06"], 311: ["A06"], 312: ["A06"],
    313: ["A06"], 316: ["A06"], 419: ["A06"], 430: ["A06"], 434: ["A06"], 444: ["A06"],
    451: ["A06"], 472: ["A06"], 501: ["A06"], 525: ["A06"], 539: ["A06"], 579: ["A06"],
    598: ["A06"], 602: ["A06"], 642: ["A06"], 646: ["A06"], 650: ["A06"], 653: ["A06"],
    656: ["A06"], 657: ["A06"], 799: ["A06"], 807: ["A06"], 840: ["A06"], 841: ["A06"],
    927: ["A06"], 1021: ["A06"], 1173: ["A06"],

    # A07:2025 Authentication Failures
    255: ["A07"], 287: ["A07"], 288: ["A07"], 290: ["A07"], 294: ["A07"], 295: ["A07"],
    297: ["A07"], 300: ["A07"], 302: ["A07"], 304: ["A07"], 306: ["A07"], 307: ["A07"],
    384: ["A07"], 521: ["A07"], 613: ["A07"], 620: ["A07"], 640: ["A07"], 798: ["A07"],
    940: ["A07"], 1216: ["A07"],

    # A08:2025 Software & Data Integrity Failures
    345: ["A08"], 353: ["A08"], 426: ["A08"], 502: ["A08"], 565: ["A08"], 784: ["A08"],
    829: ["A08"], 830: ["A08"], 915: ["A08"],

    # A09:2025 Security Logging & Alerting Failures
    117: ["A09"], 223: ["A09"], 532: ["A09"], 778: ["A09"],

    # A10:2025 Mishandling of Exceptional Conditions
    248: ["A10"], 390: ["A10"], 391: ["A10"], 392: ["A10"], 393: ["A10"], 394: ["A10"],
    395: ["A10"], 396: ["A10"], 397: ["A10"], 460: ["A10"], 636: ["A10"], 703: ["A10"],
    754: ["A10"], 755: ["A10"],
}

CWE_TO_OWASP_2021: Dict[int, List[str]] = {
    # A01:2021 Broken Access Control
    22: ["A01"], 23: ["A01"], 35: ["A01"], 59: ["A01"], 200: ["A01"], 201: ["A01"],
    219: ["A01"], 264: ["A01"], 275: ["A01"], 276: ["A01"], 284: ["A01"], 285: ["A01"],
    352: ["A01"], 359: ["A01"], 377: ["A01"], 402: ["A01"], 425: ["A01"], 441: ["A01"],
    497: ["A01"], 538: ["A01"], 540: ["A01"], 548: ["A01"], 552: ["A01"], 566: ["A01"],
    601: ["A01"], 639: ["A01"], 651: ["A01"], 668: ["A01"], 706: ["A01"], 862: ["A01"],
    863: ["A01"], 913: ["A01"], 922: ["A01"], 1275: ["A01"], 1313: ["A01"],

    # A02:2021 Cryptographic Failures
    259: ["A02"], 261: ["A02"], 296: ["A02"], 310: ["A02"], 319: ["A02"], 321: ["A02"],
    322: ["A02"], 323: ["A02"], 324: ["A02"], 325: ["A02"], 326: ["A02"], 327: ["A02"],
    328: ["A02"], 329: ["A02"], 330: ["A02"], 331: ["A02"], 335: ["A02"], 336: ["A02"],
    337: ["A02"], 338: ["A02"], 340: ["A02"], 347: ["A02"], 522: ["A02"], 523: ["A02"],
    720: ["A02"], 757: ["A02"], 759: ["A02"], 760: ["A02"], 780: ["A02"], 818: ["A02"],
    916: ["A02"],

    # A03:2021 Injection
    20: ["A03"], 74: ["A03"], 75: ["A03"], 77: ["A03"], 78: ["A03"], 79: ["A03"],
    80: ["A03"], 83: ["A03"], 87: ["A03"], 88: ["A03"], 89: ["A03"], 90: ["A03"],
    91: ["A03"], 93: ["A03"], 94: ["A03"], 95: ["A03"], 96: ["A03"], 97: ["A03"],
    98: ["A03"], 99: ["A03"], 100: ["A03"], 113: ["A03"], 116: ["A03"], 138: ["A03"],
    184: ["A03"], 470: ["A03"], 471: ["A03"], 564: ["A03"], 610: ["A03"], 643: ["A03"],
    644: ["A03"], 652: ["A03"], 917: ["A03"],

    # A04:2021 Insecure Design
    73: ["A04"], 183: ["A04"], 209: ["A04"], 213: ["A04"], 235: ["A04"], 256: ["A04"],
    257: ["A04"], 266: ["A04"], 269: ["A04"], 280: ["A04"], 311: ["A04"], 312: ["A04"],
    313: ["A04"], 316: ["A04"], 419: ["A04"], 430: ["A04"], 434: ["A04"], 444: ["A04"],
    451: ["A04"], 472: ["A04"], 501: ["A04"], 525: ["A04"], 539: ["A04"], 579: ["A04"],
    598: ["A04"], 602: ["A04"], 642: ["A04"], 646: ["A04"], 650: ["A04"], 653: ["A04"],
    656: ["A04"], 657: ["A04"], 799: ["A04"], 807: ["A04"], 840: ["A04"], 841: ["A04"],
    927: ["A04"], 1021: ["A04"], 1173: ["A04"],

    # A05:2021 Security Misconfiguration
    2: ["A05"], 11: ["A05"], 13: ["A05"], 15: ["A05"], 16: ["A05"], 260: ["A05"],
    315: ["A05"], 520: ["A05"], 526: ["A05"], 537: ["A05"], 541: ["A05"], 547: ["A05"],
    611: ["A05"], 614: ["A05"], 756: ["A05"], 776: ["A05"], 942: ["A05"], 1004: ["A05"],
    1032: ["A05"], 1174: ["A05"],

    # A06:2021 Vulnerable and Outdated Components
    937: ["A06"], 1035: ["A06"], 1104: ["A06"], 1357: ["A06"],

    # A07:2021 Identification and Authentication Failures
    255: ["A07"], 287: ["A07"], 288: ["A07"], 290: ["A07"], 294: ["A07"], 295: ["A07"],
    297: ["A07"], 300: ["A07"], 302: ["A07"], 304: ["A07"], 306: ["A07"], 307: ["A07"],
    384: ["A07"], 521: ["A07"], 613: ["A07"], 620: ["A07"], 640: ["A07"], 798: ["A07"],
    940: ["A07"], 1216: ["A07"],

    # A08:2021 Software and Data Integrity Failures
    345: ["A08"], 353: ["A08"], 426: ["A08"], 494: ["A08"], 502: ["A08"], 565: ["A08"],
    784: ["A08"], 829: ["A08"], 830: ["A08"], 915: ["A08"],

    # A09:2021 Security Logging and Monitoring Failures
    117: ["A09"], 223: ["A09"], 532: ["A09"], 778: ["A09"],

    # A10:2021 Server-Side Request Forgery (SSRF)
    918: ["A10"],
}


def get_owasp_tags_for_cwe(cwe_val: Any) -> List[str]:
    """Given a CWE integer, string or 'CWE-NN', return all applicable OWASP tags for 2025 and 2021."""
    if cwe_val is None:
        return []
    cwe_num = None
    if isinstance(cwe_val, int):
        cwe_num = cwe_val
    else:
        m = re.search(r"(\d+)", str(cwe_val))
        if m:
            cwe_num = int(m.group(1))

    if not cwe_num:
        return []

    tags: List[str] = []
    for code in CWE_TO_OWASP_2025.get(cwe_num, []):
        t = f"OWASP-{code}:2025"
        if t not in tags:
            tags.append(t)

    for code in CWE_TO_OWASP_2021.get(cwe_num, []):
        t = f"OWASP-{code}:2021"
        if t not in tags:
            tags.append(t)

    return tags


def get_cwes_for_category(version: str, code: str) -> List[int]:
    """Return a list of integer CWE IDs mapped to an OWASP category."""
    clean_code = (code or "").strip().upper()
    if not clean_code.startswith("A") and clean_code.isdigit():
        clean_code = f"A{clean_code.zfill(2)}"

    cwes_set = set()
    source_map = CWE_TO_OWASP_2021 if str(version).strip() == "2021" else CWE_TO_OWASP_2025
    for cwe_id, codes in source_map.items():
        if clean_code in codes:
            cwes_set.add(cwe_id)

    # Also check related_cwes from catalog item
    cat_item = get_owasp_category(version, clean_code)
    if cat_item:
        for c in cat_item.get("related_cwes", []):
            m = re.search(r"(\d+)", str(c.get("id", "")))
            if m:
                cwes_set.add(int(m.group(1)))

    return sorted(cwes_set)



# --- Which OWASP editions this application actually holds a catalog for ---
#
# Derived from the catalogs themselves rather than hardcoded, so adding a
# future edition enables it everywhere at once and removing one disables it
# everywhere at once.
#
# This matters because category numbers are REUSED across editions with
# different meanings: 2017's A01 is Injection, 2021's and 2025's A01 is
# Broken Access Control. An edition we cannot resolve is not a cosmetic gap --
# any code that matches a tag without checking its edition silently files the
# finding under a different vulnerability class. That is exactly what
# happened: 58 active findings tagged OWASP-*:2017 by Semgrep were being
# counted on the wrong 2025 category pages (SQL Injection listed under Broken
# Access Control), because routes/standards.py matched `OWASP-A01:%`.
_OWASP_CATALOGS_BY_VERSION: Dict[str, Dict[str, Dict[str, Any]]] = {
    "2025": OWASP_TOP_10_2025,
    "2021": OWASP_TOP_10_2021,
    "2023": OWASP_API_TOP_10_2023,
}

SUPPORTED_OWASP_VERSIONS = frozenset(_OWASP_CATALOGS_BY_VERSION)

_OWASP_TAG_RE = re.compile(r"^OWASP-([A-Z0-9]+):(\d{4})$")


def is_supported_owasp_tag(tag: Any) -> bool:
    """True when `tag` names a category in an edition we hold a catalog for.

    Rejects both an unknown edition (`OWASP-A01:2017`) and an unknown code
    inside a known one (`OWASP-A99:2025`). Ingest and query paths use this so
    an unusable tag never enters the data or matches a category page.
    """
    m = _OWASP_TAG_RE.match(str(tag or "").strip().upper())
    if not m:
        return False
    catalog = _OWASP_CATALOGS_BY_VERSION.get(m.group(2))
    return bool(catalog and m.group(1) in catalog)


# --- OWASP Top 10 Edition Equivalence (Canonical Concept Mapping) ---
# Canonical reference edition is 2025.
# Maps 2021 edition category codes to their 2025 counterparts.
OWASP_TOP_10_2021_TO_2025: Dict[str, str] = {
    "A01": "A01",  # Broken Access Control
    "A02": "A04",  # Cryptographic Failures
    "A03": "A05",  # Injection
    "A04": "A06",  # Insecure Design
    "A05": "A02",  # Security Misconfiguration
    "A06": "A03",  # Vulnerable & Outdated Components -> Software Supply Chain Flaws
    "A07": "A07",  # Identification and Authentication Failures
    "A08": "A08",  # Software & Data Integrity Failures
    "A09": "A09",  # Security Logging & Monitoring Failures
    "A10": "A01",  # SSRF (folded into Broken Access Control in 2025)
}


def get_canonical_owasp_code(version: str, code: str) -> str:
    """Return the canonical 2025 category code for OWASP Top 10 categories."""
    v = str(version or "").strip()
    c = str(code or "").strip().upper()
    if v == "2021":
        return OWASP_TOP_10_2021_TO_2025.get(c, c)
    return c


def owasp_2021_to_2025(code: str) -> Optional[str]:
    """The 2025 category a 2021 code became, or None for a code 2021 never had.

    Unlike get_canonical_owasp_code, an unknown code is not echoed back: a
    redirect built from it would land on a same-numbered 2025 page that means
    something else.
    """
    return OWASP_TOP_10_2021_TO_2025.get(str(code or "").strip().upper())


def get_owasp_edition_equivalents(canonical_code: str) -> List[Dict[str, str]]:
    """Return previous edition equivalents (e.g. 2021) for a 2025 canonical category code."""
    c = str(canonical_code or "").strip().upper()
    equivs = []
    for c_2021, c_2025 in OWASP_TOP_10_2021_TO_2025.items():
        if c_2025 == c and not (c == "A01" and c_2021 == "A10"):
            equivs.append({
                "version": "2021",
                "code": c_2021,
                "tag": f"OWASP-{c_2021}:2021",
            })
    return equivs

