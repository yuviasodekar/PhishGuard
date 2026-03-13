from flask import Flask, render_template, request, jsonify
import re

app = Flask(__name__)

def analyze_logic(type, content):

    signals = []
    score = 0
    content_lower = content.lower()

    # Scam categories
    threat_library = {

        "Banking Scam": [
            "bank","verify account","transaction blocked",
            "login to continue","security department","atm blocked"
        ],

        "OTP Scam": [
            "otp","one time password","verification code",
            "security code","share otp"
        ],

        "Lottery Scam": [
            "won","lottery","prize","winner","claim reward"
        ],

        "Job Scam": [
            "job offer","work from home","earn money",
            "part time job","salary offer"
        ],

        "Investment Scam": [
            "investment","double your money",
            "guaranteed return","crypto investment"
        ],

        "UPI Scam": [
            "upi","payment request","scan qr",
            "google pay","phonepe"
        ],

        "Delivery Scam": [
            "parcel","delivery failed",
            "courier problem","track shipment"
        ],

        "Social Media Scam": [
            "instagram verification",
            "facebook security","account verification"
        ],

        "Tech Support Scam": [
            "microsoft support","technical issue",
            "virus detected","system infected"
        ],

        "Prize Scam": [
            "gift card","free iphone","claim gift"
        ]
    }

    scam_type = "Generic Suspicious Activity"

    # Scam detection
    for category, keywords in threat_library.items():

        matches = sum(1 for word in keywords if word in content_lower)

        if matches >= 1:
            scam_type = category
            score += 40 + (matches * 5)

    # -------- SIGNAL DETECTION --------

    # 1 Insecure HTTP
    if "https" not in content_lower and type == 'url':
        signals.append({
            "title": "Insecure Protocol",
            "desc": "The website does not use HTTPS encryption."
        })
        score += 30

    # 2 IP Address URL
    if re.search(r'\d{1,3}\.\d{1,3}', content):
        signals.append({
            "title": "IP-Based Domain",
            "desc": "Using an IP address instead of a domain is suspicious."
        })
        score += 40

    # 3 Urgency Language
    if any(word in content_lower for word in [
        "urgent","act now","immediately","account suspended"
    ]):
        signals.append({
            "title": "Psychological Pressure",
            "desc": "Scammers create urgency so victims don't think carefully."
        })
        score += 25

    # 4 OTP Request
    if any(word in content_lower for word in [
        "otp","verification code","security code"
    ]):
        signals.append({
            "title": "Credential Theft Attempt",
            "desc": "The message asks for sensitive authentication codes."
        })
        score += 35

    # 5 Money Request
    if any(word in content_lower for word in [
        "send money","payment request","transfer funds","upi request"
    ]):
        signals.append({
            "title": "Financial Fraud Attempt",
            "desc": "The message requests financial transactions."
        })
        score += 35

    # 6 Suspicious Links
    if "http://" in content_lower:
        signals.append({
            "title": "Unsecured Link",
            "desc": "HTTP links can be used in phishing attacks."
        })
        score += 20

    # 7 Prize Trap
    if any(word in content_lower for word in [
        "won","prize","lottery","reward"
    ]):
        signals.append({
            "title": "Prize Scam Indicator",
            "desc": "Unexpected rewards are commonly used in scams."
        })
        score += 25

        # 8 URL Length Check
    if type == "url" and len(content) > 75:
        signals.append({
            "title": "Long Suspicious URL",
            "desc": "Phishing URLs are often unusually long to hide malicious parts."
        })
        score += 20


    # 9 Suspicious Keywords
    suspicious_words = [
        "login","verify","update","secure","account","confirm",
        "banking","password","security","alert"
    ]

    keyword_hits = sum(1 for word in suspicious_words if word in content_lower)

    if keyword_hits >= 2:
        signals.append({
            "title": "Suspicious Keywords Detected",
            "desc": "Multiple phishing related keywords detected in the content."
        })
        score += 25


    # 10 Subdomain Detection
    if type == "url":
        parts = content.split(".")
        if len(parts) > 3:
            signals.append({
                "title": "Suspicious Subdomain Structure",
                "desc": "Phishing sites often use many subdomains to mimic real domains."
            })
            score += 20


    # 11 URL Shortener Detection
    shorteners = [
        "bit.ly","tinyurl","t.co","goo.gl","is.gd","buff.ly","rebrand.ly"
    ]

    if any(short in content_lower for short in shorteners):
        signals.append({
            "title": "Shortened URL Detected",
            "desc": "Shortened links hide the real destination and are often used in phishing."
        })
        score += 30


    # 12 Special Character Detection
    if re.search(r'[@\-_=]{2,}', content):
        signals.append({
            "title": "Suspicious URL Characters",
            "desc": "Phishing URLs often contain unusual symbols to confuse users."
        })
        score += 15


    # 13 Domain Impersonation
    fake_brands = [
        "paypa1","g00gle","faceb00k","micros0ft","amaz0n"
    ]

    if any(brand in content_lower for brand in fake_brands):
        signals.append({
            "title": "Brand Impersonation",
            "desc": "The domain may be impersonating a well known brand."
        })
        score += 40


    # 14 Feature Extraction – Digit Heavy URL
    digits = sum(c.isdigit() for c in content)

    if digits > 6:
        signals.append({
            "title": "Digit Heavy URL",
            "desc": "A high number of digits in URLs is common in phishing attacks."
        })
        score += 15


    # 15 Rule-Based Detection (Mixed Signals)
    if len(signals) >= 4:
        signals.append({
            "title": "Multiple Threat Indicators",
            "desc": "Several phishing indicators detected simultaneously."
        })
        score += 20 
        
    # 16 Brand Similarity Detection

    fake_patterns = [
        "paypa1","g00gle","micros0ft","faceb00k","amaz0n",
        "instagrarn","netfl1x"
    ]

    if any(pattern in content_lower for pattern in fake_patterns):
        signals.append({
            "title": "Brand Impersonation Domain",
            "desc": "The URL appears to imitate a popular brand name."
        })
        score += 35  

    # 17 Suspicious Top Level Domain

    suspicious_tlds = [
        ".xyz",".top",".club",".online",".site",".buzz",".live"
    ]

    if any(tld in content_lower for tld in suspicious_tlds):
        signals.append({
            "title": "Suspicious Domain Extension",
            "desc": "Certain domain extensions are commonly used in phishing attacks."
        })
        score += 20

    # 18 Excessive Hyphen Detection

    if content.count("-") >= 3:
        signals.append({
            "title": "Excessive Hyphens in URL",
            "desc": "Phishing domains often use multiple hyphens to mimic real brands."
        })
        score += 15

    # 19 Suspicious Email Pattern

    if type == "email":

     if re.search(r'\d{3,}', content):
        signals.append({
            "title": "Suspicious Email Address",
            "desc": "The email address contains unusual numbers often used in fake accounts."
    })
        score += 20

    # 20 Login Page Phishing Indicator

    login_words = [
        "login now",
        "verify your account",
        "confirm identity",
        "secure your account"
    ]

    if any(word in content_lower for word in login_words):
        signals.append({
          "title": "Fake Login Request",
        "desc": "The message tries to redirect users to a login page."
    })
    score += 25
       

    # -------- RISK CALCULATION --------

    probability = min(score,100)
    trustScore = 100 - probability

    # -------- AI EXPLANATION --------

    if probability < 25:

        risk_level = "LOW RISK"

        explanation = (
            "Some minor concerns detected. "
            "This content does not strongly match known scam patterns."
        )

    elif probability < 60:

        risk_level = "MEDIUM RISK"

        explanation = (
            "Multiple suspicious indicators detected. "
            "The content shows patterns commonly used in phishing attempts."
        )

    else:

        risk_level = "HIGH RISK"

        explanation = (
            "Strong scam indicators detected. "
            "This message or link matches common fraud techniques."
        )

    # Add signal explanation
    for sig in signals:

        if sig["title"] == "Insecure Protocol":
            explanation += " The URL lacks secure HTTPS encryption."

        if sig["title"] == "IP-Based Domain":
            explanation += " The site uses a raw IP address instead of a trusted domain."

        if sig["title"] == "Psychological Pressure":
            explanation += " Urgent language may be used to manipulate victims."

    explanation += " Always verify directly with official sources before taking action."

    # -------- SECURITY TIPS BASED ON SCAM TYPE --------

    tips_library = {

        "Banking Scam": [
            "Never click banking links received via SMS or email.",
            "Always access your bank website by typing the URL manually.",
            "Banks never ask for OTP, PIN or password via message.",
            "If you receive a suspicious bank alert, contact your bank directly."
        ],

        "OTP Scam": [
            "Never share your OTP with anyone, even if they claim to be bank staff.",
            "OTP codes are meant only for completing your own transactions.",
            "If someone asks for OTP, it is almost always a scam.",
            "Immediately report OTP fraud to your bank."
        ],

        "Lottery Scam": [
            "Legitimate lotteries never ask for payment to claim prizes.",
            "If you did not enter a lottery, you cannot win one.",
            "Do not share personal information to claim rewards.",
            "Ignore messages promising unrealistic prizes."
        ],

        "Job Scam": [
            "Legitimate companies never ask money for job offers.",
            "Verify the company on LinkedIn or official website.",
            "Avoid jobs that promise high salary for little work.",
            "Never pay 'registration fees' for job applications."
        ],

        "Investment Scam": [
            "Be cautious of guaranteed profit claims.",
            "Research investment platforms before investing.",
            "Avoid crypto schemes promising quick profits.",
            "Consult a financial advisor before investing money."
        ],

        "UPI Scam": [
            "Never approve unknown UPI payment requests.",
            "Receiving money does NOT require entering a PIN.",
            "Do not scan QR codes sent by strangers.",
            "Always verify before approving UPI collect requests."
        ],

        "Delivery Scam": [
            "Do not click delivery links from unknown numbers.",
            "Track parcels only from official courier websites.",
            "Scammers often send fake delivery failure messages.",
            "Never pay customs or delivery fees through random links."
        ],

        "Social Media Scam": [
            "Social media platforms never ask for passwords via messages.",
            "Enable two-factor authentication on your accounts.",
            "Do not click account verification links from unknown sources.",
            "Report suspicious account alerts immediately."
        ],

        "Tech Support Scam": [
            "Microsoft or tech companies never call users directly.",
            "Never allow remote access to unknown technicians.",
            "Ignore messages claiming your device has viruses.",
            "Run antivirus scans using trusted software only."
        ],

        "Prize Scam": [
            "Free gift offers are often scams.",
            "Never pay shipping fees for 'free' prizes.",
            "Verify promotions from official brand websites.",
            "Ignore messages claiming you won expensive gadgets."
        ]
    }

    tips = tips_library.get(scam_type, [
        "Be cautious when interacting with unknown messages or links.",
        "Verify information using official sources before taking action.",
        "Never share sensitive personal or financial information."
    ])

    return {

        "scamType": scam_type,
        "probability": probability,
        "trustScore": trustScore,
        "signals": signals,
        "explanation": f"{risk_level}: {explanation}",
        "tips": tips
    }


# -------- ROUTES --------

@app.route('/')
def index():
    return render_template('index.html')


@app.route('/analyze', methods=['POST'])
def analyze():

    data = request.json

    result = analyze_logic(
        data['type'],
        data['content']
    )

    return jsonify(result)


# -------- RUN SERVER --------

if __name__ == "__main__":
    app.run(debug=True)
