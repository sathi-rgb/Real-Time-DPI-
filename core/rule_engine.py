BLOCKED_DOMAINS = [
    "malware.com",
    "phishing.com",
    "youtube",
    "facebook",
    "instagram",
    "datadoghq"
]

BLOCKED_IPS = [
    "142.250.207.138",
    "172.64.155.209"
]

BLOCKED_APPS = [
    "Google",
    "Facebook",
    "Instagram"
]


class RuleEngine:

    def __init__(self):

        self.blocked_domains = BLOCKED_DOMAINS
        self.blocked_ips = BLOCKED_IPS
        self.blocked_apps = BLOCKED_APPS

    # ==========================================
    # DOMAIN BLOCKING
    # ==========================================

    def is_blocked_domain(self, domain):

        if not domain:
            return False

        domain = domain.lower()

        for blocked in self.blocked_domains:

            if blocked.lower() in domain:
                return True

        return False

    # ==========================================
    # IP BLOCKING
    # ==========================================

    def is_blocked_ip(self, ip):

        if not ip:
            return False

        return ip in self.blocked_ips

    # ==========================================
    # APPLICATION BLOCKING
    # ==========================================

    def is_blocked_app(self, app):

        if not app:
            return False

        for blocked in self.blocked_apps:

            if blocked.lower() == app.lower():
                return True

        return False