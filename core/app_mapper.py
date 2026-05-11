def get_app_from_ip(ip):

    mapping = {

        # GOOGLE
        "142.250": "Google",
        "142.251": "Google",
        "172.217": "Google",
        "216.58": "Google",

        # CLOUDFLARE
        "104.16": "Cloudflare",
        "104.17": "Cloudflare",
        "104.18": "Cloudflare",
        "104.19": "Cloudflare",
        "172.64": "Cloudflare",

        # AWS
        "3.233": "AWS",
        "13.32": "AWS",
        "13.35": "AWS",

        # GITHUB
        "140.82": "GitHub",
        "185.199": "GitHub",
        "20.205": "GitHub",

        # META
        "157.240": "Instagram",
        "31.13": "Meta",
        "69.63": "Meta",

        # DNS
        "8.8": "Google DNS",
        "1.1.1": "Cloudflare DNS"
    }

    for prefix, app in mapping.items():

        if ip.startswith(prefix):
            return app

    return None