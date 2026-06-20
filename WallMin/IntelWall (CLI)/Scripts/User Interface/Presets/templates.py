TEMPLATES = {
    "lockdown": {
        "name": "Lockdown",
        "description": "Block ALL incoming traffic. Allow only outgoing and established connections.",
        "icon": "🔒",
        "rules": {
            "nftables": [
                {"type": "stateful", "state": "established,related", "action": "accept"},
                {"type": "basic", "action": "accept", "_comment": "loopback"},
                {"type": "basic", "action": "drop", "_comment": "drop all other incoming"},
            ],
            "iptables": [
                {"type": "stateful", "state": "ESTABLISHED,RELATED", "action": "ACCEPT"},
                {"type": "basic", "action": "ACCEPT", "_comment": "loopback"},
                {"type": "basic", "action": "DROP", "_comment": "drop all other incoming"},
            ],
            "ufw": [
                {"type": "basic", "action": "deny"},
            ]
        },
        "default_policy": "drop"
    },
    "allow_ssh": {
        "name": "Allow SSH Only",
        "description": "Block all incoming except SSH on port 22.",
        "icon": "🔑",
        "rules": {
            "nftables": [
                {"type": "stateful", "state": "established,related", "action": "accept"},
                {"type": "port", "protocol": "tcp", "dport": "22", "action": "accept"},
                {"type": "basic", "action": "drop"},
            ],
            "iptables": [
                {"type": "stateful", "state": "ESTABLISHED,RELATED", "action": "ACCEPT"},
                {"type": "port", "protocol": "tcp", "dport": "22", "action": "ACCEPT"},
                {"type": "basic", "action": "DROP"},
            ],
            "ufw": [
                {"type": "port", "protocol": "tcp", "dport": "22", "action": "allow"},
                {"type": "basic", "action": "deny"},
            ]
        },
        "default_policy": "drop"
    },
    "web_server": {
        "name": "Web Server",
        "description": "Allow HTTP(80), HTTPS(443), and SSH(22).",
        "icon": "🌐",
        "rules": {
            "nftables": [
                {"type": "stateful", "state": "established,related", "action": "accept"},
                {"type": "port", "protocol": "tcp", "dport": "22", "action": "accept"},
                {"type": "port", "protocol": "tcp", "dport": "80", "action": "accept"},
                {"type": "port", "protocol": "tcp", "dport": "443", "action": "accept"},
                {"type": "basic", "action": "drop"},
            ],
            "iptables": [
                {"type": "stateful", "state": "ESTABLISHED,RELATED", "action": "ACCEPT"},
                {"type": "port", "protocol": "tcp", "dport": "22", "action": "ACCEPT"},
                {"type": "port", "protocol": "tcp", "dport": "80", "action": "ACCEPT"},
                {"type": "port", "protocol": "tcp", "dport": "443", "action": "ACCEPT"},
                {"type": "basic", "action": "DROP"},
            ],
            "ufw": [
                {"type": "port", "protocol": "tcp", "dport": "22", "action": "allow"},
                {"type": "port", "protocol": "tcp", "dport": "80", "action": "allow"},
                {"type": "port", "protocol": "tcp", "dport": "443", "action": "allow"},
                {"type": "basic", "action": "deny"},
            ]
        },
        "default_policy": "drop"
    },
    "gaming": {
        "name": "Gaming Mode",
        "description": "Open common gaming ports (PlayStation, Xbox, Steam, etc.).",
        "icon": "🎮",
        "rules": {
            "nftables": [
                {"type": "stateful", "state": "established,related", "action": "accept"},
                {"type": "port", "protocol": "udp", "dport": "3478-3480", "action": "accept"},
                {"type": "port", "protocol": "udp", "dport": "27015-27030", "action": "accept"},
                {"type": "port", "protocol": "tcp", "dport": "27015-27030", "action": "accept"},
                {"type": "port", "protocol": "udp", "dport": "3074", "action": "accept"},
                {"type": "port", "protocol": "tcp", "dport": "3074", "action": "accept"},
                {"type": "port", "protocol": "udp", "dport": "88", "action": "accept"},
                {"type": "port", "protocol": "udp", "dport": "500", "action": "accept"},
                {"type": "port", "protocol": "udp", "dport": "3544", "action": "accept"},
                {"type": "port", "protocol": "udp", "dport": "4500", "action": "accept"},
                {"type": "basic", "action": "accept"},
            ],
            "iptables": [
                {"type": "stateful", "state": "ESTABLISHED,RELATED", "action": "ACCEPT"},
                {"type": "port", "protocol": "udp", "dport": "3478:3480", "action": "ACCEPT"},
                {"type": "port", "protocol": "udp", "dport": "27015:27030", "action": "ACCEPT"},
                {"type": "port", "protocol": "tcp", "dport": "27015:27030", "action": "ACCEPT"},
                {"type": "port", "protocol": "udp", "dport": "3074", "action": "ACCEPT"},
                {"type": "port", "protocol": "tcp", "dport": "3074", "action": "ACCEPT"},
                {"type": "port", "protocol": "udp", "dport": "88", "action": "ACCEPT"},
                {"type": "port", "protocol": "udp", "dport": "500", "action": "ACCEPT"},
                {"type": "port", "protocol": "udp", "dport": "3544", "action": "ACCEPT"},
                {"type": "port", "protocol": "udp", "dport": "4500", "action": "ACCEPT"},
                {"type": "basic", "action": "ACCEPT"},
            ],
            "ufw": [
                {"type": "port", "protocol": "udp", "dport": "3478:3480", "action": "allow"},
                {"type": "port", "protocol": "udp", "dport": "27015:27030", "action": "allow"},
                {"type": "port", "protocol": "tcp", "dport": "27015:27030", "action": "allow"},
                {"type": "port", "protocol": "udp", "dport": "3074", "action": "allow"},
                {"type": "port", "protocol": "tcp", "dport": "3074", "action": "allow"},
                {"type": "port", "protocol": "udp", "dport": "88", "action": "allow"},
                {"type": "port", "protocol": "udp", "dport": "500", "action": "allow"},
                {"type": "port", "protocol": "udp", "dport": "3544", "action": "allow"},
                {"type": "port", "protocol": "udp", "dport": "4500", "action": "allow"},
            ]
        },
        "default_policy": "accept"
    },
    "work_from_home": {
        "name": "Work From Home",
        "description": "Allow SSH, VPN, RDP, and common collaboration tools (Zoom, Teams, Slack).",
        "icon": "💼",
        "rules": {
            "nftables": [
                {"type": "stateful", "state": "established,related", "action": "accept"},
                {"type": "port", "protocol": "tcp", "dport": "22", "action": "accept"},
                {"type": "port", "protocol": "tcp", "dport": "3389", "action": "accept"},
                {"type": "port", "protocol": "udp", "dport": "1194", "action": "accept"},
                {"type": "port", "protocol": "tcp", "dport": "1194", "action": "accept"},
                {"type": "port", "protocol": "tcp", "dport": "88,443", "action": "accept"},
                {"type": "port", "protocol": "udp", "dport": "88,443", "action": "accept"},
                {"type": "port", "protocol": "tcp", "dport": "3478-3481", "action": "accept"},
                {"type": "port", "protocol": "udp", "dport": "3478-3481", "action": "accept"},
                {"type": "port", "protocol": "tcp", "dport": "80,443", "action": "accept"},
                {"type": "basic", "action": "drop"},
            ],
            "iptables": [
                {"type": "stateful", "state": "ESTABLISHED,RELATED", "action": "ACCEPT"},
                {"type": "port", "protocol": "tcp", "dport": "22", "action": "ACCEPT"},
                {"type": "port", "protocol": "tcp", "dport": "3389", "action": "ACCEPT"},
                {"type": "port", "protocol": "udp", "dport": "1194", "action": "ACCEPT"},
                {"type": "port", "protocol": "tcp", "dport": "1194", "action": "ACCEPT"},
                {"type": "port", "protocol": "tcp", "dport": "88,443", "action": "ACCEPT"},
                {"type": "port", "protocol": "udp", "dport": "88,443", "action": "ACCEPT"},
                {"type": "port", "protocol": "tcp", "dport": "3478:3481", "action": "ACCEPT"},
                {"type": "port", "protocol": "udp", "dport": "3478:3481", "action": "ACCEPT"},
                {"type": "port", "protocol": "tcp", "dport": "80,443", "action": "ACCEPT"},
                {"type": "basic", "action": "DROP"},
            ],
            "ufw": [
                {"type": "port", "protocol": "tcp", "dport": "22", "action": "allow"},
                {"type": "port", "protocol": "tcp", "dport": "3389", "action": "allow"},
                {"type": "port", "protocol": "udp", "dport": "1194", "action": "allow"},
                {"type": "port", "protocol": "tcp", "dport": "1194", "action": "allow"},
                {"type": "port", "protocol": "tcp", "dport": "88,443", "action": "allow"},
                {"type": "port", "protocol": "udp", "dport": "88,443", "action": "allow"},
                {"type": "port", "protocol": "tcp", "dport": "3478:3481", "action": "allow"},
                {"type": "port", "protocol": "udp", "dport": "3478:3481", "action": "allow"},
                {"type": "port", "protocol": "tcp", "dport": "80,443", "action": "allow"},
                {"type": "basic", "action": "deny"},
            ]
        },
        "default_policy": "drop"
    },
    "block_trackers": {
        "name": "Block Trackers",
        "description": "Block known ad/tracker IP ranges. Allows all other traffic.",
        "icon": "🚫",
        "rules": {
            "nftables": [
                {"type": "ip", "source": "104.16.0.0/12", "action": "drop"},
                {"type": "ip", "source": "172.64.0.0/13", "action": "drop"},
                {"type": "ip", "source": "192.168.0.0/16", "action": "accept"},
                {"type": "basic", "action": "accept"},
            ],
            "iptables": [
                {"type": "ip", "source": "104.16.0.0/12", "action": "DROP"},
                {"type": "ip", "source": "172.64.0.0/13", "action": "DROP"},
                {"type": "ip", "source": "192.168.0.0/16", "action": "ACCEPT"},
                {"type": "basic", "action": "ACCEPT"},
            ],
            "ufw": [
                {"type": "ip", "source": "104.16.0.0/12", "action": "deny"},
                {"type": "ip", "source": "172.64.0.0/13", "action": "deny"},
                {"type": "ip", "source": "192.168.0.0/16", "action": "allow"},
            ]
        },
        "default_policy": "accept"
    }
}
