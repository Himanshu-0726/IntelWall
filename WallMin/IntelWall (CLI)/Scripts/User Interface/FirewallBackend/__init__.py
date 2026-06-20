from FirewallBackend.base import FirewallBackend
from FirewallBackend.detector import detect_available, detect_active
from FirewallBackend.nftables_backend import NftablesBackend
from FirewallBackend.iptables_backend import IptablesBackend
from FirewallBackend.ufw_backend import UfwBackend

BACKENDS = {
    "nftables": NftablesBackend,
    "iptables": IptablesBackend,
    "ufw": UfwBackend,
}

def get_backend(name):
    cls = BACKENDS.get(name)
    if cls:
        return cls()
    return None
