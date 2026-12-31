
import ipaddress
from pathlib import Path

DEFAULT_WHITELIST = (
    Path(__file__).parent / "config" / "trusted_ips.txt"
)


def validate_ip_or_network(value):
    """Validate an IP address or CIDR network."""
    return str(
        ipaddress.ip_network(value.strip(), strict=False)
    )


def load_trusted_ips(path=DEFAULT_WHITELIST):
    """Load trusted IP addresses and networks."""
    path = Path(path)

    if not path.exists():
        return []

    trusted = []

    with path.open("r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):
            value = line.split("#", 1)[0].strip()

            if not value:
                continue

            try:
                network = validate_ip_or_network(value)

                if network not in trusted:
                    trusted.append(network)

            except ValueError as error:
                raise ValueError(
                    f"Invalid whitelist entry on line "
                    f"{line_number}: {value}"
                ) from error

    return trusted


def add_trusted_ip(value, path=DEFAULT_WHITELIST):
    """Add an IP address or network to the whitelist."""
    path = Path(path)
    network = validate_ip_or_network(value)
    trusted = load_trusted_ips(path)

    if network in trusted:
        return False

    path.parent.mkdir(parents=True, exist_ok=True)

    with path.open("a", encoding="utf-8") as file:
        file.write(network + "\n")

    return True


def remove_trusted_ip(value, path=DEFAULT_WHITELIST):
    """Remove an IP address or network from the whitelist."""
    path = Path(path)
    network = validate_ip_or_network(value)
    trusted = load_trusted_ips(path)

    if network not in trusted:
        return False

    trusted.remove(network)

    path.parent.mkdir(parents=True, exist_ok=True)

    with path.open("w", encoding="utf-8") as file:
        for item in trusted:
            file.write(item + "\n")

    return True


def is_trusted_ip(value, path=DEFAULT_WHITELIST):
    """Check whether an IP belongs to a trusted network."""
    address = ipaddress.ip_address(value)

    for network in load_trusted_ips(path):
        if address.version == ipaddress.ip_network(network).version:
            if address in ipaddress.ip_network(network):
                return True

    return False

