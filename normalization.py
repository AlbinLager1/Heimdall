
def normalize_protocol(protocol):
    if not isinstance(protocol, str):
        return protocol

    return protocol.strip().upper()


def normalize_domain(domain):
    if not isinstance(domain, str):
        return domain

    domain = domain.strip().lower()

    if not domain.endswith("."):
        return domain

    candidate = domain[:-1]

    if candidate and "" not in candidate.split("."):
        return candidate

    return domain
